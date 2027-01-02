package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/SUNET/sunet-cdn-manager/pkg/cdnerrors"
	"github.com/SUNET/sunet-cdn-manager/pkg/cdntypes"
	"github.com/SUNET/sunet-cdn-manager/pkg/components"
	"github.com/SUNET/sunet-cdn-manager/pkg/consolesession"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/hlog"
)

// consoleEndSessionsFailed is the console error for a failure to end
// sessions that is not the caller's fault.
const consoleEndSessionsFailed = "Ending sessions failed"

const (
	consoleUserSessionsTitleFmt  = "Sessions of %s"
	consoleUserSessionsRenderErr = "unable to render user sessions page"
)

// Ending the console sessions of a user, for superusers.
//
// A user disabled in Keycloak keeps a console session that was created
// before, until it times out: the session never asks Keycloak again. These
// helpers let a superuser end such sessions right away, from the API and
// from the console sessions page of the user (consoleUserSessionsHandler),
// linked from the users list. Every console request reads the session row
// again (see authenticateConsoleRequest), so a deleted row logs the user out
// on their next request.
//
// Only superusers may use them. That is checked before anything is looked
// up, so a refusal does not tell whether the user exists.

// userSession is a console session as shown to a superuser. The id is the
// public part of the session token, the secret is never shown.
type userSession struct {
	ID          pgtype.UUID `json:"id" doc:"Session ID (UUID)"`
	TimeCreated time.Time   `json:"time_created" doc:"When the user logged in"`
	LastSeen    time.Time   `json:"last_seen" doc:"When the session was last used, may lag by up to a minute"`
}

// requireUserExists returns cdnerrors.ErrNotFound if userID does not exist.
// Listing sessions answers an unknown user with it, not with an empty list:
// an admin cutting off a disabled user who mistyped the id must not be told
// there is nothing left to end.
func requireUserExists(ctx context.Context, dbc *dbConn, userID pgtype.UUID) error {
	var exists bool
	err := dbc.dbPool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)", userID).Scan(&exists)
	if err != nil {
		return fmt.Errorf("unable to look up user: %w", err)
	}
	if !exists {
		return cdnerrors.ErrNotFound
	}

	return nil
}

// selectUserSessions returns the valid console sessions of userID, most
// recently used first.
func selectUserSessions(ctx context.Context, dbc *dbConn, store *consolesession.Store, ad cdntypes.AuthData, userID pgtype.UUID) ([]userSession, error) {
	if !ad.Superuser {
		return nil, cdnerrors.ErrForbidden
	}
	if err := requireUserExists(ctx, dbc, userID); err != nil {
		return nil, err
	}

	infos, err := store.ListForUser(ctx, userID)
	if err != nil {
		return nil, err
	}

	sessions := make([]userSession, 0, len(infos))
	for _, si := range infos {
		sessions = append(sessions, userSession{ID: si.ID, TimeCreated: si.TimeCreated, LastSeen: si.LastSeen})
	}

	return sessions, nil
}

// endUserSession ends session sessionID of userID. It returns
// cdnerrors.ErrNotFound if the session does not exist or belongs to another
// user, which covers an unknown user without looking it up.
//
// The delete runs detached from the request, like logout: a client that
// disconnects must not leave the session alive.
func endUserSession(ctx context.Context, logger *zerolog.Logger, dbc *dbConn, store *consolesession.Store, ad cdntypes.AuthData, userID pgtype.UUID, sessionID pgtype.UUID) error {
	if !ad.Superuser {
		return cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err := store.DeleteOneForUser(dbCtx, userID, sessionID)
	if err != nil {
		if errors.Is(err, consolesession.ErrNotFound) {
			return cdnerrors.ErrNotFound
		}
		return err
	}

	// target_session_id, not session_id: a console request logger already
	// carries the caller's own session as session_id, and zerolog does not
	// deduplicate keys. The acting user is on the request logger too.
	logger.Info().Str("reason", "admin").Str("target_session_id", sessionID.String()).Str("target_user_id", userID.String()).Msg("session_revoked")

	return nil
}

// endUserSessions ends all console sessions of userID and returns how many
// valid ones there were. Ending the sessions of a user who has none is not
// an error. It returns cdnerrors.ErrNotFound if the user does not exist, so
// a mistyped id is not answered as if the user had been logged out.
//
// The users row is locked FOR UPDATE before the delete, which waits for a
// login of the user that is creating its session, see
// consolesession.DeleteForUser, and ends that session too.
//
// It also starts a new revocation epoch for the user, which refuses every
// login that started before it but had not yet created its session (see
// readRevocationEpoch and startConsoleSession). A Keycloak login asks
// Keycloak about the user only at the code exchange: without the epoch, a
// callback that exchanged its code just before the user was disabled in
// Keycloak, and stalled until after this transaction, would still get a
// session. So a user is cut off by disabling them in Keycloak first and
// then ending their sessions. Logins that start later are refused by
// Keycloak.
//
// Deleting a Keycloak user in the console is not covered: a stalled
// callback creates them again, as a new user with no orgs.
//
// Like logout it runs detached from the request, so a client that
// disconnects does not leave sessions alive.
func endUserSessions(ctx context.Context, logger *zerolog.Logger, dbc *dbConn, store *consolesession.Store, ad cdntypes.AuthData, userID pgtype.UUID) (int64, error) {
	if !ad.Superuser {
		return 0, cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	var n int64
	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		// FOR UPDATE, not the FOR NO KEY UPDATE the UPDATE below
		// would take: only FOR UPDATE waits for the FOR KEY SHARE of a
		// login that is creating its session (see startConsoleSession).
		var one int
		err := tx.QueryRow(dbCtx, "SELECT 1 FROM users WHERE id = $1 FOR UPDATE", userID).Scan(&one)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return cdnerrors.ErrNotFound
			}
			return fmt.Errorf("unable to lock user: %w", err)
		}

		// Refuses every login of the user that read its revocation
		// epoch before this, see readRevocationEpoch.
		_, err = tx.Exec(dbCtx, "UPDATE users SET sessions_revoked_epoch = nextval('session_revocation_epoch') WHERE id = $1", userID)
		if err != nil {
			return fmt.Errorf("unable to mark sessions of user as revoked: %w", err)
		}

		n, err = store.DeleteForUser(dbCtx, tx, userID)
		return err
	})
	if err != nil {
		return 0, err
	}

	logger.Info().Str("reason", "admin").Int64("count", n).Str("target_user_id", userID.String()).Msg("session_revoked")

	return n, nil
}

// consoleSessionTimeFormat shows session times in UTC, as the server has no
// idea of the viewer's time zone.
const consoleSessionTimeFormat = "2006-01-02 15:04:05 MST"

// userSessionsData builds the sessions page of userID, with flashes and
// errMsg shown on the page.
//
// Unlike selectUserSessions it does not check that the user exists: every
// caller has just loaded the user for the page, and a user deleted since
// then has no sessions left to show.
func userSessionsData(ctx context.Context, ad cdntypes.AuthData, sh *sessionHandle, userID pgtype.UUID, flashes []string, errMsg string) (components.UserSessionsData, error) {
	if !ad.Superuser {
		return components.UserSessionsData{}, cdnerrors.ErrForbidden
	}

	sessions, err := sh.store.ListForUser(ctx, userID)
	if err != nil {
		return components.UserSessionsData{}, fmt.Errorf("unable to list sessions of user: %w", err)
	}

	rows := make([]components.UserSessionRow, 0, len(sessions))
	for _, s := range sessions {
		rows = append(rows, components.UserSessionRow{
			ID:          s.ID.String(),
			TimeCreated: s.TimeCreated.UTC().Format(consoleSessionTimeFormat),
			LastSeen:    s.LastSeen.UTC().Format(consoleSessionTimeFormat),
		})
	}

	return components.UserSessionsData{
		Sessions:         rows,
		CurrentSessionID: sh.id.String(),
		FlashMessages:    flashes,
		ErrorMessage:     errMsg,
	}, nil
}

// userSessionCounts returns the number of valid console sessions of each
// user that has any, keyed by user id, for the users list.
func userSessionCounts(ctx context.Context, store *consolesession.Store) (map[string]int64, error) {
	counts, err := store.CountByUser(ctx)
	if err != nil {
		return nil, err
	}

	byID := make(map[string]int64, len(counts))
	for userID, n := range counts {
		byID[userID.String()] = n
	}

	return byID, nil
}

// userSessionsFlashCategory is the flash category of the sessions page of
// userID. The user id is part of the category, so a confirmation for one
// user's page is not taken by another user's page loaded in between, e.g. in
// another tab.
func userSessionsFlashCategory(userID pgtype.UUID) consolesession.FlashCategory {
	return consolesession.FlashCategory("user_sessions:" + userID.String())
}

func userSessionsPath(userID pgtype.UUID) string {
	return fmt.Sprintf("/console/superuser/users/%s/sessions", userID.String())
}

// renderUserSessionsPage shows the sessions page of userID with flashes and
// errMsg, or the "user not found" page.
func renderUserSessionsPage(w http.ResponseWriter, r *http.Request, dbc *dbConn, ad cdntypes.AuthData, sh *sessionHandle, userID pgtype.UUID, flashes []string, errMsg string) {
	ctx := r.Context()
	logger := hlog.FromRequest(r)

	userData, err := selectUserForEdit(ctx, dbc, userID, ad)
	if err != nil {
		if errors.Is(err, cdnerrors.ErrNotFound) {
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, fmt.Sprintf(consoleUserSessionsTitleFmt, userID.String()), sh.selectedOrgName, components.ConsoleErrorContent(consoleUserNotFound))
			if renderErr != nil {
				logger.Err(renderErr).Msg(consoleUserSessionsRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}
		logger.Err(err).Msg("user sessions: unable to fetch user")
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	sessions, err := userSessionsData(ctx, ad, sh, userID, flashes, errMsg)
	if err != nil {
		logger.Err(err).Msg("user sessions: unable to fetch sessions")
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	err = renderConsolePage(ctx, dbc, w, r, ad, fmt.Sprintf(consoleUserSessionsTitleFmt, userData.DisplayName), sh.selectedOrgName, components.UserSessionsContent(userID.String(), sessions), userData.DisplayName)
	if err != nil {
		logger.Err(err).Msg(consoleUserSessionsRenderErr)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
	}
}

// consoleUserSessionsHandler shows the console sessions of a user.
func consoleUserSessionsHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		userID, ok := parseUUIDParam(w, r, "userID")
		if !ok {
			return
		}

		flashes, err := sh.popFlashes(r.Context(), userSessionsFlashCategory(userID), nil)
		if err != nil {
			logger.Err(err).Msg("user sessions: unable to read flash messages")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		renderUserSessionsPage(w, r, dbc, ad, sh, userID, flashes, "")
	}
}

// consoleUserSessionDeleteHandler ends one console session of a user. If it
// was the caller's own session, the flash message is dropped and the
// redirect lands on the login page.
func consoleUserSessionDeleteHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		userID, ok := parseUUIDParam(w, r, "userID")
		if !ok {
			return
		}
		sessionID, ok := parseUUIDParam(w, r, "sessionID")
		if !ok {
			return
		}

		// Detached from the request, like the delete itself: a client
		// that disconnects now must not stop the sessions from ending
		dbCtx, cancel := dbc.detachedContext(ctx)
		defer cancel()

		userData, err := selectUserForEdit(dbCtx, dbc, userID, ad)
		if err != nil {
			if errors.Is(err, cdnerrors.ErrNotFound) {
				renderUserSessionsPage(w, r, dbc, ad, sh, userID, nil, consoleUserNotFound)
				return
			}
			logger.Err(err).Msg("end user session: unable to fetch user")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		err = endUserSession(ctx, logger, dbc, sh.store, ad, userID, sessionID)
		if err != nil {
			errMsg := consoleEndSessionsFailed
			if errors.Is(err, cdnerrors.ErrNotFound) {
				errMsg = "Session not found, it may already have ended."
			} else {
				logger.Err(err).Msg("end user session: failed")
			}
			renderUserSessionsPage(w, r, dbc, ad, sh, userID, nil, errMsg)
			return
		}

		// The first block of the id is enough to tell sessions apart on
		// the page
		shortID, _, _ := strings.Cut(sessionID.String(), "-")
		err = sh.addFlash(ctx, userSessionsFlashCategory(userID), nil, fmt.Sprintf("Session %s of user '%s' ended.", shortID, userData.DisplayName))
		if err != nil {
			logger.Err(err).Msg(unableToSetFlashMessage)
			http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
			return
		}

		validatedRedirect(userSessionsPath(userID), w, r, http.StatusSeeOther)
	}
}

// consoleUserSessionsDeleteHandler ends all console sessions of a user.
func consoleUserSessionsDeleteHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		userID, ok := parseUUIDParam(w, r, "userID")
		if !ok {
			return
		}

		// Detached from the request, like the delete itself: a client
		// that disconnects now must not stop the sessions from ending
		dbCtx, cancel := dbc.detachedContext(ctx)
		defer cancel()

		userData, err := selectUserForEdit(dbCtx, dbc, userID, ad)
		if err != nil {
			if errors.Is(err, cdnerrors.ErrNotFound) {
				renderUserSessionsPage(w, r, dbc, ad, sh, userID, nil, consoleUserNotFound)
				return
			}
			logger.Err(err).Msg("end user sessions: unable to fetch user")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		n, err := endUserSessions(ctx, logger, dbc, sh.store, ad, userID)
		if err != nil {
			errMsg := consoleEndSessionsFailed
			if errors.Is(err, cdnerrors.ErrNotFound) {
				errMsg = consoleUserNotFound
			} else {
				logger.Err(err).Msg("end user sessions: failed")
			}
			renderUserSessionsPage(w, r, dbc, ad, sh, userID, nil, errMsg)
			return
		}
		msg := fmt.Sprintf("Ended %d session(s) of user '%s'.", n, userData.DisplayName)
		if n == 0 {
			// Not an error: "End all sessions" is offered on an empty
			// list too, and the sessions listed may have timed out or
			// been ended since the page was loaded. Either way none
			// are left, which is what the admin asked for.
			msg = fmt.Sprintf("User '%s' had no active sessions.", userData.DisplayName)
		}

		err = sh.addFlash(ctx, userSessionsFlashCategory(userID), nil, msg)
		if err != nil {
			logger.Err(err).Msg(unableToSetFlashMessage)
			http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
			return
		}

		validatedRedirect(userSessionsPath(userID), w, r, http.StatusSeeOther)
	}
}
