package server

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"text/template"
	"time"
	"unicode"
	"uuid"

	"github.com/SUNET/sunet-cdn-manager/pkg/cdnerrors"
	"github.com/SUNET/sunet-cdn-manager/pkg/cdntypes"
	"github.com/SUNET/sunet-cdn-manager/pkg/components"
	"github.com/SUNET/sunet-cdn-manager/pkg/config"
	"github.com/SUNET/sunet-cdn-manager/pkg/consolesession"
	"github.com/SUNET/sunet-cdn-manager/pkg/managerutils"
	"github.com/SUNET/sunet-cdn-manager/pkg/migrations"
	"github.com/a-h/templ"
	"github.com/caddyserver/certmagic"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"
	"github.com/go-playground/validator/v10"
	"github.com/gorilla/schema"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/httprc/v3/errsink"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/libdns/acmedns"
	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/hlog"
	zlog "github.com/rs/zerolog/log"
	"github.com/spf13/viper"
	"go4.org/netipx"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
	"golang.org/x/time/rate"
)

//go:embed templates
var templateFS embed.FS

// flashMessageKeys lists every flash message category.
var flashMessageKeys = struct {
	apiTokens  consolesession.FlashCategory
	domains    consolesession.FlashCategory
	services   consolesession.FlashCategory
	cacheNodes consolesession.FlashCategory
	l4lbNodes  consolesession.FlashCategory
	nodeGroups consolesession.FlashCategory
	ipNetworks consolesession.FlashCategory
	orgs       consolesession.FlashCategory
	users      consolesession.FlashCategory
}{
	apiTokens:  "api_tokens",
	domains:    "domains",
	services:   "services",
	cacheNodes: "cache_nodes",
	l4lbNodes:  "l4lb_nodes",
	nodeGroups: "node_groups",
	ipNetworks: "ip_networks",
	orgs:       "orgs",
	users:      "users",
}

// userEditFlashCategory is the flash category of the edit page of userID.
// The user id is part of the category, so a confirmation for one user's
// page is not taken by another user's page loaded in between, e.g. in
// another tab.
func userEditFlashCategory(userID pgtype.UUID) consolesession.FlashCategory {
	return consolesession.FlashCategory("user_edit:" + userID.String())
}

const (
	// https://www.postgresql.org/docs/current/errcodes-appendix.html
	// unique_violation: 23505
	pgUniqueViolation = "23505"
	// check_violation: 23514
	pgCheckViolation = "23514"
	// foreign_key_violation: 23503
	pgForeignKeyViolation = "23503"
	// exclusion_violation: 23P01
	pgExclusionViolation = "23P01"

	consolePath                      = "/console"
	consoleSuperuserCacheNodes       = "/console/superuser/cache-nodes"
	consoleSuperuserL4LBNodes        = "/console/superuser/l4lb-nodes"
	consoleSuperuserNodeGroups       = "/console/superuser/node-groups"
	consoleSuperuserOrgs             = "/console/superuser/orgs"
	consoleSuperuserIPNetworks       = "/console/superuser/ip-networks"
	consoleSuperuserUsers            = "/console/superuser/users"
	apiV1OrgPath                     = "/v1/orgs/{org}"
	orgNotFound                      = "organization not found"
	orgClientCredentialsNotFound     = "organization client credentials not found"
	api403String                     = "not allowed to access resource"
	api403DeleteString               = "not allowed to delete resource"
	cacheNodeNotFound                = "cache node not found"
	l4lbNodeNotFound                 = "l4lb node not found"
	nodeGroupNotFound                = "node group not found"
	ipNetworkNotFound                = "ip network not found"
	serviceNotFound                  = "service not found"
	serviceVersionNotFound           = "service or version not found"
	consoleAlreadyExists             = "already exists"
	consoleOrgDoesNotExist           = "Selected organization does not exist"
	consoleTooManyOrgs               = "At most 100 organizations can be selected"
	consoleRoleDoesNotExist          = "Selected role does not exist"
	validationNotDNSLabel            = "not a valid DNS label"
	validationNotFQDN                = "not a valid FQDN"
	validationMinZero                = "must be 0 or greater"
	consoleAPITokensTitle            = "API Tokens"
	consoleCacheNodesTitle           = "Cache nodes"
	consoleCacheNodeNotFound         = "Cache node not found"
	consoleNotAllowedModifyCacheNode = "Not allowed to modify cache node"
	consoleL4LBNodesTitle            = "L4LB nodes"
	consoleL4LBNodeNotFound          = "L4LB node not found"
	consoleNotAllowedModifyL4LBNode  = "Not allowed to modify L4LB node"
	consoleNotAllowedDeleteAPIToken  = "Not allowed to delete API token"
	consoleOrgNotFound               = "Organization not found"
	consoleOrgValidationFailed       = "org name validation failed"
	consoleServiceQuotaBelowUsage    = "Cannot be lower than the current number of services"
	consoleDomainQuotaBelowUsage     = "Cannot be lower than the current number of domains"
	consoleTokenQuotaBelowUsage      = "Cannot be lower than the current number of client tokens"
	consoleQuotaNotNumber            = "Must be a whole number 0 or greater"
	consoleDeleteRequiresSuperuser   = "Service deletion requires an operator. You can disable a service yourself, which takes it offline and clears its cache, but a disabled service keeps its IP addresses, UID range and quota slot. Only deletion releases those, and only an operator can delete. Contact an administrator if this service should be removed."
	consoleServiceNotFound           = "Service not found"
	consoleActivationFailed          = "Service version activation failed"
	consoleDeleteNeedsDisabled       = "This service must be disabled before it can be deleted. Disable it first, then delete it."
	consoleNodeGroupNotFound         = "Node group not found"
	consoleIPNetworksTitle           = "IP networks"
	consoleIPNetworkNotFound         = "IP network not found"
	consoleUsersTitle                = "Users"
	consoleEditUserTitleFmt          = "Edit user: %s"
	consoleUserNotFound              = "The specified user was not found."
	consoleNotAllowedDeleteSelf      = "You cannot delete your own account."
	consolePasswordLocalOnly         = "Password management is only available for local users."
	consolePasswordMismatch          = "Passwords do not match."
	consolePasswordTooShort          = "Password must be at least 15 characters."
	consolePasswordTooLong           = "Password must be at most 64 characters."
	consolePasswordConfirmRequired   = "Please confirm the password." // #nosec G101 -- User-facing validation message, not a credential
	consolePasswordResetFailed       = "Password reset failed."       // #nosec G101 -- User-facing error message, not a credential
	consoleServerBusy                = "Server busy, try again shortly."
	consoleCreateUserRenderErr       = "unable to render create user page"
	consoleEditUserRenderErr         = "unable to render edit user page"
	consoleUsersRenderErr            = "unable to render users page"
	consoleHomeRenderErr             = "unable to render console home page"
	consoleNeedOrgMembershipMsg      = "not allowed to view this page, you need to be a member of an organization"

	// Sent with 429 and 503 responses from login and password checks
	headerRetryAfter = "Retry-After"

	headerContentType    = "Content-Type"
	contentTypeHTML      = "text/html; charset=utf-8"
	contentTypeTextPlain = "text/plain; charset=utf-8"

	// Timeout for HTTP requests to keycloak: OIDC discovery and login,
	// and creating and deleting org client credentials
	keycloakTimeout = 15 * time.Second

	// Timeout for HTTP requests to the VCL validator
	vclValidatorTimeout = 15 * time.Second

	// Used for TXT domain verification
	sunetTxtTag       = "token"
	sunetTxtSeparator = "="
	sunetTxtPrefix    = sunetTxtTag + sunetTxtSeparator

	// The expected "aud" set in JWts sent as access tokens to the API
	jwtAudience = "sunet-cdn-manager"
	// The client-scope used for adding the above "aud" via a mapper
	clientScopeName = "sunet-cdn-manager-aud"

	// Some default roles
	userRole = "user"
	nodeRole = "node"

	// Limit console form posting to 4 MiB (must accommodate a 1 MiB
	// VCL template with URL-encoding expansion up to ~3x plus other
	// form fields)
	formMaxSize = 4 * 1024 * 1024

	keycloakPath         = "/oidc/keycloak"
	keycloakCallbackPath = keycloakPath + "/callback"
)

const (
	consoleServiceVersionQuotaBelowUsage = "Cannot be lower than the current number of service versions"
	consoleServiceVersionQuotaFailed     = "Version quota update failed"
)

var (
	// Set a Decoder instance as a package global, because it caches
	// meta-data about structs, and an instance can be shared safely.
	schemaDecoder = schema.NewDecoder()

	// use a single instance of Validate, it caches struct info
	validate = validator.New(validator.WithRequiredStructEnabled())

	// originGroupNamePattern mirrors the API's huma "pattern" tag for
	// InputConditionalOriginGroup.Name / InputDefaultOriginGroup.Name
	// (^[a-z]([-a-z0-9]*[a-z0-9])?$). The console form type
	// (cdntypes.CreateServiceVersionConditionalGroup.Name) only enforces
	// min/max length via go-playground validator tags, so without this
	// check a name like "My Group" would pass validate.Struct, reach VCL
	// generation, and surface as a raw vinyl compiler error instead of
	// a clean form re-render. See mapCreateServiceVersionForm.
	originGroupNamePattern = regexp.MustCompile(`^[a-z]([-a-z0-9]*[a-z0-9])?$`)

	validNetworkFamilies = map[int]struct{}{
		4: {},
		6: {},
	}
)

type vclValidatorClient struct {
	url    *url.URL
	client *http.Client
}

func newVclValidator(u *url.URL) *vclValidatorClient {
	c := &http.Client{
		Timeout: vclValidatorTimeout,
	}

	return &vclValidatorClient{
		url:    u,
		client: c,
	}
}

func (vclValidator *vclValidatorClient) validateServiceVersionConfig(ctx context.Context, confTemplates configTemplates, iSvc cdntypes.InputServiceVersion) error {
	err := validate.Struct(iSvc)
	if err != nil {
		if validationErrors, ok := err.(validator.ValidationErrors); ok {
			for _, fieldError := range validationErrors {
				switch fieldError.StructField() {
				case "VCLTemplate":
					switch fieldError.Tag() {
					case "min":
						return cdnerrors.NewValidationError("vcl_template must not be empty")
					case "max":
						return cdnerrors.NewValidationError("vcl_template exceeds maximum size")
					}
				case "Domains":
					return cdnerrors.NewValidationError("at least one domain is required")
				case "Origins":
					return cdnerrors.NewValidationError("every origin group needs at least one origin")
				case "Name":
					return cdnerrors.NewValidationError("every origin group needs a valid name")
				case "Condition":
					return cdnerrors.NewValidationError("conditional origin groups must have a non-empty condition")
				}
			}
		}
		return cdnerrors.ErrUnprocessable
	}

	if err := validateOriginGroupInput(&iSvc.DefaultOriginGroup, iSvc.ConditionalOriginGroups); err != nil {
		return err
	}

	originGroups, origins := ephemeralOriginGroupConfig(iSvc.ConditionalOriginGroups, iSvc.DefaultOriginGroup)

	vcl, err := generateCompleteVcl(confTemplates, originGroups, origins, iSvc.VCLTemplate)
	if err != nil {
		return fmt.Errorf("unable to generate vcl from svc: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, vclValidator.url.String(), strings.NewReader(vcl))
	if err != nil {
		return fmt.Errorf("unable to create svc validation request: %w", err)
	}
	req.Header.Set(headerContentType, contentTypeTextPlain)

	resp, err := vclValidator.client.Do(req) // #nosec G704 -- The URL comes from server config, not user input, so not susceptible to SSRF
	if err != nil {
		return fmt.Errorf("svc validation request failed: %w", err)
	}
	defer resp.Body.Close()

	// sunet-vcl-validator returns 422 if vinyld did not like the VCL content
	if resp.StatusCode == http.StatusUnprocessableEntity {
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return errors.New("unable to ready response body for invalid VCL")
		}

		return cdnerrors.NewValidationError(string(body))
	}

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unknown validation error: %d", resp.StatusCode)
	}

	return nil
}

// vclLineEndingReplacer converts CRLF and lone CR line endings to LF. CRLF is
// listed first so it is matched before the lone CR.
var vclLineEndingReplacer = strings.NewReplacer("\r\n", "\n", "\r", "\n")

// normalizeVCLLineEndings makes VCL content (templates and origin group
// conditions) use LF line endings only. Browsers submit textarea content with
// CRLF line endings as required by the HTML spec, and API clients may send
// them as well. The database enforces this via the vcl_template_no_cr and
// condition_no_cr constraints.
func normalizeVCLLineEndings(vcl string) string {
	return vclLineEndingReplacer.Replace(vcl)
}

func validateVCLMacros(vclTemplate string) error {
	if len(vclTemplate) == 0 {
		return errors.New("VCL template must not be empty")
	}

	if len(vclTemplate) > cdntypes.VCLTemplateMaxSize {
		return fmt.Errorf("VCL template exceeds maximum size of %d bytes", cdntypes.VCLTemplateMaxSize)
	}

	requiredSet := map[string]bool{}
	for _, name := range cdntypes.VCLRequiredMacros() {
		requiredSet[name] = true
	}

	found := map[string]int{}
	for line := range strings.SplitSeq(vclTemplate, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, cdntypes.VCLMacroPrefix) {
			continue
		}
		macroName := strings.TrimPrefix(trimmed, cdntypes.VCLMacroPrefix)
		macroName = strings.TrimSpace(macroName)
		if macroName == "" {
			return fmt.Errorf("invalid macro: %s has no macro name", cdntypes.VCLMacroPrefix)
		}
		if !requiredSet[macroName] {
			return fmt.Errorf("unknown macro: %s%s", cdntypes.VCLMacroPrefix, macroName)
		}
		found[macroName]++
	}

	for _, name := range cdntypes.VCLRequiredMacros() {
		count := found[name]
		if count == 0 {
			return fmt.Errorf("missing required macro: %s%s", cdntypes.VCLMacroPrefix, name)
		}
		if count > 1 {
			return fmt.Errorf("duplicate macro: %s%s", cdntypes.VCLMacroPrefix, name)
		}
	}

	return nil
}

func setupACME(logger zerolog.Logger, conf config.Config) *tls.Config {
	acmednsProvider := &acmedns.Provider{Configs: map[string]acmedns.DomainConfig{}}

	for domain, domainSettings := range conf.AcmeDNS {
		logger.Info().Msgf("configuring acme-dns settings for domain '%s'", domain)
		acmednsProvider.Configs[domain] = acmedns.DomainConfig{
			Username:   domainSettings.Username,
			Password:   domainSettings.Password,
			Subdomain:  domainSettings.Subdomain,
			FullDomain: domainSettings.FullDomain,
			ServerURL:  domainSettings.ServerURL,
		}
	}

	// Enable DNS challenge
	certmagic.DefaultACME.DNS01Solver = &certmagic.DNS01Solver{
		DNSProvider: acmednsProvider,
	}

	if !conf.CertMagic.LetsEncryptProd {
		logger.Info().Msg("using LetsEncrypt Staging CA, TLS certificates will not be trusted")
		certmagic.DefaultACME.CA = certmagic.LetsEncryptStagingCA
	}

	// read and agree to your CA's legal documents
	certmagic.DefaultACME.Agreed = true

	// provide an email address
	certmagic.DefaultACME.Email = conf.CertMagic.Email

	// Use custom data directory for cert storage if supplied
	if conf.CertMagic.DataDir != "" {
		logger.Info().Str("data-dir", conf.CertMagic.DataDir).Msg("using certmagic data dir from config")
		certmagic.Default.Storage = &certmagic.FileStorage{
			Path: conf.CertMagic.DataDir,
		}
	}

	// CertMagic logs through zap, route it to our logger so the output
	// matches the rest of the application. Both the config and the ACME
	// issuer have their own logger. Must be set before certmagic.TLS()
	// since that creates the copies that start background maintenance.
	zapLogger := newZapLogger(logger)
	certmagic.Default.Logger = zapLogger
	certmagic.DefaultACME.Logger = zapLogger

	tlsConfig, err := certmagic.TLS(conf.CertMagic.Domains)
	if err != nil {
		logger.Fatal().
			Err(err).
			Msgf("cannot create tlsconfig")
	}

	return tlsConfig
}

// Small struct that implements io.Writer so we can pass it to net/http server
// for error logging
type zerologErrorWriter struct {
	logger *zerolog.Logger
}

func (zew *zerologErrorWriter) Write(p []byte) (n int, err error) {
	zew.logger.Error().Msg(strings.TrimSuffix(string(p), "\n"))
	return len(p), nil
}

func rootHandler(w http.ResponseWriter, r *http.Request) {
	validatedRedirect(consolePath, w, r, http.StatusFound)
}

const (
	consoleMissingAuthData           = "console: request context missing AuthData"
	consoleMissingSessionData        = "console: request context missing session data"
	consoleMissingServicePath        = "console: missing service path in URL"
	consoleMissingOrgPath            = "console: missing org path in URL"
	consoleMissingDomainPath         = "console: missing domain path in URL"
	consoleMissingOrgParam           = "console: missing org parameter in URL"
	consoleMissingOrgQueryParam      = "missing 'org' query parameter"
	consoleMissingServiceQueryParam  = "missing 'service' query parameter"
	unableToSetFlashMessage          = "unable to set flash message"
	consoleServiceOrgRedirect        = "/console/org/%s/services/%s"
	consoleServicesOrgRedirect       = "/console/org/%s/services"
	consoleDomainListReRenderErr     = "domains console: unable to fetch domain list for re-render"
	consoleAPITokenListReRenderErr   = "api-tokens console: unable to fetch API token list for re-render" // #nosec G101 -- Not a hardcoded credential
	consoleCacheNodeListReRenderErr  = "cache nodes console: unable to fetch cache node list for re-render"
	consoleNodeGroupsReRenderErr     = "cache nodes console: unable to fetch node groups for re-render"
	consoleL4LBNodeListReRenderErr   = "l4lb nodes console: unable to fetch L4LB node list for re-render"
	consoleL4LBNodeGroupsReRenderErr = "l4lb nodes console: unable to fetch node groups for re-render"
	consoleServicesServiceRenderErr  = "unable to render services page with service error"
	consoleServiceRenderErr          = "unable to render service error page"
	consoleDashboardRenderErr        = "unable to render dashboard error page"
	consoleCreateAPITokenRenderErr   = "unable to render create api token error page"
	consoleCreateDomainRenderErr     = "unable to render create domain error page"
	consoleCreateServiceRenderErr    = "unable to render create service error page"
)

func consoleDashboardHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		sh, ok := ctx.Value(sessionHandleKey{}).(*sessionHandle)
		if !ok {
			logger.Error().Msg(consoleMissingSessionData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		if ad.Username == nil {
			logger.Error().Msg("consoleDashboardHandler: ad.Username is not set")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		redirectToOrg := func(orgName string) {
			orgConsole, err := url.JoinPath(consolePath, "org", url.PathEscape(orgName))
			if err != nil {
				logger.Err(err).Msg("unable to create org console path")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			validatedRedirect(orgConsole, w, r, http.StatusSeeOther)
		}

		if ad.Superuser {
			// If the superuser is also a member of exactly one org and
			// has not yet interacted with the org switcher, redirect to
			// that org's dashboard so they land on a useful page rather
			// than the generic "select an organization" prompt. This
			// fires on every fresh login since logout destroys the
			// session. A superuser in several orgs has no obvious org
			// to land on and gets the prompt. We check org_selected
			// (not the selected org) to distinguish "never selected"
			// from "explicitly unselected via OrgNotSelected".
			if len(ad.Orgs) == 1 && !sh.orgSelected {
				org := ad.Orgs[0]
				if err := sh.setSelectedOrg(ctx, &org.ID); err != nil {
					logger.Err(err).Msg("unable to store default selected org")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				redirectToOrg(org.Name)
				return
			}
			err := renderConsolePage(ctx, dbc, w, r, ad, "Dashboard", sh.selectedOrgName, components.Dashboard(cdntypes.DashboardData{ResourceAccess: true}))
			if err != nil {
				logger.Err(err).Msg(consoleHomeRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		} else if org := consoleSidebarOrg(ad, sh); org != "" {
			// A user with orgs has nothing to do without one, so they go
			// to the org picked in the switcher, or else their first org
			// by name. No selection is stored, consoleSidebarOrg makes
			// the same choice wherever the sidebar needs it.
			redirectToOrg(org)
		} else {
			logger.Error().Str("username", *ad.Username).Msg("user is not superuser or belonging to an organization")
			err := renderConsolePage(ctx, dbc, w, r, ad, "Dashboard", "", components.Dashboard(cdntypes.DashboardData{ResourceAccess: false}))
			if err != nil {
				logger.Err(err).Msg("unable to render console home page for user without access")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			return
		}
	}
}

// We protect against CSRF by using http.CrossOriginProtection middleware. That
// middleware tries to verify "fetch metadata" present in headers for all browsers
// since 2023 and potentially falling back to Origin header checks. Since this
// is an app that does not expect to cater to existing users lets go one step
// further and outright reject requests that are missing the expected fetch
// metadata header so an old browser would not work at all rather than possibly
// allowing a CSRF attack against this app.
type strictFetchMetadataMiddleware struct{}

func (*strictFetchMetadataMiddleware) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			// Safe methods are always allowed the same way
			// http.CrossOriginProtection does it.
			next.ServeHTTP(w, r)
			return
		}

		if r.Header.Get("Sec-Fetch-Site") == "" {
			http.Error(w, "request is missing the Sec-Fetch-Site header, do you need to update your browser?", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// securityHeadersMiddleware sets response headers that harden every
// response, including static files, API responses and 404s.
//
// Strict-Transport-Security is sent unconditionally because the server only
// listens for HTTPS, so there is no plain HTTP response to keep it from. It
// makes browsers refuse plain HTTP and certificate warning click-through for
// the host for two years. It is not marked for preload since that is a
// commitment for the whole registered domain, made outside this app.
//
// The page must never be framed by another site (clickjacking), so
// frame-ancestors 'none' is sent along with X-Frame-Options for browsers
// that predate CSP level 2. The rest of the CSP only restricts things the
// app does not use, so it can not break the console. A handler may replace
// the CSP with a stricter one of its own, like the Huma API docs page does.
//
// Cross-Origin-Opener-Policy keeps pages from other origins that open the
// console, or that the console opens, from getting a handle to its window.
// Logins move between the app and the OIDC provider with full page
// redirects, never popups, so nothing needs the handle.
func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'; base-uri 'none'; object-src 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func getOrgDashboardData(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, org orgIdentifier) (cdntypes.DashboardData, error) {
	var serviceQuota, servicesUsed, domainQuota, domainsUsed, clientTokenQuota, clientTokensUsed int64
	var serviceVersions []cdntypes.ServiceVersionUsage

	// Must be either superuser or a member of an org
	if scopeOf(ad).hasNoAccess() {
		return cdntypes.DashboardData{}, cdnerrors.ErrForbidden
	}

	// If not a superuser make sure the queried org is one of the caller's orgs
	if !ad.Superuser && !ad.MemberOf(org.id) {
		return cdntypes.DashboardData{}, cdnerrors.ErrForbidden
	}

	err := pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		err := tx.QueryRow(
			ctx,
			`SELECT
			   orgs.service_quota,
			   (SELECT COUNT(*) FROM services WHERE services.org_id = orgs.id),
			   orgs.domain_quota,
			   (SELECT COUNT(*) FROM domains WHERE domains.org_id = orgs.id AND domains.time_retired IS NULL),
			   orgs.client_token_quota,
			   (SELECT COUNT(*) FROM org_keycloak_client_credentials WHERE org_keycloak_client_credentials.org_id = orgs.id)
			 FROM orgs WHERE id=$1`,
			org.id,
		).Scan(
			&serviceQuota,
			&servicesUsed,
			&domainQuota,
			&domainsUsed,
			&clientTokenQuota,
			&clientTokensUsed,
		)
		if err != nil {
			return fmt.Errorf("unable to get quota usage: %w", err)
		}

		// Same transaction so the per-service counts are consistent with
		// the org-level numbers above.
		rows, err := tx.Query(
			ctx,
			`SELECT id, name, (SELECT count(*) FROM service_versions WHERE service_id = services.id), version_quota, time_disabled IS NOT NULL FROM services WHERE org_id = $1 ORDER BY name`,
			org.id,
		)
		if err != nil {
			return fmt.Errorf("unable to query service version usage: %w", err)
		}
		serviceVersions, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (cdntypes.ServiceVersionUsage, error) {
			var u cdntypes.ServiceVersionUsage
			err := row.Scan(&u.ID, &u.Name, &u.Used, &u.Quota, &u.Disabled)
			return u, err
		})
		if err != nil {
			return fmt.Errorf("unable to read service version usage: %w", err)
		}

		return nil
	})
	if err != nil {
		return cdntypes.DashboardData{}, fmt.Errorf("getOrgDashboardData transaction failed: %w", err)
	}

	return cdntypes.DashboardData{
		ResourceAccess:   true,
		OrgDashboard:     true,
		OrgName:          org.name,
		ServiceVersions:  serviceVersions,
		ServiceUsed:      servicesUsed,
		ServiceQuota:     serviceQuota,
		DomainUsed:       domainsUsed,
		DomainQuota:      domainQuota,
		ClientCredsUsed:  clientTokensUsed,
		ClientCredsQuota: clientTokenQuota,
	}, nil
}

func consoleOrgDashboardHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			logger.Error().Msg(consoleMissingOrgPath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		// Unknown and out-of-scope orgs both end up on the same page here,
		// so from this point on orgIdent is an org the caller may see.
		orgIdent, err := resolveConsoleOrg(ctx, dbc, ad, orgName)
		if err != nil {
			renderConsoleOrgUnavailable(ctx, logger, dbc, w, r, ad, "Dashboard", err, consoleDashboardRenderErr)
			return
		}

		if ad.Username == nil {
			logger.Error().Msg("consoleOrgDashboardHandler: ad.Username is not set")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		dashData, err := getOrgDashboardData(ctx, dbc, ad, orgIdent)
		if err != nil {
			switch {
			case errors.Is(err, cdnerrors.ErrForbidden), errors.Is(err, cdnerrors.ErrNotFound):
				renderConsoleOrgUnavailable(ctx, logger, dbc, w, r, ad, "Dashboard", err, consoleDashboardRenderErr)
			default:
				logger.Err(err).Msg("consoleOrgDashboardHandler: db request for looking up dashboard data failed")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		err = renderConsolePage(ctx, dbc, w, r, ad, "Dashboard", orgIdent.name, components.Dashboard(dashData))
		if err != nil {
			logger.Err(err).Msg(consoleHomeRenderErr)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}
}

func consoleDomainsHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		sh, ok := ctx.Value(sessionHandleKey{}).(*sessionHandle)
		if !ok {
			logger.Error().Msg(consoleMissingSessionData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			logger.Error().Msg(consoleMissingOrgPath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		orgIdent, err := resolveConsoleOrg(ctx, dbc, ad, orgName)
		if err != nil {
			renderConsoleOrgUnavailable(ctx, logger, dbc, w, r, ad, "Domains", err, "unable to render domains error page")
			return
		}

		domains, err := selectDomains(ctx, dbc, ad, orgIdent.id.String())
		if err != nil {
			if errors.Is(err, cdnerrors.ErrForbidden) || errors.Is(err, cdnerrors.ErrNotFound) {
				renderConsoleOrgUnavailable(ctx, logger, dbc, w, r, ad, "Domains", err, "unable to render domains error page")
				return
			}
			logger.Err(err).Msg("domains console: database lookup failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		// If someone has been redirected from domain creation we will
		// have a flash message to tell the user so.
		flashMessageStrings, err := sh.popOrgFlashes(ctx, flashMessageKeys.domains, orgIdent.id)
		if err != nil {
			logger.Err(err).Msg("domains console: reading flash messages failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		err = renderConsolePage(ctx, dbc, w, r, ad, "Domains", orgIdent.name, components.DomainsContent(orgIdent.name, domains, sunetTxtTag, sunetTxtSeparator, flashMessageStrings, ""))
		if err != nil {
			logger.Err(err).Msg("unable to render domains page")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}
}

func consoleDomainDeleteHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		sh, ok := ctx.Value(sessionHandleKey{}).(*sessionHandle)
		if !ok {
			logger.Error().Msg(consoleMissingSessionData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgParam := chi.URLParam(r, "org")
		if orgParam == "" {
			logger.Error().Msg(consoleMissingOrgPath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		orgIdent, err := resolveConsoleOrg(ctx, dbc, ad, orgParam)
		if err != nil {
			renderConsoleOrgUnavailable(ctx, logger, dbc, w, r, ad, "Domains", err, "unable to render domains page with org error")
			return
		}

		domainName := chi.URLParam(r, "domain")
		if domainName == "" {
			logger.Error().Msg(consoleMissingDomainPath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		// domainName may be the domain id, so the flash message uses the
		// returned FQDN.
		fqdn, err := deleteDomain(ctx, logger, dbc, ad, domainName, orgIdent.id.String())
		if err != nil {
			var errorMessage string
			switch {
			case errors.Is(err, cdnerrors.ErrNotFound):
				logger.Err(err).Msg("domains console: domain not found")
				errorMessage = "Domain not found"
			default:
				logger.Err(err).Msg("domains console: domain deletion failed")
				errorMessage = consoleErrorMessage(err, "Domain deletion failed")
			}
			// Treat ErrForbidden/ErrNotFound as non-fatal: the user may lack access to this
			// org's domains, but we can still render the error message with an empty list.
			domains, listErr := selectDomains(ctx, dbc, ad, orgIdent.id.String())
			if listErr != nil && !errors.Is(listErr, cdnerrors.ErrForbidden) && !errors.Is(listErr, cdnerrors.ErrNotFound) {
				logger.Err(listErr).Msg(consoleDomainListReRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, "Domains", orgIdent.name, components.DomainsContent(orgIdent.name, domains, sunetTxtTag, sunetTxtSeparator, nil, errorMessage))
			if renderErr != nil {
				logger.Err(renderErr).Msg("unable to render domains page with delete error")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		err = sh.addFlash(ctx, flashMessageKeys.domains, &orgIdent.id, fmt.Sprintf("Domain '%s' deleted!", fqdn))
		if err != nil {
			logger.Err(err).Msg(unableToSetFlashMessage)
			http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
			return
		}

		// Use StatusSeeOther (303) here to make htmx hx-delete AJAX
		// request replace original DELETE method with GET when
		// following the redirect.
		redirectURL, err := url.JoinPath(consolePath, "org", url.PathEscape(orgIdent.name), "domains")
		if err != nil {
			logger.Err(err).Msg("domains console: unable to create redirect URL")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		validatedRedirect(redirectURL, w, r, http.StatusSeeOther)
	}
}

func consoleDomainRetireHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		sh, ok := ctx.Value(sessionHandleKey{}).(*sessionHandle)
		if !ok {
			logger.Error().Msg(consoleMissingSessionData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgParam := chi.URLParam(r, "org")
		if orgParam == "" {
			logger.Error().Msg(consoleMissingOrgPath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		orgIdent, err := resolveConsoleOrg(ctx, dbc, ad, orgParam)
		if err != nil {
			renderConsoleOrgUnavailable(ctx, logger, dbc, w, r, ad, "Domains", err, "unable to render domains page with org error")
			return
		}

		domainName := chi.URLParam(r, "domain")
		if domainName == "" {
			logger.Error().Msg(consoleMissingDomainPath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		// domainName may be the domain id, so the flash message uses the
		// returned FQDN.
		fqdn, err := retireDomain(ctx, logger, dbc, ad, domainName, orgIdent.id.String())
		if err != nil {
			var errorMessage string
			switch {
			case errors.Is(err, cdnerrors.ErrNotFound):
				logger.Err(err).Msg("domains console: domain not found")
				errorMessage = "Domain not found"
			default:
				logger.Err(err).Msg("domains console: domain retirement failed")
				errorMessage = consoleErrorMessage(err, "Domain retirement failed")
			}
			// Treat ErrForbidden/ErrNotFound as non-fatal: the user may lack access to this
			// org's domains, but we can still render the error message with an empty list.
			domains, listErr := selectDomains(ctx, dbc, ad, orgIdent.id.String())
			if listErr != nil && !errors.Is(listErr, cdnerrors.ErrForbidden) && !errors.Is(listErr, cdnerrors.ErrNotFound) {
				logger.Err(listErr).Msg(consoleDomainListReRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, "Domains", orgIdent.name, components.DomainsContent(orgIdent.name, domains, sunetTxtTag, sunetTxtSeparator, nil, errorMessage))
			if renderErr != nil {
				logger.Err(renderErr).Msg("unable to render domains page with retire error")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		err = sh.addFlash(ctx, flashMessageKeys.domains, &orgIdent.id, fmt.Sprintf("Domain '%s' retired!", fqdn))
		if err != nil {
			logger.Err(err).Msg(unableToSetFlashMessage)
			http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
			return
		}

		// Use StatusSeeOther (303) so the redirect after the htmx
		// hx-post request is followed with GET.
		redirectURL, err := url.JoinPath(consolePath, "org", url.PathEscape(orgIdent.name), "domains")
		if err != nil {
			logger.Err(err).Msg("domains console: unable to create redirect URL")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		validatedRedirect(redirectURL, w, r, http.StatusSeeOther)
	}
}

func consoleAPITokensHandler(dbc *dbConn, tokenURL *url.URL, serverURL *url.URL) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		sh, ok := ctx.Value(sessionHandleKey{}).(*sessionHandle)
		if !ok {
			logger.Error().Msg(consoleMissingSessionData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			logger.Error().Msg(consoleMissingOrgPath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		orgIdent, err := resolveConsoleOrg(ctx, dbc, ad, orgName)
		if err != nil {
			renderConsoleOrgUnavailable(ctx, logger, dbc, w, r, ad, consoleAPITokensTitle, err, "unable to render api tokens error page")
			return
		}

		orgClientCreds, err := selectSafeOrgClientCredentials(ctx, dbc, orgIdent.id.String(), ad)
		if err != nil {
			switch {
			case errors.Is(err, cdnerrors.ErrForbidden), errors.Is(err, cdnerrors.ErrNotFound):
				renderConsoleOrgUnavailable(ctx, logger, dbc, w, r, ad, consoleAPITokensTitle, err, "unable to render api tokens error page")
			default:
				logger.Err(err).Msg("api tokens console: database lookup failed")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		// If someone has been redirected from api token creation we will
		// have a flash message to tell the user so.
		flashMessageStrings, err := sh.popOrgFlashes(ctx, flashMessageKeys.apiTokens, orgIdent.id)
		if err != nil {
			logger.Err(err).Msg("consoleAPITokensHandler: reading flash messages failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		err = renderConsolePage(ctx, dbc, w, r, ad, consoleAPITokensTitle, orgIdent.name, components.APITokensContent(orgIdent.name, orgClientCreds, flashMessageStrings, tokenURL, serverURL, ""))
		if err != nil {
			logger.Err(err).Msg("unable to render api-tokens page")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}
}

func consoleAPITokenDeleteHandler(dbc *dbConn, clientCredAEADs []cipher.AEAD, kccm *keycloakClientManager, tokenURL *url.URL, serverURL *url.URL) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		sh, ok := ctx.Value(sessionHandleKey{}).(*sessionHandle)
		if !ok {
			logger.Error().Msg(consoleMissingSessionData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgParam := chi.URLParam(r, "org")
		if orgParam == "" {
			logger.Error().Msg(consoleMissingOrgPath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		orgIdent, err := resolveConsoleOrg(ctx, dbc, ad, orgParam)
		if err != nil {
			renderConsoleOrgUnavailable(ctx, logger, dbc, w, r, ad, consoleAPITokensTitle, err, "unable to render api-tokens page with org error")
			return
		}

		apiTokenName := chi.URLParam(r, "api-token")
		if apiTokenName == "" {
			logger.Error().Msg("console: missing api-token name in URL")
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		_, err = deleteOrgClientCredential(ctx, logger, dbc, clientCredAEADs, ad, kccm, orgIdent.id.String(), apiTokenName)
		if err != nil {
			var errorMessage string
			switch {
			case errors.Is(err, cdnerrors.ErrForbidden):
				logger.Err(err).Msg("api-tokens console: not authorized to delete API token")
				errorMessage = consoleNotAllowedDeleteAPIToken
			case errors.Is(err, cdnerrors.ErrNotFound):
				logger.Err(err).Msg("api-tokens console: API token not found")
				errorMessage = "API token not found"
			default:
				logger.Err(err).Msg("API token console: API token deletion failed")
				errorMessage = "API token deletion failed"
			}
			// Treat ErrNotFound/ErrForbidden as non-fatal: the user may lack access to this
			// org's credentials, but we can still render the error message with an empty list.
			creds, listErr := selectSafeOrgClientCredentials(ctx, dbc, orgIdent.id.String(), ad)
			if listErr != nil && !errors.Is(listErr, cdnerrors.ErrNotFound) && !errors.Is(listErr, cdnerrors.ErrForbidden) {
				logger.Err(listErr).Msg(consoleAPITokenListReRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, consoleAPITokensTitle, orgIdent.name, components.APITokensContent(orgIdent.name, creds, nil, tokenURL, serverURL, errorMessage))
			if renderErr != nil {
				logger.Err(renderErr).Msg("unable to render api-tokens page with delete error")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		err = sh.addFlash(ctx, flashMessageKeys.apiTokens, &orgIdent.id, fmt.Sprintf("API token '%s' deleted!", apiTokenName))
		if err != nil {
			logger.Err(err).Msg(unableToSetFlashMessage)
			http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
			return
		}

		// Use StatusSeeOther (303) here to make htmx hx-delete AJAX
		// request replace original DELETE method with GET when
		// following the redirect.
		redirectURL, err := url.JoinPath(consolePath, "org", url.PathEscape(orgIdent.name), "api-tokens")
		if err != nil {
			logger.Err(err).Msg("api-tokens console: unable to create redirect URL")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		validatedRedirect(redirectURL, w, r, http.StatusSeeOther)
	}
}

func parseLimitedForm(w http.ResponseWriter, r *http.Request, maxSize int64) error {
	// G120: Parsing form data without limiting request body size can allow memory exhaustion (use http.MaxBytesReader) (gosec)
	r.Body = http.MaxBytesReader(w, r.Body, maxSize)
	err := r.ParseForm()
	if err != nil {
		if mbe, ok := errors.AsType[*http.MaxBytesError](err); ok {
			http.Error(w, mbe.Error(), http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		}
	}
	return err
}

func consoleCreateAPITokenHandler(dbc *dbConn, clientCredAEAD cipher.AEAD, kccm *keycloakClientManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		title := "Add API token"

		sh, ok := ctx.Value(sessionHandleKey{}).(*sessionHandle)
		if !ok {
			logger.Error().Msg(consoleMissingSessionData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			logger.Error().Msg(consoleMissingOrgPath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		orgIdent, err := resolveConsoleOrg(ctx, dbc, ad, orgName)
		if err != nil {
			renderConsoleOrgUnavailable(ctx, logger, dbc, w, r, ad, title, err, consoleCreateAPITokenRenderErr)
			return
		}

		switch r.Method {
		case http.MethodGet:
			err := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.CreateAPITokenContent(orgIdent.name, components.APITokenData{}))
			if err != nil {
				logger.Err(err).Msg("unable to render api-token creation page in GET")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse create-api-token POST form")
				return
			}

			formData := createAPITokenForm{}

			err = schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST create-api-token form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			apiTokenData := components.APITokenData{
				Name:        formData.Name,
				Description: formData.Description,
			}

			err = validate.Struct(formData)
			if err != nil {
				validationErrors := err.(validator.ValidationErrors)
				for _, fieldError := range validationErrors {
					switch fieldError.StructField() {
					case "Name":
						if fieldError.Tag() == "dns_rfc1035_label" {
							apiTokenData.Errors.Name = validationNotDNSLabel
						} else {
							apiTokenData.Errors.Name = fieldError.Error()
						}
					case "Description":
						apiTokenData.Errors.Description = fieldError.Error()
					}
				}
				logger.Err(err).Msg("unable to validate POST create-api-token form data")
				err := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.CreateAPITokenContent(orgIdent.name, apiTokenData))
				if err != nil {
					logger.Err(err).Msg("unable to render api-token creation page in POST")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				return
			}

			newClientCred, err := insertOrgClientCredential(ctx, logger, dbc, formData.Name, formData.Description, orgIdent.id.String(), ad, kccm, clientCredAEAD)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrAlreadyExists) {
					apiTokenData.Errors.Name = cdnerrors.ErrAlreadyExists.Error()
				} else {
					logger.Err(err).Msg("unable to insert API token")
					apiTokenData.Errors.ServerError = consoleErrorMessage(err, "unable to insert API token")
				}
				err := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.CreateAPITokenContent(orgIdent.name, apiTokenData))
				if err != nil {
					logger.Err(err).Msg("unable to render API token creation page after insert error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				return
			}

			err = sh.addFlash(ctx, flashMessageKeys.apiTokens, &orgIdent.id, fmt.Sprintf("API token '%s' added!", formData.Name))
			if err != nil {
				logger.Err(err).Msg(unableToSetFlashMessage)
				http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
				return
			}

			redirectURL, err := url.JoinPath(consolePath, "org", url.PathEscape(orgIdent.name), "api-tokens")
			if err != nil {
				logger.Err(err).Msg("consoleCreateAPITokenHandler: unable to create redirect URL")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}

			err = renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.NewAPITokenContent(orgIdent.name, newClientCred, redirectURL))
			if err != nil {
				logger.Err(err).Msg("consoleCreateAPITokenHandler: unable to render new API token page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for create-api-token handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
	}
}

func consoleServiceDeleteHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		// Service deletion is a superuser action. Checked before any
		// lookup so a non-superuser learns nothing about what exists.
		//
		// The sidebar org comes from consoleSidebarOrg, never from the
		// URL, so this branch cannot reveal whether the named org or
		// service exists.
		if !ad.Superuser {
			logger.Error().Msg("consoleServiceDeleteHandler: service deletion requires a superuser")
			sh, _ := ctx.Value(sessionHandleKey{}).(*sessionHandle)
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, "Delete service", consoleSidebarOrg(ad, sh), components.ConsoleErrorContent(consoleDeleteRequiresSuperuser))
			if renderErr != nil {
				logger.Err(renderErr).Msg("unable to render delete-service forbidden page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			logger.Error().Msg(consoleMissingOrgPath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		serviceName := chi.URLParam(r, "service")
		if serviceName == "" {
			logger.Error().Msg(consoleMissingServicePath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		orgIdent, serviceIdent, err := resolveConsoleService(ctx, dbc, ad, orgName, serviceName)
		if err != nil {
			renderConsoleServiceUnavailable(ctx, logger, dbc, w, r, ad, "Services", consoleServiceNotFound, err, consoleServicesServiceRenderErr)
			return
		}

		title := "Delete service"

		// Collect what deletion will destroy so the confirmation page can
		// state it rather than asking a bare "are you sure".
		var versionCount, uidRangeFirst, uidRangeLast int64
		var timeDisabled *time.Time
		var ipAddresses []netip.Addr
		err = pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
			// As in getServiceVersionCloneData: re-resolve the pinned ids
			// so a service that moved to another org since
			// resolveConsoleService is not described to this caller.
			if _, rErr := resolveService(ctx, tx, ad, serviceIdent.id.String(), orgIdent.id.String(), lockShare); rErr != nil {
				return rErr
			}

			qErr := tx.QueryRow(
				ctx,
				`SELECT
				   (SELECT COUNT(*) FROM service_versions WHERE service_id = services.id),
				   lower(services.uid_range),
				   upper(services.uid_range)-1,
				   services.time_disabled
				 FROM services WHERE id = $1`,
				serviceIdent.id,
			).Scan(&versionCount, &uidRangeFirst, &uidRangeLast, &timeDisabled)
			if qErr != nil {
				return qErr
			}

			orgServiceIPAddrs, sErr := selectServiceIPsForOrgTx(ctx, tx, orgIdent.id)
			if sErr != nil {
				return sErr
			}
			for _, addr := range orgServiceIPAddrs[serviceIdent.id] {
				ipAddresses = append(ipAddresses, addr.Address)
			}
			return nil
		})
		if errors.Is(err, cdnerrors.ErrNotFound) {
			renderConsoleServiceUnavailable(ctx, logger, dbc, w, r, ad, "Services", consoleServiceNotFound, err, consoleServicesServiceRenderErr)
			return
		}
		if err != nil {
			logger.Err(err).Msg("consoleServiceDeleteHandler: unable to collect service deletion details")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		switch r.Method {
		case http.MethodGet:
			// If the service is not currently disabled it is not possible to delete.
			//
			// Reaching this means the page that produced the link is stale: the
			// Delete link only renders for a disabled service, so the service
			// was re-enabled in the meantime. The URL carries the service UUID,
			// so pass the resolved name for the breadcrumb here too.
			if timeDisabled == nil {
				renderErr := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.ConsoleErrorContent(consoleDeleteNeedsDisabled), serviceIdent.name)
				if renderErr != nil {
					logger.Err(renderErr).Msg("unable to render delete-service needs-disabled page")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			err := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.DeleteServiceContent(orgIdent.name, serviceIdent.name, serviceIdent.id.String(), versionCount, ipAddresses, uidRangeFirst, uidRangeLast, nil), serviceIdent.name)
			if err != nil {
				logger.Err(err).Msg("unable to render delete-service page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse delete-service POST form")
				return
			}

			formData := deleteServiceForm{}

			err = schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST delete-service form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			err = validate.Struct(formData)
			if err != nil {
				logger.Err(err).Msg("unable to validate POST delete-service form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			// Delete by the resolved UUID rather than the name.
			// The name is what the user must type, but we would
			// not want to mistakenly delete replacement service
			// with the same name.
			_, err = deleteService(ctx, logger, dbc, orgIdent.id.String(), serviceIdent.id.String(), formData.ConfirmName, ad)
			if err != nil {
				logger.Err(err).Msg("service deletion failed")
				renderErr := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.DeleteServiceContent(orgIdent.name, serviceIdent.name, serviceIdent.id.String(), versionCount, ipAddresses, uidRangeFirst, uidRangeLast, err), serviceIdent.name)
				if renderErr != nil {
					logger.Err(renderErr).Msg("unable to render delete-service page on failure")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			validatedRedirect(fmt.Sprintf(consoleServicesOrgRedirect, orgIdent.name), w, r, http.StatusFound)
		default:
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		}
	}
}

func consoleServicesHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		sh, ok := ctx.Value(sessionHandleKey{}).(*sessionHandle)
		if !ok {
			logger.Error().Msg(consoleMissingSessionData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			logger.Error().Msg(consoleMissingOrgPath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		// Resolved before anything is read so an org the caller may not
		// see is indistinguishable from one that does not exist.
		orgIdent, err := resolveConsoleOrg(ctx, dbc, ad, orgName)
		if err != nil {
			renderConsoleOrgUnavailable(ctx, logger, dbc, w, r, ad, "Services", err, "unable to render services error page")
			return
		}

		// Build view entries with IP addresses for each service
		var serviceQuota int64
		serviceEntries := []components.ServiceEntry{}
		err = pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
			services, err := selectServicesTx(ctx, tx, ad, orgIdent.id.String())
			if err != nil {
				return fmt.Errorf("database lookup failed: %w", err)
			}

			orgServiceIPAddrs, err := selectServiceIPsForOrgTx(ctx, tx, orgIdent.id)
			if err != nil {
				return fmt.Errorf("database lookup failed for org service ips: %w", err)
			}

			for _, s := range services {
				entry := components.ServiceEntry{Service: s}

				if addrs, ok := orgServiceIPAddrs[s.ID]; ok {
					for _, addr := range addrs {
						entry.IPAddresses = append(entry.IPAddresses, addr.Address)
					}
				}

				serviceEntries = append(serviceEntries, entry)
			}

			err = tx.QueryRow(ctx, "SELECT service_quota FROM orgs WHERE id = $1", orgIdent.id).Scan(&serviceQuota)
			if err != nil {
				return fmt.Errorf("database lookup failed for org service quota: %w", err)
			}

			return nil
		})
		if err != nil {
			// The org was resolved above, so this only happens if it
			// went away or became invisible since.
			if errors.Is(err, cdnerrors.ErrForbidden) || errors.Is(err, cdnerrors.ErrNotFound) {
				renderConsoleOrgUnavailable(ctx, logger, dbc, w, r, ad, "Services", err, "unable to render services error page")
				return
			}
			logger.Err(err).Msg("services console: database lookup failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		// If someone has been redirected from service creation we will
		// have a flash message to tell the user so.
		flashMessageStrings, err := sh.popOrgFlashes(ctx, flashMessageKeys.services, orgIdent.id)
		if err != nil {
			logger.Err(err).Msg("services console: reading flash messages failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		err = renderConsolePage(ctx, dbc, w, r, ad, "Services", orgName, components.ServicesContent(orgName, serviceEntries, ad.Superuser, serviceQuota, flashMessageStrings, ""))
		if err != nil {
			logger.Err(err).Msg("unable to render services page")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}
}

func consoleCreateDomainHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		title := "Add domain"

		sh, ok := ctx.Value(sessionHandleKey{}).(*sessionHandle)
		if !ok {
			logger.Error().Msg(consoleMissingSessionData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			logger.Error().Msg(consoleMissingOrgPath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		orgIdent, err := resolveConsoleOrg(ctx, dbc, ad, orgName)
		if err != nil {
			renderConsoleOrgUnavailable(ctx, logger, dbc, w, r, ad, title, err, consoleCreateDomainRenderErr)
			return
		}

		switch r.Method {
		case http.MethodGet:
			err := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.CreateDomainContent(orgIdent.name, components.DomainData{}))
			if err != nil {
				logger.Err(err).Msg("unable to render domain creation page in GET")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse create-domain POST form")
				return
			}

			formData := createDomainForm{}

			err = schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST create-domain form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			domainData := components.DomainData{
				FQDN: formData.FQDN,
			}

			formData.FQDN, err = canonicalizeDomain(formData.FQDN)
			if err != nil {
				domainData.Errors.FQDN = validationNotFQDN
				logger.Err(err).Msg("unable to validate POST create-domain FQDN value")
				err := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.CreateDomainContent(orgIdent.name, domainData))
				if err != nil {
					logger.Err(err).Msg("unable to render domain creation page in POST for invalid FQDN")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			err = validate.Struct(formData)
			if err != nil {
				validationErrors := err.(validator.ValidationErrors)
				for _, fieldError := range validationErrors {
					if fieldError.StructField() == "FQDN" {
						if fieldError.Tag() == "fqdn" {
							domainData.Errors.FQDN = validationNotFQDN
						} else {
							domainData.Errors.FQDN = fieldError.Error()
						}
					}
				}
				logger.Err(err).Msg("unable to validate POST create-domain form data")
				err := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.CreateDomainContent(orgIdent.name, domainData))
				if err != nil {
					logger.Err(err).Msg("unable to render domain creation page in POST")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				return
			}

			orgID := orgIdent.id.String()
			_, err = insertDomain(ctx, logger, dbc, formData.FQDN, &orgID, ad)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrAlreadyExists) {
					domainData.Errors.FQDN = cdnerrors.ErrAlreadyExists.Error()
				} else {
					logger.Err(err).Msg("unable to insert domain")
					domainData.Errors.ServerError = consoleErrorMessage(err, "unable to insert domain")
				}
				err := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.CreateDomainContent(orgIdent.name, domainData))
				if err != nil {
					logger.Err(err).Msg("unable to render domain creation page after insert error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				return
			}

			err = sh.addFlash(ctx, flashMessageKeys.domains, &orgIdent.id, fmt.Sprintf("Domain '%s' added!", formData.FQDN))
			if err != nil {
				logger.Err(err).Msg(unableToSetFlashMessage)
				http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
				return
			}

			redirectURL, err := url.JoinPath(consolePath, "org", url.PathEscape(orgIdent.name), "domains")
			if err != nil {
				logger.Err(err).Msg("consoleCreateDomainHandler: unable to create redirect URL")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}

			validatedRedirect(redirectURL, w, r, http.StatusFound)
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for create-domain handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
	}
}

func consoleCreateServiceHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		title := "Create service"

		sh, ok := ctx.Value(sessionHandleKey{}).(*sessionHandle)
		if !ok {
			logger.Error().Msg(consoleMissingSessionData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			logger.Error().Msg(consoleMissingOrgPath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		orgIdent, err := resolveConsoleOrg(ctx, dbc, ad, orgName)
		if err != nil {
			renderConsoleOrgUnavailable(ctx, logger, dbc, w, r, ad, title, err, consoleCreateServiceRenderErr)
			return
		}

		switch r.Method {
		case http.MethodGet:
			err := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.CreateServiceContent(orgIdent.name, nil))
			if err != nil {
				logger.Err(err).Msg("GET: unable to render service creation page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse create-service POST form")
				return
			}

			formData := createServiceForm{}

			err = schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST create-service form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			err = validate.Struct(formData)
			if err != nil {
				logger.Err(err).Msg("unable to validate POST create-service form data")
				err := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.CreateServiceContent(orgIdent.name, cdnerrors.ErrInvalidFormData))
				if err != nil {
					logger.Err(err).Msg("POST: unable to render service creation page")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				return
			}

			orgID := orgIdent.id.String()
			_, err = insertService(ctx, logger, dbc, formData.Name, &orgID, ad)
			if err != nil {
				logger.Err(err).Msg("unable to insert service")
				err := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.CreateServiceContent(orgIdent.name, err))
				if err != nil {
					logger.Err(err).Msg("unable to render service creation page")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				return
			}

			err = sh.addFlash(ctx, flashMessageKeys.services, &orgIdent.id, fmt.Sprintf("Service '%s' added!", formData.Name))
			if err != nil {
				logger.Err(err).Msg(unableToSetFlashMessage)
				http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
				return
			}

			redirectURL, err := url.JoinPath(consolePath, "org", url.PathEscape(orgIdent.name), "services")
			if err != nil {
				logger.Err(err).Msg("unable to create redirect url")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}

			validatedRedirect(redirectURL, w, r, http.StatusFound)
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for create-service handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
	}
}

func consoleNewOriginFieldsetHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgStr := r.URL.Query().Get("org")
		if orgStr == "" {
			logger.Error().Msg(consoleMissingOrgQueryParam)
			http.Error(w, consoleMissingOrgQueryParam, http.StatusBadRequest)
			return
		}

		serviceStr := r.URL.Query().Get("service")
		if serviceStr == "" {
			logger.Error().Msg(consoleMissingServiceQueryParam)
			http.Error(w, consoleMissingServiceQueryParam, http.StatusBadRequest)
			return
		}

		// A missing org or service and one the caller may not use give
		// the same error, which protects against enumeration of what
		// exists.
		_, _, err := resolveConsoleService(ctx, dbc, ad, orgStr, serviceStr)
		if err != nil {
			logger.Err(err).Msg("org or service validation failed")
			http.Error(w, consoleOrgValidationFailed, http.StatusBadRequest)
			return
		}

		groupParam := r.URL.Query().Get("group")
		if groupParam == "" {
			logger.Error().Msg("missing 'group' query parameter")
			http.Error(w, "missing 'group' query parameter", http.StatusBadRequest)
			return
		}

		var namePrefix string
		if groupParam == "default" {
			namePrefix = "default-origin-group.origins"
		} else {
			groupIndex, err := strconv.Atoi(groupParam)
			if err != nil {
				logger.Err(err).Msg("console: invalid origin group index")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}
			namePrefix = fmt.Sprintf("conditional-origin-groups.%d.origins", groupIndex)
		}

		index := 0
		indexStr := r.URL.Query().Get("next-origin-index")
		if indexStr != "" {
			var err error
			index, err = strconv.Atoi(indexStr)
			if err != nil {
				logger.Error().Msg("console: invalid console fieldset index")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}
		}
		component := components.OriginFieldSet(namePrefix, index, index+1, nil, cdntypes.Origin{})
		err = component.Render(r.Context(), w)
		if err != nil {
			logger.Error().Msg("console: unable to render origin fieldset")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}
}

func consoleNewOriginGroupFieldsetHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgStr := r.URL.Query().Get("org")
		if orgStr == "" {
			logger.Error().Msg(consoleMissingOrgQueryParam)
			http.Error(w, consoleMissingOrgQueryParam, http.StatusBadRequest)
			return
		}

		serviceStr := r.URL.Query().Get("service")
		if serviceStr == "" {
			logger.Error().Msg(consoleMissingServiceQueryParam)
			http.Error(w, consoleMissingServiceQueryParam, http.StatusBadRequest)
			return
		}

		// A missing org or service and one the caller may not use give
		// the same error, which protects against enumeration of what
		// exists.
		orgIdent, serviceIdent, err := resolveConsoleService(ctx, dbc, ad, orgStr, serviceStr)
		if err != nil {
			logger.Err(err).Msg("org or service validation failed")
			http.Error(w, consoleOrgValidationFailed, http.StatusBadRequest)
			return
		}

		index := 0
		indexStr := r.URL.Query().Get("next-group-index")
		if indexStr != "" {
			var err error
			index, err = strconv.Atoi(indexStr)
			if err != nil {
				logger.Error().Msg("console: invalid console origin group fieldset index")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}
		}
		// A freshly added group is always appended at the end, so it is
		// always the last group (isLast=true); manager:formchanged fixes
		// up every group's Move up/down disabled state right after this
		// gets swapped into the DOM regardless.
		component := components.OriginGroupFieldSet(orgIdent.name, serviceIdent.name, index, true, nil, nil, nil)
		err = component.Render(r.Context(), w)
		if err != nil {
			logger.Error().Msg("console: unable to render origin group fieldset")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}
}

func consoleOrgSwitcherHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		sh, ok := ctx.Value(sessionHandleKey{}).(*sessionHandle)
		if !ok {
			logger.Error().Msg(consoleMissingSessionData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgStr := r.URL.Query().Get("org")
		if orgStr == "" {
			logger.Error().Msg(consoleMissingOrgQueryParam)
			http.Error(w, consoleMissingOrgQueryParam, http.StatusBadRequest)
			return
		}

		var orgURL string
		var selectedOrgID *pgtype.UUID

		if orgStr == cdntypes.OrgNotSelected {
			// The special "not selected" option leads to the root console path.
			// selectedOrgID stays nil, so setSelectedOrg below stores
			// "selected, no org" rather than nothing. That lets
			// consoleDashboardHandler distinguish "explicitly unselected"
			// from "never selected" (fresh login).
			orgURL = consolePath
		} else {
			// The scoped lookup only finds orgs the caller may switch to,
			// so an unknown org, an out-of-scope org and a malformed name
			// all get the same answer and nothing is revealed about which
			// orgs exist.
			orgIdent, err := resolveConsoleOrg(ctx, dbc, ad, orgStr)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrNotFound) ||
					errors.Is(err, cdnerrors.ErrForbidden) ||
					errors.Is(err, cdnerrors.ErrUnableToParseNameOrID) {
					logger.Err(err).Msg("org name validation failed")
					http.Error(w, consoleOrgValidationFailed, http.StatusBadRequest)
					return
				}
				logger.Err(err).Msg("unable to look up org for switching")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}

			orgURL, err = url.JoinPath(consolePath, "org", url.PathEscape(orgIdent.name))
			if err != nil {
				logger.Err(err).Msg("unable to create URL for switching org")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}

			selectedOrgID = &orgIdent.id
		}

		if err := sh.setSelectedOrg(ctx, selectedOrgID); err != nil {
			logger.Err(err).Msg("unable to store selected org")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		validatedRedirect(orgURL, w, r, http.StatusFound)
	}
}

func consoleServiceHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			logger.Error().Msg(consoleMissingOrgParam)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		serviceName := chi.URLParam(r, "service")
		if serviceName == "" {
			logger.Error().Msg(consoleMissingServicePath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		renderConsoleServicePage(ctx, logger, dbc, w, r, ad, orgName, serviceName, nil, "")
	}
}

// renderConsoleServicePage renders the service page. It is shared by the page
// handler and the version quota form handler's error path so the two cannot
// drift. quotaInput is nil to prefill the form with the current quota, or the
// submitted value when re-rendering after a rejected submission, in which case
// quotaErr is the inline field error.
func renderConsoleServicePage(ctx context.Context, logger *zerolog.Logger, dbc *dbConn, w http.ResponseWriter, r *http.Request, ad cdntypes.AuthData, orgName string, serviceNameOrID string, quotaInput *string, quotaErr string) {
	title := "Service"

	serviceVersions, serviceIdent, versionQuota, err := selectServiceVersions(ctx, dbc, ad, serviceNameOrID, orgName)
	if err != nil {
		renderConsoleServiceUnavailable(ctx, logger, dbc, w, r, ad, title, consoleServiceNotFound, err, consoleServiceRenderErr)
		return
	}

	input := strconv.FormatInt(versionQuota, 10)
	if quotaInput != nil {
		input = *quotaInput
	}

	// ServiceContent renders create-version, clone and activate links,
	// which address the service by UUID. Use the identifier
	// selectServiceVersions resolved rather than looking the name up
	// again: its FOR SHARE lock is released when that transaction
	// commits, so a second lookup could land on a different service that
	// has since taken the name -- which is the very substitution these
	// links exist to prevent. It is valid even when the version list is
	// empty, which is exactly the case a second lookup would have been
	// needed for.
	view := components.ServiceVersionQuotaView{
		Used:      int64(len(serviceVersions)),
		Quota:     versionQuota,
		Superuser: ad.Superuser,
		Input:     input,
		Error:     quotaErr,
	}
	err = renderConsolePage(ctx, dbc, w, r, ad, title, orgName, components.ServiceContent(orgName, serviceIdent.id, serviceVersions, view), serviceIdent.name)
	if err != nil {
		logger.Err(err).Msg("unable to render service page")
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
}

// consoleServiceVersionQuotaHandler lets an operator change a service's
// version quota. There is no flash message on success: flashes are stored per
// org, so one could show up on a sibling service's page. The redirect back to
// the service page and its updated usage line are the confirmation.
func consoleServiceVersionQuotaHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, _, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			logger.Error().Msg(consoleMissingOrgPath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		serviceNameOrID := chi.URLParam(r, "service")
		if serviceNameOrID == "" {
			logger.Error().Msg(consoleMissingServicePath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		orgIdent, serviceIdent, err := resolveConsoleService(ctx, dbc, ad, orgName, serviceNameOrID)
		if err != nil {
			renderConsoleServiceUnavailable(ctx, logger, dbc, w, r, ad, "Service", consoleServiceNotFound, err, consoleServiceRenderErr)
			return
		}

		if err := parseLimitedForm(w, r, formMaxSize); err != nil {
			logger.Err(err).Msg("unable to parse version-quota POST form")
			return
		}

		// Re-rendered below with the user's own text, so a value that
		// does not decode still comes back as typed.
		submitted := r.PostForm.Get("version-quota")

		// The decoder turns an empty or missing value into 0, which
		// would pass min=0 and freeze a service without versions even
		// though no number was given. Only an explicit "0" may do that.
		if submitted == "" {
			renderConsoleServicePage(ctx, logger, dbc, w, r, ad, orgIdent.name, serviceIdent.id.String(), &submitted, consoleQuotaNotNumber)
			return
		}

		var formData struct {
			VersionQuota int64 `schema:"version-quota" validate:"min=0"`
		}
		err = schemaDecoder.Decode(&formData, r.PostForm)
		if err != nil {
			logger.Err(err).Msg("unable to decode POST version-quota form data")
			renderConsoleServicePage(ctx, logger, dbc, w, r, ad, orgIdent.name, serviceIdent.id.String(), &submitted, consoleQuotaNotNumber)
			return
		}

		err = validate.Struct(formData)
		if err != nil {
			// min=0 is the only rule on the form.
			renderConsoleServicePage(ctx, logger, dbc, w, r, ad, orgIdent.name, serviceIdent.id.String(), &submitted, validationMinZero)
			return
		}

		err = setServiceVersionQuota(ctx, ad, dbc, orgIdent.id.String(), serviceIdent.id.String(), formData.VersionQuota)
		if err != nil {
			switch {
			case errors.Is(err, cdnerrors.ErrServiceVersionQuotaBelowUsage):
				renderConsoleServicePage(ctx, logger, dbc, w, r, ad, orgIdent.name, serviceIdent.id.String(), &submitted, consoleServiceVersionQuotaBelowUsage)
			case errors.Is(err, cdnerrors.ErrNotFound):
				renderConsoleServiceUnavailable(ctx, logger, dbc, w, r, ad, "Service", consoleServiceNotFound, err, consoleServiceRenderErr)
			default:
				// Shown inline like the org edit form's update error,
				// since htmx does not swap a 5xx response.
				logger.Err(err).Msg("service version quota update failed")
				renderConsoleServicePage(ctx, logger, dbc, w, r, ad, orgIdent.name, serviceIdent.id.String(), &submitted, consoleServiceVersionQuotaFailed)
			}
			return
		}

		validatedRedirect(fmt.Sprintf(consoleServiceOrgRedirect, orgIdent.name, serviceIdent.id.String()), w, r, http.StatusSeeOther)
	}
}

func consoleServiceVersionHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			logger.Error().Msg(consoleMissingOrgParam)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		serviceName := chi.URLParam(r, "service")
		if serviceName == "" {
			logger.Error().Msg(consoleMissingServicePath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		serviceVersionStr := chi.URLParam(r, "version")
		if serviceVersionStr == "" {
			logger.Error().Msg("console: missing version path in URL")
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		serviceVersion, err := strconv.ParseInt(serviceVersionStr, 10, 64)
		if err != nil {
			logger.Error().Msg("console: unable to convert version parameter to int")
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		title := "Service version"

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		svc, err := getServiceVersionConfig(ctx, dbc, ad, orgName, serviceName, serviceVersion)
		if err != nil {
			// getServiceVersionConfig reports a missing service and a
			// missing version alike, so one page covers every not-found
			// case for this URL shape.
			renderConsoleServiceUnavailable(ctx, logger, dbc, w, r, ad, title, "Service version not found", err, "unable to render service version error page")
			return
		}

		err = renderConsolePage(ctx, dbc, w, r, ad, title, orgName, components.ServiceVersionContent(serviceName, svc))
		if err != nil {
			logger.Err(err).Msg("unable to render service version page")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}
}

// getServiceVersionCloneData returns the config of version cloneVersion of
// serviceID, which must belong to orgID.
func getServiceVersionCloneData(ctx context.Context, tx pgx.Tx, ad cdntypes.AuthData, orgID pgtype.UUID, serviceID pgtype.UUID, cloneVersion int64) (cdntypes.ServiceVersionCloneData, error) {
	// The ids were resolved in an earlier transaction, so the service may
	// have moved to another org since. Resolving it again here checks that
	// it still belongs to orgID and that the caller may still see it, and
	// the share lock keeps it from moving while its config is read.
	if _, err := resolveService(ctx, tx, ad, serviceID.String(), orgID.String(), lockShare); err != nil {
		return cdntypes.ServiceVersionCloneData{}, err
	}

	rows, err := tx.Query(
		ctx,
		`SELECT
			(SELECT
				array_agg(domains.fqdn ORDER BY domains.fqdn)
				FROM domains
				JOIN service_domains ON service_domains.domain_id = domains.id
				WHERE domains.verified = true AND service_version_id = service_versions.id
			) AS domains,
			(SELECT
				array_agg(domains.fqdn ORDER BY domains.fqdn)
				FROM domains
				JOIN service_domains ON service_domains.domain_id = domains.id
				WHERE NOT domains.verified AND service_version_id = service_versions.id
			) AS unusable_domains,
			(SELECT
				array_agg((origin_group_id, host, port, tls, verify_tls) ORDER BY host, port)
				FROM service_origins
				WHERE service_version_id = service_versions.id
			) AS origins,
			(SELECT
				array_agg((id, default_group, name, condition, position) ORDER BY position)
				FROM service_origin_groups
				WHERE service_version_id = service_versions.id
			) AS origin_groups,
			service_vcls.vcl_template,
			service_versions.description
		FROM
			services
			JOIN service_versions ON services.id = service_versions.service_id
			JOIN service_vcls ON service_versions.id = service_vcls.service_version_id
		WHERE services.id=$1 AND service_versions.version=$2`,
		serviceID,
		cloneVersion,
	)
	if err != nil {
		return cdntypes.ServiceVersionCloneData{}, fmt.Errorf("unable to query for version config data for cloning: %w", err)
	}

	cloneData, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[cdntypes.ServiceVersionCloneData])
	if err != nil {
		return cdntypes.ServiceVersionCloneData{}, fmt.Errorf("unable to collect service version clone data into struct: %w", err)
	}

	return cloneData, nil
}

// mapCreateServiceVersionForm converts a decoded and struct-validated
// CreateServiceVersionForm into the InputConditionalOriginGroup /
// InputDefaultOriginGroup shapes insertServiceVersion expects, preserving
// the submitted conditional-group and origin order and pinning the default
// group's name to "default" (the console form has no field for it).
//
// It also rejects a conditional group name that is not a valid DNS label.
// The API enforces this via a huma "pattern" tag on
// InputConditionalOriginGroup.Name, but the console form type
// (cdntypes.CreateServiceVersionConditionalGroup.Name) only has
// min=1,max=63 go-playground validator tags, so without this check a name
// like "My Group" would sail through validate.Struct and reach VCL
// generation, surfacing as a raw vinyl compiler error instead of a clean
// form re-render.
func mapCreateServiceVersionForm(formData cdntypes.CreateServiceVersionForm) ([]cdntypes.InputConditionalOriginGroup, cdntypes.InputDefaultOriginGroup, error) {
	conditionalGroups := []cdntypes.InputConditionalOriginGroup{}
	for i, formGroup := range formData.ConditionalGroups {
		if !originGroupNamePattern.MatchString(formGroup.Name) {
			return nil, cdntypes.InputDefaultOriginGroup{}, fmt.Errorf("conditional origin group %d: invalid name %q: must be a valid DNS label matching %s", i, formGroup.Name, originGroupNamePattern.String())
		}
		group := cdntypes.InputConditionalOriginGroup{Name: formGroup.Name, Condition: formGroup.Condition}
		for _, formOrigin := range formGroup.Origins {
			group.Origins = append(group.Origins, cdntypes.InputOrigin{
				Host: formOrigin.OriginHost, Port: formOrigin.OriginPort,
				TLS: formOrigin.OriginTLS, VerifyTLS: formOrigin.OriginVerifyTLS,
			})
		}
		conditionalGroups = append(conditionalGroups, group)
	}
	defaultGroupInput := cdntypes.InputDefaultOriginGroup{}
	for _, formOrigin := range formData.DefaultGroup.Origins {
		defaultGroupInput.Origins = append(defaultGroupInput.Origins, cdntypes.InputOrigin{
			Host: formOrigin.OriginHost, Port: formOrigin.OriginPort,
			TLS: formOrigin.OriginTLS, VerifyTLS: formOrigin.OriginVerifyTLS,
		})
	}
	return conditionalGroups, defaultGroupInput, nil
}

func consoleCreateServiceVersionHandler(dbc *dbConn, vclValidator *vclValidatorClient, confTemplates configTemplates) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			logger.Error().Msg(consoleMissingOrgParam)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		serviceName := chi.URLParam(r, "service")
		if serviceName == "" {
			logger.Error().Msg(consoleMissingServicePath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		title := "Create service version"

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgIdent, serviceIdent, err := resolveConsoleService(ctx, dbc, ad, orgName, serviceName)
		if err != nil {
			renderConsoleServiceUnavailable(ctx, logger, dbc, w, r, ad, title, consoleServiceNotFound, err, "unable to render create service version error page")
			return
		}

		domains, err := selectDomains(ctx, dbc, ad, orgIdent.id.String())
		if err != nil {
			logger.Error().Msg("console: unable to lookup domains for service version creation")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		switch r.Method {
		case http.MethodGet:
			vclTemplateValue := cdntypes.DefaultVCLTemplate
			var cloneData cdntypes.ServiceVersionCloneData
			cloneVersionStr := r.URL.Query().Get("clone-version")
			if cloneVersionStr != "" {
				cloneVersion, err := strconv.ParseInt(cloneVersionStr, 10, 64)
				if err != nil {
					logger.Err(err).Msg("console: unable to parse clone version as int")
					http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
					return
				}

				err = pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
					// Resolved identifiers, not the raw path params: the
					// handler already pinned the service above, and
					// re-resolving the name here could pick a different
					// service that has since taken the name.
					cloneData, err = getServiceVersionCloneData(ctx, tx, ad, orgIdent.id, serviceIdent.id, cloneVersion)
					if err != nil {
						return err
					}
					return nil
				})
				if errors.Is(err, cdnerrors.ErrNotFound) {
					renderConsoleServiceUnavailable(ctx, logger, dbc, w, r, ad, title, consoleServiceNotFound, err, "unable to render create service version error page")
					return
				}
				if err != nil {
					logger.Err(err).Msg("db request to fill in service version clone data failed")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				if cloneData.VCLTemplate != "" {
					vclTemplateValue = cloneData.VCLTemplate
				}
			}

			err = renderConsolePage(ctx, dbc, w, r, ad, title, orgName, components.CreateServiceVersionContent(serviceIdent.name, serviceIdent.id, orgIdent.name, domains, nil, vclTemplateValue, cloneData, nil, ""), serviceIdent.name)
			if err != nil {
				logger.Err(err).Msg("unable to render create service version page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse create-service-version POST form")
				return
			}

			formData := cdntypes.CreateServiceVersionForm{}

			err = schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST create-service-version form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			err = validate.Struct(formData)
			if err != nil {
				logger.Err(err).Msg("unable to validate POST create-service-version form data")

				err = renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.CreateServiceVersionContent(serviceIdent.name, serviceIdent.id, orgIdent.name, domains, &formData, "", cdntypes.ServiceVersionCloneData{}, cdnerrors.ErrInvalidFormData, ""), serviceIdent.name)
				if err != nil {
					logger.Err(err).Msg("unable to render service creation page after validation failure")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				return
			}

			conditionalGroups, defaultGroupInput, err := mapCreateServiceVersionForm(formData)
			if err != nil {
				logger.Err(err).Msg("unable to map POST create-service-version form data")

				err = renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.CreateServiceVersionContent(serviceIdent.name, serviceIdent.id, orgIdent.name, domains, &formData, "", cdntypes.ServiceVersionCloneData{}, cdnerrors.ErrInvalidFormData, ""), serviceIdent.name)
				if err != nil {
					logger.Err(err).Msg("unable to render service creation page after form mapping failure")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				return
			}
			// Attach the version by the service UUID resolved above rather
			// than by re-resolving the name. Otherwise this insert and the
			// page the user filled in are two independent name lookups that
			// can disagree, and the version lands on a service the user
			// never saw.
			insertRes, err := insertServiceVersion(ctx, logger, confTemplates, ad, dbc, vclValidator, orgIdent.id.String(), serviceIdent.id.String(), formData.Domains, conditionalGroups, defaultGroupInput, false, formData.VCLTemplate, formData.Description)
			if err == nil && insertRes.existing {
				// Nothing was created. Show the form again, as
				// submitted, pointing at the version it matches,
				// rather than redirecting as if a version had been
				// added.
				err = &cdnerrors.IdenticalServiceVersionError{Version: insertRes.version}
			}
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrAlreadyExists), errors.Is(err, cdnerrors.ErrInvalidVCL), errors.Is(err, cdnerrors.ErrCheckViolation), errors.Is(err, cdnerrors.ErrIdenticalServiceVersion), errors.Is(err, cdnerrors.ErrServiceVersionQuotaHit):
					errDetails := ""
					if ve, ok := errors.AsType[*cdnerrors.VCLValidationError](err); ok {
						errDetails = ve.Details
					}
					err := renderConsolePage(ctx, dbc, w, r, ad, title, orgName, components.CreateServiceVersionContent(serviceIdent.name, serviceIdent.id, orgIdent.name, domains, &formData, "", cdntypes.ServiceVersionCloneData{}, err, errDetails), serviceIdent.name)
					if err != nil {
						logger.Err(err).Msg("unable to render service version creation page")
						http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
						return
					}
					return
				}
				logger.Err(err).Msg("unable to insert service version")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}

			validatedRedirect(fmt.Sprintf(consoleServiceOrgRedirect, orgName, serviceName), w, r, http.StatusFound)
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for create-service-version handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
	}
}

func consoleActivateServiceVersionHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		title := "Activate service version"

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			logger.Error().Msg(consoleMissingOrgParam)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		serviceName := chi.URLParam(r, "service")
		if serviceName == "" {
			logger.Error().Msg(consoleMissingServicePath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		// The activate link carries the service UUID, so a miss here is
		// also the expected outcome of following a stale one.
		orgIdent, serviceIdent, err := resolveConsoleService(ctx, dbc, ad, orgName, serviceName)
		if err != nil {
			renderConsoleServiceUnavailable(ctx, logger, dbc, w, r, ad, title, consoleServiceNotFound, err, consoleServicesServiceRenderErr)
			return
		}

		versionStr := chi.URLParam(r, "version")
		if versionStr == "" {
			logger.Error().Msg("console: missing version path in URL")
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		version, err := strconv.ParseInt(versionStr, 10, 64)
		if err != nil {
			logger.Err(err).Msg("unable to parse service version")
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		switch r.Method {
		case http.MethodGet:
			err := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.ActivateServiceVersionContent(orgIdent.name, serviceIdent.name, serviceIdent.id, version, ""), serviceIdent.name)
			if err != nil {
				logger.Err(err).Msg("unable to render activate-service-version page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse activate-service-version POST form")
				return
			}

			formData := activateServiceVersionForm{}

			err = schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST activate-service-version form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			err = validate.Struct(formData)
			if err != nil {
				logger.Err(err).Msg("unable to validate POST activate-service form data")
				err := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.ActivateServiceVersionContent(orgIdent.name, serviceIdent.name, serviceIdent.id, version, consoleErrorMessage(cdnerrors.ErrInvalidFormData, consoleActivationFailed)), serviceIdent.name)
				if err != nil {
					logger.Err(err).Msg("unable to render service version activation page in POST")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				return
			}

			if !formData.Confirmation {
				validatedRedirect(fmt.Sprintf(consoleServiceOrgRedirect, orgIdent.name, serviceIdent.name), w, r, http.StatusFound)
				return
			}

			if formData.Confirmation {
				// Activate by the resolved UUID rather than re-resolving the
				// name, so this and the confirmation page the user just saw
				// cannot end up describing different services.
				err := activateServiceVersion(ctx, ad, dbc, orgIdent.id.String(), serviceIdent.id.String(), version)
				if err != nil {
					logger.Err(err).Msg("service version activation failed")
					err = renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.ActivateServiceVersionContent(orgIdent.name, serviceIdent.name, serviceIdent.id, version, consoleErrorMessage(err, consoleActivationFailed)), serviceIdent.name)
					if err != nil {
						logger.Err(err).Msg("unable to render activate-service-version page on activation failure")
						http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
						return
					}
					return
				}
			}

			validatedRedirect(fmt.Sprintf(consoleServiceOrgRedirect, orgIdent.name, serviceIdent.name), w, r, http.StatusFound)
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for activate-service-version handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
	}
}

func consoleServiceDisableHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			logger.Error().Msg(consoleMissingOrgPath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		serviceName := chi.URLParam(r, "service")
		if serviceName == "" {
			logger.Error().Msg(consoleMissingServicePath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		orgIdent, serviceIdent, err := resolveConsoleService(ctx, dbc, ad, orgName, serviceName)
		if err != nil {
			renderConsoleServiceUnavailable(ctx, logger, dbc, w, r, ad, "Disable service", consoleServiceNotFound, err, consoleServicesServiceRenderErr)
			return
		}

		title := "Disable service"

		var ipAddresses []netip.Addr
		err = pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
			orgServiceIPAddrs, sErr := selectServiceIPsForOrgTx(ctx, tx, orgIdent.id)
			if sErr != nil {
				return sErr
			}
			for _, addr := range orgServiceIPAddrs[serviceIdent.id] {
				ipAddresses = append(ipAddresses, addr.Address)
			}
			return nil
		})
		if err != nil {
			logger.Err(err).Msg("consoleServiceDisableHandler: unable to look up service IPs")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		switch r.Method {
		case http.MethodGet:
			err := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.DisableServiceContent(orgIdent.name, serviceIdent.name, serviceIdent.id.String(), ipAddresses, nil), serviceIdent.name)
			if err != nil {
				logger.Err(err).Msg("unable to render disable-service page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse disable-service POST form")
				return
			}

			formData := activateServiceVersionForm{}

			err = schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST disable-service form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			err = validate.Struct(formData)
			if err != nil {
				logger.Err(err).Msg("unable to validate POST disable-service form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			if !formData.Confirmation {
				validatedRedirect(fmt.Sprintf(consoleServicesOrgRedirect, orgIdent.name), w, r, http.StatusFound)
				return
			}

			// Disable by the resolved id, not the name,
			err = setServiceDisabled(ctx, ad, dbc, orgIdent.id.String(), serviceIdent.id.String(), true)
			if err != nil {
				logger.Err(err).Msg("service disable failed")
				renderErr := renderConsolePage(ctx, dbc, w, r, ad, title, orgIdent.name, components.DisableServiceContent(orgIdent.name, serviceIdent.name, serviceIdent.id.String(), ipAddresses, err), serviceIdent.name)
				if renderErr != nil {
					logger.Err(renderErr).Msg("unable to render disable-service page on failure")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			validatedRedirect(fmt.Sprintf(consoleServicesOrgRedirect, orgIdent.name), w, r, http.StatusFound)
		default:
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		}
	}
}

func consoleServiceEnableHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
		if !ok {
			logger.Error().Msg(consoleMissingAuthData)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			logger.Error().Msg(consoleMissingOrgPath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		// The services page emits the service's UUID here so we are
		// not mistakenly targeting a name that has been reused for a
		// replacement service.
		serviceNameOrID := chi.URLParam(r, "service")
		if serviceNameOrID == "" {
			logger.Error().Msg(consoleMissingServicePath)
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		orgIdent, serviceIdent, err := resolveConsoleService(ctx, dbc, ad, orgName, serviceNameOrID)
		if err != nil {
			renderConsoleServiceUnavailable(ctx, logger, dbc, w, r, ad, "Enable service", consoleServiceNotFound, err, consoleServicesServiceRenderErr)
			return
		}

		err = setServiceDisabled(ctx, ad, dbc, orgIdent.id.String(), serviceIdent.id.String(), false)
		if err != nil {
			if errors.Is(err, cdnerrors.ErrNotFound) {
				renderConsoleServiceUnavailable(ctx, logger, dbc, w, r, ad, "Enable service", consoleServiceNotFound, err, consoleServicesServiceRenderErr)
				return
			}
			logger.Err(err).Msg("service enable failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		validatedRedirect(fmt.Sprintf(consoleServicesOrgRedirect, orgIdent.name), w, r, http.StatusFound)
	}
}

func renderConsolePage(ctx context.Context, dbc *dbConn, w http.ResponseWriter, r *http.Request, ad cdntypes.AuthData, title string, orgName string, contents templ.Component, itemLabel ...string) error {
	availableOrgNames := []string{}
	if !ad.Superuser {
		// A user can switch between the orgs they are a member of,
		// which were loaded with the rights of this request, so no
		// query is needed. Empty for users not belonging to an org.
		for _, org := range ad.Orgs {
			availableOrgNames = append(availableOrgNames, org.Name)
		}
	} else {
		orgs, err := selectOrgs(ctx, dbc, ad)
		if err != nil {
			return fmt.Errorf("unable to select orgs: %w", err)
		}

		for _, org := range orgs {
			availableOrgNames = append(availableOrgNames, org.Name)
		}
	}

	label := ""
	if len(itemLabel) > 0 {
		label = itemLabel[0]
	}
	component := components.ConsolePage(r.URL, title, ad, orgName, availableOrgNames, contents, label)
	return component.Render(r.Context(), w)
}

// validateRelativeRedirect returns nil if target is a same-origin
// path safe to use as a Location: header value, or an error
// describing which check failed.
func validateRelativeRedirect(target string) error {
	if target == "" {
		return errors.New("empty target")
	}
	if !strings.HasPrefix(target, "/") {
		return errors.New("must start with '/'")
	}
	u, err := url.Parse(target)
	if err != nil {
		return fmt.Errorf("url.Parse: %w", err)
	}
	if u.Scheme != "" {
		return fmt.Errorf("scheme not allowed: %q", u.Scheme)
	}
	if u.Opaque != "" {
		return fmt.Errorf("opaque not allowed: %q", u.Opaque)
	}
	if u.Host != "" {
		return fmt.Errorf("host not allowed: %q", u.Host)
	}
	if u.User != nil {
		return errors.New("userinfo not allowed")
	}
	if strings.HasPrefix(u.Path, "//") {
		return errors.New("decoded path starts with '//' (protocol-relative after percent-decoding)")
	}
	// WHATWG path-state treats a raw backslash as equivalent to a
	// forward slash for "special" schemes
	// (https://url.spec.whatwg.org/#path-state), so a Location: value
	// of "/\evil.example/foo" can be re-parsed as "//evil.example/foo"
	// by the browser -- a cross-origin redirect. Check the decoded
	// u.Path so this catches both raw '\' and percent-encoded '%5C'
	// forms uniformly.
	if strings.ContainsRune(u.Path, '\\') {
		return errors.New("decoded path contains backslash (browsers may normalize '\\' to '/' in Location, producing a cross-origin redirect)")
	}
	return nil
}

// validatedRedirect emits a same-origin HTTP redirect. If target
// fails validation it falls back to consolePath (always safe by
// construction) and logs a warning. If we ever need to redirect to a path that
// is not same-origin we will probably need to introduce an allow-list.
func validatedRedirect(target string, w http.ResponseWriter, r *http.Request, code int) {
	logger := hlog.FromRequest(r)
	if err := validateRelativeRedirect(target); err != nil {
		logger.Warn().Err(err).Str("target", target).Msg("redirect target failed validation; falling back to consolePath")
		target = consolePath
	}
	logger.Info().Str("target", target).Msg("redirecting user")
	http.Redirect(w, r, target, code) // #nosec G710 -- target validated above (or replaced with consolePath, which is a constant)
}

type loginForm struct {
	// Username length validation needs to be kept in sync with the CHECK
	// constraints in the user table, see the migrations module.
	Username string `schema:"username" validate:"min=1,max=63"`
	// Password length validation needs to be kept in sync with the
	// /api/v1/users POST endpoint for user creation
	Password string `schema:"password" validate:"min=15,max=64"` // #nosec G117 -- Used for form password input, never used for serialized output
}

type createServiceForm struct {
	// Service name length validation needs to be kept in sync with the CHECK
	// constraints in the service table, see the migrations module.
	Name string `schema:"name" validate:"min=1,max=63,dns_rfc1035_label"`
}

type createDomainForm struct {
	// Domain name length validation needs to be kept in sync with the CHECK
	// constraints in the domains table, see the migrations module.
	FQDN string `schema:"fqdn" validate:"min=1,max=253"`
}

type createAPITokenForm struct {
	// API token name length validation needs to be kept in sync with the CHECK
	// constraints in the org_keycloak_client_credentials table, see the
	// migrations module.
	Name        string `schema:"name" validate:"min=1,max=63,dns_rfc1035_label"`
	Description string `schema:"description" validate:"min=1,max=255"`
}

type activateServiceVersionForm struct {
	Confirmation bool `schema:"confirmation"`
}

type deleteServiceForm struct {
	ConfirmName string `schema:"confirm-name"`
}

type createNodeForm struct {
	Name        string `schema:"name" validate:"min=1,max=63,dns_rfc1035_label"`
	Description string `schema:"description" validate:"min=1,max=100"`
	Addresses   string `schema:"addresses"`
}

type createNodeGroupForm struct {
	Name        string `schema:"name" validate:"min=1,max=63,dns_rfc1035_label"`
	Description string `schema:"description" validate:"min=1,max=100"`
}

type createIPNetworkForm struct {
	Network string `schema:"network" validate:"required"`
}

type createOrgForm struct {
	Name             string `schema:"name" validate:"min=1,max=63,dns_rfc1035_label"`
	ServiceQuota     int64  `schema:"service-quota" validate:"min=0"`
	DomainQuota      int64  `schema:"domain-quota" validate:"min=0"`
	ClientTokenQuota int64  `schema:"client-token-quota" validate:"min=0"`
}

// markEmptyOrgQuotas gives every quota left empty or missing in a submitted
// org form a field error, blanks its re-rendered value, and reports whether
// there was any. The decoder turns an empty value into 0, which passes min=0
// and would set a quota of 0 though no number was given; only an explicit "0"
// may do that.
func markEmptyOrgQuotas(form url.Values, orgFormData *components.OrgFormData) bool {
	fields := []struct {
		name  string
		value *string
		err   *string
	}{
		{"service-quota", &orgFormData.ServiceQuota, &orgFormData.Errors.ServiceQuota},
		{"domain-quota", &orgFormData.DomainQuota, &orgFormData.Errors.DomainQuota},
		{"client-token-quota", &orgFormData.ClientTokenQuota, &orgFormData.Errors.ClientTokenQuota},
	}

	empty := false
	for _, f := range fields {
		if form.Get(f.name) == "" {
			*f.value = ""
			*f.err = consoleQuotaNotNumber
			empty = true
		}
	}
	return empty
}

type nodeGroupAssignForm struct {
	NodeGroup string `schema:"node-group"`
}

// Endpoint used for console login
func loginHandler(dbc *dbConn, a2Slots *argon2Slots, loginLimiter *loginRateLimiter, loginCache *lru.Cache[string, struct{}], store *consolesession.Store, preLogin *preLoginCookies) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()
		switch r.Method {
		case http.MethodGet:
			_, sh, err := authenticateConsoleRequest(w, r, dbc, store)
			if err != nil {
				logger.Err(err).Msg("login: unable to check existing session")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			if sh != nil {
				logger.Info().Msg("login: request already has a valid session, redirecting to console")
				validatedRedirect(consolePath, w, r, http.StatusFound)
				return
			}

			// No existing login session, show login form
			err = renderLoginPage(w, r, components.LoginPageNoMessage)
			if err != nil {
				logger.Err(err).Msg("unable to render login page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse login POST form")
				return
			}

			formData := loginForm{}

			err := schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			err = validate.Struct(formData)
			if err != nil {
				logger.Err(err).Msg("unable to validate POST login form data, treating as failed login")
				err := renderLoginPage(w, r, components.LoginPageFailed)
				if err != nil {
					logger.Err(err).Msg("unable to render login page")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
				return
			}

			ipKey, err := clientIPKey(r.RemoteAddr)
			if err != nil {
				logger.Err(err).Msg("login: unable to create client IP key")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}

			// Read before the password check: an "End all sessions"
			// for the user from here on refuses this login in
			// startConsoleSession.
			epoch, err := readRevocationEpoch(ctx, dbc)
			if err != nil {
				logger.Err(err).Msg("login: unable to read session revocation epoch")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}

			ad, verifiedKey, err := verifyLocalUserPassword(ctx, logger, dbc, a2Slots, loginLimiter, loginCache, ipKey, formData.Username, formData.Password)
			if err == nil {
				addUserToRequestLog(logger, ad)
				// Fails with cdnerrors.ErrBadPassword, answered below
				// like a wrong password, if the password was changed
				// since it was verified above.
				err = startConsoleSession(w, r, dbc, store, preLogin, *ad.UserID, loginMethodLocal, verifiedKey, epoch)
			}
			if err != nil {
				rateLimitedErr, isRateLimited := errors.AsType[*cdnerrors.LoginRateLimitedError](err)
				switch {
				case errors.Is(err, cdnerrors.ErrBadPassword):
					// Unknown user or bad password, try again
					err := renderLoginPage(w, r, components.LoginPageFailed)
					if err != nil {
						logger.Err(err).Msg("unable to render login page for failed login")
					}
				case errors.Is(err, errSessionsEndedDuringLogin):
					w.Header().Set(headerContentType, contentTypeHTML)
					w.WriteHeader(http.StatusForbidden)
					err := renderLoginPage(w, r, components.LoginPageInterrupted)
					if err != nil {
						logger.Err(err).Msg("unable to render login page for interrupted login")
					}
				case isRateLimited:
					// Set Content-Type ourselves since it can not be
					// sniffed from the body if anything flushes the
					// response between WriteHeader() and the render.
					w.Header().Set(headerContentType, contentTypeHTML)
					w.Header().Set(headerRetryAfter, retryAfterSeconds(rateLimitedErr.RetryAfter))
					w.WriteHeader(http.StatusTooManyRequests)
					err := renderLoginPage(w, r, components.LoginPageRateLimited)
					if err != nil {
						logger.Err(err).Msg("unable to render login page for rate limited login")
					}
				case errors.Is(err, cdnerrors.ErrLoginBusy):
					w.Header().Set(headerContentType, contentTypeHTML)
					w.Header().Set(headerRetryAfter, retryAfterSeconds(a2Slots.waitTimeout))
					w.WriteHeader(http.StatusServiceUnavailable)
					err := renderLoginPage(w, r, components.LoginPageBusy)
					if err != nil {
						logger.Err(err).Msg("unable to render login page for busy login")
					}
				default:
					logger.Err(err).Msg("unable to verify POST login request or start the session")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}
			// startConsoleSession has redirected to the return-to path
			return
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for login handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
	}
}

// Endpoint used for console logout
func logoutHandler(dbc *dbConn, store *consolesession.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)

		dbCtx, cancel := dbc.detachedContext(r.Context())
		defer cancel()

		// Only a session whose secret matches is ended
		err := destroyRequestSession(dbCtx, r, store, "logout")
		if err != nil {
			logger.Err(err).Msg("logout: unable to end session")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		// Clear both console cookies. The pre-login cookie is normally
		// gone after login, but a login started and abandoned since then,
		// e.g. in another tab, leaves one behind.
		clearCookie(w, sessionCookieName)
		clearCookie(w, preLoginCookieName)

		// Clear cached console pages. "storage" covers page copies htmx
		// kept in localStorage before its history cache was turned off:
		// htmx only deletes them on a boosted link or the browser's back
		// and forward buttons, and the logout form is a plain POST that
		// htmx does not handle, so logging out right after a full page
		// load would otherwise leave them behind. Like "cache" it only
		// affects our own origin. Never send "cookies" here: it clears
		// every cookie of the registrable domain (e.g. all of
		// sunet.se), not just ours.
		w.Header().Set("Clear-Site-Data", `"cache", "storage"`)

		// User is logged out; send them to the console (which will
		// redirect them through the auth flow if they hit a protected
		// page next). Use StatusSeeOther (303) to force the next
		// request to be GET rather than the POST that sent them here.
		validatedRedirect(consolePath, w, r, http.StatusSeeOther)
	}
}

type oidcCallbackData struct {
	State        string `validate:"required"`
	Nonce        string `validate:"required"`
	PKCEVerifier string `validate:"required"`
}

// Based on example code at https://github.com/coreos/go-oidc/blob/v3/example/idtoken/app.go
func oidcRandString() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Endpoint used for initiating OIDC auth against keycloak
func keycloakOIDCHandler(preLogin *preLoginCookies, oauth2Config oauth2.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		var err error

		ocd := oidcCallbackData{}

		ocd.State, err = oidcRandString()
		if err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		ocd.Nonce, err = oidcRandString()
		if err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		ocd.PKCEVerifier = oauth2.GenerateVerifier()

		// Add the OIDC data to the existing pre-login cookie instead of
		// writing a new one, which would drop the return-to path stored by
		// redirectToLoginPage. A missing or invalid cookie reads as empty.
		pre, err := preLogin.read(r)
		if err != nil && !errors.Is(err, http.ErrNoCookie) {
			logger.Info().Err(err).Msg("keycloakOIDCHandler: ignoring invalid pre-login cookie")
		}
		pre.OIDC = &ocd

		err = preLogin.write(w, pre)
		if err != nil {
			logger.Err(err).Msg("unable to write pre-login cookie for keycloak OIDC login")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		// prompt=login makes keycloak ignore any session it already has
		// in this browser and send the user on to their identity
		// provider again. Logout only ends our own session, so without
		// it the next person on a shared computer would get straight
		// back in through the previous user's keycloak session. Whether
		// the identity provider then asks for a password is up to it.
		promptLogin := oauth2.SetAuthURLParam("prompt", "login")

		http.Redirect(w, r, oauth2Config.AuthCodeURL(ocd.State, oidc.Nonce(ocd.Nonce), oauth2.S256ChallengeOption(ocd.PKCEVerifier), promptLogin), http.StatusFound)
	}
}

// Endpoint used for receiving callback from keycloak server
func oauth2CallbackHandler(oauth2HTTPClient *http.Client, preLogin *preLoginCookies, store *consolesession.Store, oauth2Config oauth2.Config, idTokenVerifier *oidc.IDTokenVerifier, dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		// The OIDC state, nonce and PKCE verifier written by
		// keycloakOIDCHandler. A missing, tampered or expired cookie
		// means the login has to be started again.
		pre, err := preLogin.read(r)
		if err != nil || pre.OIDC == nil {
			logger.Info().Err(err).Msg("OIDC callback without valid pre-login cookie")
			http.Error(w, oidcLoginExpired, http.StatusBadRequest)
			return
		}
		ocd := *pre.OIDC

		err = validate.Struct(ocd)
		if err != nil {
			logger.Err(err).Msg("OIDC callback struct did not validate")
			http.Error(w, oidcLoginExpired, http.StatusBadRequest)
			return
		}

		if r.URL.Query().Get("state") != ocd.State {
			logger.Error().Msg("state did not match")
			http.Error(w, "state did not match", http.StatusBadRequest)
			return
		}

		// Read before the code exchange, while the user is not yet
		// known: a superuser who disables the user in Keycloak and then
		// ends all their sessions also stops a login whose exchange
		// succeeded just before the disable, however long it stalls
		// until startConsoleSession.
		epoch, err := readRevocationEpoch(ctx, dbc)
		if err != nil {
			logger.Err(err).Msg("unable to read session revocation epoch")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		oauth2Ctx := context.WithValue(ctx, oauth2.HTTPClient, oauth2HTTPClient)

		oauth2Token, err := oauth2Config.Exchange(oauth2Ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(ocd.PKCEVerifier))
		if err != nil {
			logger.Err(err).Msg("unable to exchange code for token")
			http.Error(w, "bad oauth2 exchange", http.StatusInternalServerError)
			return
		}

		// Extract the ID Token from OAuth2 token.
		rawIDToken, ok := oauth2Token.Extra("id_token").(string)
		if !ok {
			logger.Error().Msg("unable to extact id_token")
			http.Error(w, "unable to extract id_token", http.StatusInternalServerError)
			return
		}

		// Parse and verify ID Token payload.
		idToken, err := idTokenVerifier.Verify(ctx, rawIDToken)
		if err != nil {
			logger.Err(err).Msg("unable to verify id_token")
			http.Error(w, "unable to extract id_token", http.StatusInternalServerError)
			return
		}

		if idToken.Nonce != ocd.Nonce {
			logger.Error().Msg("nonce did not match")
			http.Error(w, "nonce did not match", http.StatusBadRequest)
			return
		}

		// Example token content:
		//
		// "OAuth2Token": {
		//     "access_token": "*REDACTED*",
		//     "token_type": "Bearer",
		//     "refresh_token": "*REDACTED*",
		//     "expiry": "2025-01-06T08:27:36.664975+01:00"
		// },
		// "IDTokenClaims": {
		//     "exp": 1736148456,
		//     "iat": 1736148156,
		//     "auth_time": 1736148156,
		//     "jti": "c379d3fc-2fe0-4037-b861-30a701ba0064",
		//     "iss": "http://localhost:8080/realms/sunet-cdn-manager",
		//     "aud": "sunet-cdn-manager-server",
		//     "sub": "ab809abb-5bac-4db1-8088-3d340ea23de8",
		//     "typ": "ID",
		//     "azp": "sunet-cdn-manager-server",
		//     "nonce": "wgxCiPN-j2d5m10dI195aA",
		//     "sid": "568d1ff7-d26e-4707-ba22-9645340eb97a",
		//     "at_hash": "yFCg6LpJlK4qRZT49h6FcQ",
		//     "acr": "1",
		//     "email_verified": false,
		//     "name": "Test User",
		//     "preferred_username": "testuser",
		//     "given_name": "Test",
		//     "family_name": "User",
		//     "email": "testuser@example.com"
		// }

		// Extract custom claims
		kcc := keycloakClaims{}
		if err := idToken.Claims(&kcc); err != nil {
			logger.Err(err).Msg("unable to parse claims")
			http.Error(w, "unable to parse claims", http.StatusInternalServerError)
			return
		}

		err = validate.Struct(kcc)
		if err != nil {
			logger.Err(err).Msg("keycloak preferred_username failed validation")
			http.Error(w, "keycloak preferred_username failed validation", http.StatusBadRequest)
			return
		}

		// Get AuthData for keycloak user
		ad, err := keycloakUser(ctx, dbc, logger, idToken.Subject, kcc)
		if err != nil {
			logger.Err(err).Msg("unable to get keycloak user")
			switch {
			case errors.Is(err, cdnerrors.ErrKeyCloakEmailUnverified), errors.Is(err, cdnerrors.ErrKeyCloakUserExists):
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			default:
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		}

		addUserToRequestLog(logger, ad)

		// startConsoleSession also clears the pre-login cookie: the OIDC
		// state, nonce and PKCE verifier in it belong to this login only.
		err = startConsoleSession(w, r, dbc, store, preLogin, *ad.UserID, loginMethodKeycloak, nil, epoch)
		if errors.Is(err, errSessionsEndedDuringLogin) {
			http.Error(w, loginInterruptedMsg, http.StatusForbidden)
			return
		}
		if err != nil {
			logger.Err(err).Msg("oauth2CallbackHandler: unable to start console session")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}
}

type keycloakClaims struct {
	// The length checks needs to be kept in sync with the CHECK constraint
	// for the users.display_name column in the database.
	PreferredUsername string `json:"preferred_username" validate:"min=1,max=63"`
}

func addKeycloakUser(ctx context.Context, dbc *dbConn, subject, name string) (pgtype.UUID, pgtype.UUID, error) {
	var userID, keycloakProviderID pgtype.UUID

	err := pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, "INSERT INTO users (display_name, role_id, auth_provider_id) VALUES ($1, (SELECT id from roles WHERE name=$2), (SELECT id FROM auth_providers WHERE name=$3)) RETURNING id", name, userRole, cdntypes.KeycloakAuthProvider).Scan(&userID)
		if err != nil {
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
				if pgErr.Code == pgUniqueViolation {
					return cdnerrors.ErrKeyCloakUserExists
				}
			}
			return fmt.Errorf("unable to INSERT user from keycloak data: %w", err)
		}

		err = tx.QueryRow(ctx, "INSERT INTO auth_provider_keycloak (user_id, subject) VALUES ($1, $2) RETURNING id", userID, subject).Scan(&keycloakProviderID)
		if err != nil {
			return fmt.Errorf("unable to INSERT auth_provider_keycloak dataf for new user: %w", err)
		}

		return nil
	})
	if err != nil {
		return pgtype.UUID{}, pgtype.UUID{}, fmt.Errorf("transaction failed: %w", err)
	}

	return userID, keycloakProviderID, nil
}

func keycloakUser(ctx context.Context, dbc *dbConn, logger *zerolog.Logger, subject string, kcc keycloakClaims) (cdntypes.AuthData, error) {
	// We keep track of keycloak users via the sub value returned in the ID
	// token. For keycloak this is a UUID, e.g.
	// "ab809abb-5bac-4db1-8088-3d340ea23de8" which is the actual user ID in keycloak which
	// should remain the same even if the username or email is changed at a
	// later time.
	//
	// This means we need to backup the keycloak database since
	// if the database is lost users are recreated with another UUID and
	// treated as a new user by us.

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	var displayName string
	var userID, keycloakProviderID pgtype.UUID
	err := dbc.dbPool.QueryRow(
		dbCtx,
		"SELECT users.id, users.display_name FROM users JOIN auth_provider_keycloak ON users.id = auth_provider_keycloak.user_id WHERE auth_provider_keycloak.subject = $1",
		subject,
	).Scan(&userID, &displayName)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// User does not exist, add to database
			userID, keycloakProviderID, err = addKeycloakUser(dbCtx, dbc, subject, kcc.PreferredUsername)
			if err != nil {
				return cdntypes.AuthData{}, fmt.Errorf("unable to add keycloak user '%s' to database: %w", kcc.PreferredUsername, err)
			}
			displayName = kcc.PreferredUsername
			logger.Info().Str("user_id", userID.String()).Str("keycloak_provider_id", keycloakProviderID.String()).Msg("created user based on keycloak credentials")
		} else {
			return cdntypes.AuthData{}, fmt.Errorf("keycloak user lookup failed: %w", err)
		}
	}

	if displayName != kcc.PreferredUsername {
		logger.Info().Str("old_display_name", displayName).Str("new_display_name", kcc.PreferredUsername).Msg("keycloak display name out of sync, updating local display name")
		_, err := dbc.dbPool.Exec(dbCtx, "UPDATE users SET display_name=$1 WHERE id=$2", kcc.PreferredUsername, userID)
		if err != nil {
			return cdntypes.AuthData{}, fmt.Errorf("renaming user based on keycloak data failed: %w", err)
		}
	}

	ad, err := loadUserAuth(dbCtx, dbc, userID)
	if err != nil {
		return cdntypes.AuthData{}, fmt.Errorf("unable to load keycloak user: %w", err)
	}

	return ad, nil
}

type argon2Settings struct {
	argonTime    uint32
	argonMemory  uint32
	argonThreads uint8
	argonTagSize uint32
}

// Keep in mind that if you change these values existing encryption keys
// derived from these settings will not match anymore.
func newArgon2DefaultSettings() argon2Settings {
	argon2Settings := argon2Settings{
		// https://datatracker.ietf.org/doc/rfc9106/
		// ===
		// If much less memory is available, a uniformly safe option is
		// Argon2id with t=3 iterations, p=4 lanes, m=2^(16) (64 MiB of
		// RAM), 128-bit salt, and 256-bit tag size.  This is the SECOND
		// RECOMMENDED option.
		// [...]
		// The Argon2id variant with t=1 and 2 GiB memory is the FIRST
		// RECOMMENDED option and is suggested as a default setting for
		// all environments.  This setting is secure against
		// side-channel attacks and maximizes adversarial costs on
		// dedicated brute-force hardware. The Argon2id variant with t=3
		// and 64 MiB memory is the SECOND RECOMMENDED option and is
		// suggested as a default setting for memory- constrained
		// environments.
		// ===
		//
		// Use the "SECOND RECOMMENDED" settings because we are
		// probably running in a memory constrained container:
		// t=3 iterations
		argonTime: uint32(3),

		// p=4 lanes
		// const ArgonThreads = uint8(4)
		argonThreads: uint8(4),

		// m=2^(16) (64 MiB of RAM)
		argonMemory: uint32(64 * 1024),

		// 256-bit tag size (== 32 bytes)
		argonTagSize: uint32(32),
	}
	return argon2Settings
}

// argon2Slots bounds the number of concurrent argon2 hash calculations. Each
// calculation uses argonMemory KiB (64 MiB with the default settings) so
// without a bound many simultaneous requests could make the server run out of
// memory. Unlike a sync.Mutex, waiting for a slot gives up when the request
// context is cancelled (e.g. the client went away) or waitTimeout passes.
type argon2Slots struct {
	slots       chan struct{}
	waitTimeout time.Duration
	// Number of requests currently waiting for a slot
	waiting atomic.Int64
}

func newArgon2Slots(maxConcurrent int, waitTimeout time.Duration) *argon2Slots {
	return &argon2Slots{
		slots:       make(chan struct{}, maxConcurrent),
		waitTimeout: waitTimeout,
	}
}

// acquire waits for a free slot. On success the caller must call the returned
// release function when the hash calculation is done. If ctx is done or
// waitTimeout passes first it returns cdnerrors.ErrLoginBusy.
func (s *argon2Slots) acquire(ctx context.Context) (func(), error) {
	// Check ctx first: if ctx is already done and a slot is free, both
	// of those select cases below are ready and select picks one at random,
	// so a cancelled request could otherwise still take the slot.
	err := ctx.Err()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", cdnerrors.ErrLoginBusy, err)
	}

	s.waiting.Add(1)
	defer s.waiting.Add(-1)

	timer := time.NewTimer(s.waitTimeout)
	defer timer.Stop()

	select {
	case s.slots <- struct{}{}:
		return func() { <-s.slots }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", cdnerrors.ErrLoginBusy, ctx.Err())
	case <-timer.C:
		return nil, cdnerrors.ErrLoginBusy
	}
}

// loginRateLimiterCacheSize is the max number of client keys we keep a rate
// limiter for. If an attacker controls enough addresses to evict entries
// they can already get around per-address limiting anyway.
const loginRateLimiterCacheSize = 10000

// loginRateLimiter is a token bucket per client key (see clientIPKey)
// limiting how often a client can make us calculate an argon2 hash to verify
// a password. Verifications answered from the login cache are not counted.
//
// Callers use check() before waiting for an argon2 slot and take() once a
// slot is held, so a request that gives up waiting for a slot never spends a
// token. This is done instead of Reserve() + Cancel() because
// rate.Reservation.Cancel() does nothing once the reservation's time to act
// has passed, which is immediately for a granted reservation.
//
// check() does not reserve anything, so concurrent requests from one key
// can all pass it and queue for a slot. That is fine: the ones that then
// fail take() release their slot without hashing, so they only hold up
// other clients for microseconds each.
type loginRateLimiter struct {
	mu       sync.Mutex // guards get-or-create in limiters
	limiters *lru.Cache[netip.Prefix, *rate.Limiter]
	interval time.Duration
	burst    int
}

func newLoginRateLimiter(interval time.Duration, burst int) (*loginRateLimiter, error) {
	limiters, err := lru.New[netip.Prefix, *rate.Limiter](loginRateLimiterCacheSize)
	if err != nil {
		return nil, fmt.Errorf("unable to create login rate limiter LRU cache: %w", err)
	}

	return &loginRateLimiter{
		limiters: limiters,
		interval: interval,
		burst:    burst,
	}, nil
}

func (l *loginRateLimiter) limiterFor(key netip.Prefix) *rate.Limiter {
	l.mu.Lock()
	defer l.mu.Unlock()

	limiter, ok := l.limiters.Get(key)
	if !ok {
		limiter = rate.NewLimiter(rate.Every(l.interval), l.burst)
		l.limiters.Add(key, limiter)
	}

	return limiter
}

// timeToNextToken returns how long until limiter has a whole token again.
func (l *loginRateLimiter) timeToNextToken(limiter *rate.Limiter) time.Duration {
	missing := 1 - limiter.Tokens()
	if missing <= 0 {
		return 0
	}
	return time.Duration(missing * float64(l.interval))
}

// check reports whether key has a token available without spending it. If
// not, retryAfter is the time until one is.
func (l *loginRateLimiter) check(key netip.Prefix) (time.Duration, bool) {
	limiter := l.limiterFor(key)
	if limiter.Tokens() >= 1 {
		return 0, true
	}
	return l.timeToNextToken(limiter), false
}

// take spends one token for key. It fails if a concurrent request from the
// same key spent the last token after check().
func (l *loginRateLimiter) take(key netip.Prefix) (time.Duration, bool) {
	limiter := l.limiterFor(key)
	if limiter.Allow() {
		return 0, true
	}
	return l.timeToNextToken(limiter), false
}

// clientIPKey returns the rate limiting key for a client address as found in
// http.Request.RemoteAddr: the address itself for IPv4 and the /64 network
// for IPv6, since a single IPv6 client commonly controls a whole /64. The
// server terminates TLS itself so RemoteAddr is the real client address.
func clientIPKey(remoteAddr string) (netip.Prefix, error) {
	addrPort, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("clientIPKey: unable to parse remote address '%s': %w", remoteAddr, err)
	}

	addr := addrPort.Addr().Unmap()
	if addr.Is4() {
		return addr.Prefix(32)
	}
	return addr.Prefix(64)
}

// retryAfterSeconds formats d for a Retry-After header: whole seconds,
// rounded up, at least 1.
func retryAfterSeconds(d time.Duration) string {
	secs := max(int64((d+time.Second-1)/time.Second), 1)
	return strconv.FormatInt(secs, 10)
}

type (
	authDataKey       struct{}
	clientIPKeyCtxKey struct{}
)

const (
	wwwAuthenticateHeader = "WWW-Authenticate"
	apiAuthRealm          = "SUNET CDN Manager"
)

func authChallenge(scheme string, realm string) string {
	return fmt.Sprintf(`%s realm="%s"`, scheme, realm)
}

func sendHumaUnauthorized(logger *zerolog.Logger, api huma.API, humaCtx huma.Context) {
	humaCtx.AppendHeader(wwwAuthenticateHeader, authChallenge("Basic", apiAuthRealm))
	humaCtx.AppendHeader(wwwAuthenticateHeader, authChallenge("Bearer", apiAuthRealm))
	err := huma.WriteErr(api, humaCtx, http.StatusUnauthorized, "Unauthorized")
	if err != nil {
		logger.Err(err).Msg("sendHumaUnauthorized: writing auth challenge response")
	}
}

// Login page/form for browser based (not API) requests
func renderLoginPage(w http.ResponseWriter, r *http.Request, msg components.LoginPageMessage) error {
	component := components.LoginPage(msg)
	err := component.Render(r.Context(), w)
	return err
}

func redirectToLoginPage(w http.ResponseWriter, r *http.Request, preLogin *preLoginCookies) {
	logger := hlog.FromRequest(r)

	// Change only the return-to path in the existing pre-login cookie
	// instead of writing a new one, which would drop the OIDC data of a
	// Keycloak login in progress, e.g. in another tab, and make its
	// callback fail. A missing or invalid cookie reads as empty.
	pre, err := preLogin.read(r)
	if err != nil && !errors.Is(err, http.ErrNoCookie) {
		logger.Info().Err(err).Msg("redirectToLoginPage: ignoring invalid pre-login cookie")
	}

	// If this was a GET, store the target so we can send the user back to
	// where they were trying to go. For other methods like POST or PUT we
	// cannot easily redirect the browser to the correct place, so just send
	// them to the console.
	if r.Method == http.MethodGet {
		// Stash the path the user was trying to reach so we can send
		// them back there after authentication. r.URL.RequestURI() is
		// "path?query" with no scheme/host which guarantees same-origin
		// by construction. If a user has e.g. multiple tabs open this results
		// in Last-write-wins which should be good enough: a single browser
		// session has a single most-recent intent.
		//
		// The main reason of storing the return-to path in the signed
		// pre-login cookie over using e.g. a return_to query param is that
		// this means we can trust that the value was written by our server
		// rather than whatever free-form input was forged by a client via
		// e.g. "?return_to=https://evil.example..."
		requestURI := r.URL.RequestURI()

		// Try to not exceed cookie size limits
		if len(requestURI) > 1024 {
			http.Error(w, fmt.Sprintf("request URI too long for session cookie: %d", len(requestURI)), http.StatusRequestURITooLong)
			return
		}

		pre.ReturnTo = requestURI
		if err := preLogin.write(w, pre); err != nil {
			// Losing the deep-link is acceptable degradation; failing
			// the response is not.
			logger.Err(err).Msg("redirectToLoginPage: failed to store pending return-to in pre-login cookie")
		}
	} else if pre.ReturnTo != "" {
		// For other methods clean up potentially stale redirect
		// target to make sure we end up at the default location
		// instead. Without one there is nothing to write: rewriting
		// the cookie would only extend the lifetime of its OIDC data.
		pre.ReturnTo = ""
		if pre.OIDC == nil {
			clearCookie(w, preLoginCookieName)
		} else if err := preLogin.write(w, pre); err != nil {
			logger.Err(err).Msg("redirectToLoginPage: failed to clear return-to in pre-login cookie")
		}
	}

	if r.Header.Get("HX-Request") != "" {
		// This is a htmx request (probably due to the use of
		// hx-boost). Instead of sending a normal redirect which would
		// lead to htmx swapping the login page into the body instruct
		// it to do a full reload of the whole page with a response header.
		w.Header().Add("HX-Redirect", cdntypes.AuthLoginPath)

		logger.Info().Msg("issuing HX-Redirect to login page")
		// From https://htmx.org/headers/hx-redirect/
		// ===
		// Response headers are not processed on 3xx response codes.
		// ===
		_, err := fmt.Fprintf(w, "HX-Redirect header is set to '%s'", cdntypes.AuthLoginPath)
		if err != nil {
			logger.Err(err).Msg("redirectToLoginPage: unable to write HX-Redirect response")
		}
		return
	}

	validatedRedirect(cdntypes.AuthLoginPath, w, r, http.StatusFound)
}

func createLoginCacheKey(userID pgtype.UUID, expectedPasswordHash []byte, expectedSalt []byte, password string) string {
	var loginCacheKey []byte
	loginCacheKey = append(loginCacheKey, userID.String()...)
	loginCacheKey = append(loginCacheKey, expectedPasswordHash...)
	loginCacheKey = append(loginCacheKey, expectedSalt...)
	loginCacheKey = append(loginCacheKey, password...)
	hashedCacheKeyBytes := sha256.Sum256(loginCacheKey)
	hashedCacheKey := hex.EncodeToString(hashedCacheKeyBytes[:])

	return hashedCacheKey
}

// dummyArgon2Salt is used when hashing the supplied password for a username
// that does not exist (or is not a local user with a password) so the
// response time does not reveal whether the user exists.
var dummyArgon2Salt = []byte("sunet-cdn-dummy!") // 16 bytes, like real salts

// verifyLocalUserPassword checks username and password for a user of the
// "local" auth provider, see checkArgon2Password.
// It also returns the stored argon2 key the password was checked against.
func verifyLocalUserPassword(ctx context.Context, logger *zerolog.Logger, dbc *dbConn, a2Slots *argon2Slots, loginLimiter *loginRateLimiter, loginCache *lru.Cache[string, struct{}], ipKey netip.Prefix, username string, password string) (cdntypes.AuthData, []byte, error) {
	var userID, roleID pgtype.UUID
	var orgs []cdntypes.OrgRef // nil if not belonging to any organization
	var stored argon2Data
	var superuser bool
	var roleName string

	// Query the pool directly instead of using a transaction so the
	// connection is returned to the pool when Scan() is done, before any
	// hashing starts.
	found := false
	queryCtx, queryCancel := context.WithTimeout(ctx, dbc.queryTimeout)
	defer queryCancel()
	err := dbc.dbPool.QueryRow(
		queryCtx,
		`SELECT
			users.id,
			`+userOrgRecordsColumn+`,
			users.role_id,
			roles.name,
			roles.superuser,
			user_argon2keys.key,
			user_argon2keys.salt,
			user_argon2keys.time,
			user_argon2keys.memory,
			user_argon2keys.threads,
			user_argon2keys.tag_size
		FROM users
		JOIN user_argon2keys ON users.id = user_argon2keys.user_id
		JOIN roles ON users.role_id = roles.id
		JOIN auth_providers ap ON users.auth_provider_id = ap.id
		WHERE users.display_name=$1 AND ap.name=$2`,
		username, cdntypes.LocalAuthProvider,
	).Scan(
		&userID,
		&orgs,
		&roleID,
		&roleName,
		&superuser,
		&stored.key,
		&stored.salt,
		&stored.argonTime,
		&stored.argonMemory,
		&stored.argonThreads,
		&stored.argonTagSize,
	)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return cdntypes.AuthData{}, nil, fmt.Errorf("verifyLocalUserPassword: unable to look up user: %w", err)
		}
		// No such user, not a local user or no password set: hashed
		// against dummy values by checkArgon2Password().
	} else {
		found = true
	}

	_, err = checkArgon2Password(ctx, logger, a2Slots, loginLimiter, loginCache, ipKey, found, userID, stored, password)
	if err != nil {
		return cdntypes.AuthData{}, nil, err
	}

	ad := cdntypes.AuthData{
		Username:  &username,
		UserID:    &userID,
		Orgs:      orgs,
		RoleID:    roleID,
		RoleName:  roleName,
		Superuser: superuser,
	}

	// The key is checked again when a console session is created, see
	// argon2KeyStillCurrent
	return ad, stored.key, nil
}

// checkArgon2Password checks password against the stored argon2 data of a
// local user, found is false if there is no such user or it has no password.
// No database transaction or connection is held while the argon2 hash is
// calculated. Unknown users are hashed against dummy values and spend a rate
// limit token the same way as known ones, so the result does not reveal if a
// user exists. It returns nil if the password matches, along with how long
// it waited for an argon2 slot.
func checkArgon2Password(ctx context.Context, logger *zerolog.Logger, a2Slots *argon2Slots, loginLimiter *loginRateLimiter, loginCache *lru.Cache[string, struct{}], ipKey netip.Prefix, found bool, userID pgtype.UUID, stored argon2Data, password string) (time.Duration, error) {
	var hashedCacheKey string
	if found {
		hashedCacheKey = createLoginCacheKey(userID, stored.key, stored.salt, password)
		if _, ok := loginCache.Get(hashedCacheKey); ok {
			logger.Info().Msgf("login cache hit for userID '%s'", userID.String())
			return 0, nil
		}
		logger.Info().Msgf("login cache miss for userID '%s'", userID.String())
	} else {
		// Hash against dummy values so an unknown user costs the same
		// as a known one, see dummyArgon2Salt.
		logger.Info().Msg("local user not found or without password, hashing against dummy values")
		a2Settings := newArgon2DefaultSettings()
		stored = argon2Data{
			key:            make([]byte, a2Settings.argonTagSize),
			salt:           dummyArgon2Salt,
			argon2Settings: a2Settings,
		}
	}

	// Check (without spending) before waiting for a slot and spend once a
	// slot is held, so a request that gives up waiting never costs the
	// client a token. See loginRateLimiter.
	if retryAfter, ok := loginLimiter.check(ipKey); !ok {
		logger.Info().Str("ip_key", ipKey.String()).Msg("password verification rate limited")
		return 0, &cdnerrors.LoginRateLimitedError{RetryAfter: retryAfter}
	}

	waitStart := time.Now()
	release, err := a2Slots.acquire(ctx)
	waited := time.Since(waitStart)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			logger.Info().Err(err).Str("ip_key", ipKey.String()).Msg("client went away while waiting for argon2 slot")
		} else {
			logger.Warn().Err(err).Str("ip_key", ipKey.String()).Int64("waiting", a2Slots.waiting.Load()).Msg("no free argon2 slot for password verification")
		}
		return waited, err
	}
	defer release()

	// Parallel requests with the same valid credentials can queue for a
	// slot before the first one has filled the cache, so look again now
	// that the slot is held instead of spending a token and hashing.
	if found {
		if _, ok := loginCache.Get(hashedCacheKey); ok {
			logger.Info().Msgf("login cache hit for userID '%s' after waiting for argon2 slot", userID.String())
			return waited, nil
		}
	}

	if retryAfter, ok := loginLimiter.take(ipKey); !ok {
		logger.Info().Str("ip_key", ipKey.String()).Msg("password verification rate limited")
		return waited, &cdnerrors.LoginRateLimitedError{RetryAfter: retryAfter}
	}

	if found {
		logger.Info().Msgf("calculating hash for userID '%s'", userID.String())
	}
	loginKey := argon2.IDKey([]byte(password), stored.salt, stored.argonTime, stored.argonMemory, stored.argonThreads, stored.argonTagSize)

	// Use subtle.ConstantTimeCompare() in an attempt to
	// not leak password contents via timing attack
	passwordMatch := subtle.ConstantTimeCompare(loginKey, stored.key) == 1
	if !found || !passwordMatch {
		return waited, cdnerrors.ErrBadPassword
	}

	evicted := loginCache.Add(hashedCacheKey, struct{}{})
	if evicted {
		logger.Info().Msg("adding key to loginCache resulted in eviction")
	}

	logger.Info().Msgf("successful login for userID '%s'", userID.String())

	return waited, nil
}

func jwtToAuthData(ctx context.Context, tx pgx.Tx, jwtToken jwt.Token) (cdntypes.AuthData, error) {
	var clientCredID, orgID, roleID pgtype.UUID
	var clientCredName, orgName, roleName string
	var superuser bool

	// Example content of jwt token:
	//{
	//  "exp": 1769522430,
	//  "iat": 1769522130,
	//  "jti": "e91b3156-0fc5-4e6f-ba0b-0d22829dce39",
	//  "iss": "http://localhost:55005/realms/sunet-cdn-manager",
	//  "aud": "sunet-cdn-manager",
	//  "sub": "9c6d4e96-0c03-4813-b3e7-8db4f61feb9f",
	//  "typ": "Bearer",
	//  "azp": "sunet-cdn-org-client-0f00ba36-ab0e-48ec-a3af-d271484884ca",
	//  "scope": "",
	//  "clientHost": "192.168.65.1",
	//  "clientAddress": "192.168.65.1",
	//  "client_id": "sunet-cdn-org-client-0f00ba36-ab0e-48ec-a3af-d271484884ca"
	//}
	//
	// The "sub" in a keycloak access token is the UUID of the related
	// service account. We only store the client_id we selected in our
	// database so use that instead. It is interesting that the same string
	// is present in the "azp" field above, but as the azp field is only
	// really specified for OIDC ID tokens prefer the Oauth2 client_id
	// instead as this seems more correct for an access token.
	var clientID string
	err := jwtToken.Get("client_id", &clientID)
	if err != nil {
		return cdntypes.AuthData{}, fmt.Errorf("jwtToAuthData(): looking up client_id failed: %w", err)
	}

	// The Get() will be happy as long as the claim exists at all, even
	// with an empty value, so verify it is was not empty.
	if clientID == "" {
		return cdntypes.AuthData{}, errors.New("jwtToAuthData(): client_id is empty")
	}

	err = tx.QueryRow(
		ctx,
		`SELECT
			org_keycloak_client_credentials.id,
			org_keycloak_client_credentials.name,
			org_keycloak_client_credentials.org_id,
			orgs.name,
			org_keycloak_client_credentials.role_id,
			roles.name,
			roles.superuser
		FROM org_keycloak_client_credentials
		JOIN roles ON org_keycloak_client_credentials.role_id = roles.id
		LEFT JOIN orgs ON org_keycloak_client_credentials.org_id = orgs.id
		WHERE org_keycloak_client_credentials.client_id=$1`,
		clientID,
	).Scan(
		&clientCredID,
		&clientCredName,
		&orgID,
		&orgName,
		&roleID,
		&roleName,
		&superuser,
	)
	if err != nil {
		return cdntypes.AuthData{}, err
	}

	return cdntypes.AuthData{
		Username:           nil,
		UserID:             nil,
		Orgs:               []cdntypes.OrgRef{{ID: orgID, Name: orgName}}, // a client credential belongs to exactly one org
		RoleID:             roleID,
		RoleName:           roleName,
		Superuser:          superuser,
		ClientCredName:     &clientCredName,
		ClientCredID:       &clientCredID,
		ClientCredClientID: &clientID,
	}, nil
}

func addUserToRequestLog(logger *zerolog.Logger, ad cdntypes.AuthData) {
	logger.UpdateContext(func(c zerolog.Context) zerolog.Context {
		if ad.Username != nil {
			c = c.Str("username", *ad.Username)
		}
		if ad.UserID != nil {
			c = c.Str("user_id", ad.UserID.String())
		}
		if len(ad.Orgs) > 0 {
			orgIDs := make([]string, 0, len(ad.Orgs))
			for _, o := range ad.Orgs {
				orgIDs = append(orgIDs, o.ID.String())
			}
			c = c.Strs("org_ids", orgIDs)
		}
		if ad.ClientCredName != nil {
			c = c.Str("client_cred_name", *ad.ClientCredName)
		}
		if ad.ClientCredID != nil {
			c = c.Str("client_cred_id", ad.ClientCredID.String())
		}
		if ad.ClientCredClientID != nil {
			c = c.Str("client_cred_client_id", *ad.ClientCredClientID)
		}
		c = c.Bool("superuser", ad.Superuser)
		return c
	})
}

// userOrgRecordsColumn selects the orgs of the user in the users row of the
// outer query as an array of (id, name) records ordered by org name. The
// record's field order must match cdntypes.OrgRef (ID, Name).
const userOrgRecordsColumn = "(SELECT array_agg((o.id, o.name) ORDER BY o.name) FROM user_orgs uo JOIN orgs o ON o.id = uo.org_id WHERE uo.user_id = users.id) AS orgs"

// userOrgNamesColumn selects the names of the orgs of the user in the users
// row of the outer query, ordered by name.
const userOrgNamesColumn = "(SELECT array_agg(o.name ORDER BY o.name) FROM user_orgs uo JOIN orgs o ON o.id = uo.org_id WHERE uo.user_id = users.id) AS org_names"

// userOrgIDsColumn selects the IDs of the orgs of the user in the users row
// of the outer query, ordered by org name, or NULL if the user is in no org.
// A correlated subquery keeps the outer query at one row per user.
const userOrgIDsColumn = "(SELECT array_agg(uo.org_id ORDER BY o.name) FROM user_orgs uo JOIN orgs o ON o.id = uo.org_id WHERE uo.user_id = users.id) AS org_ids"

// selectUsersQuery selects the columns of the user API type, for
// selectUsers and selectUser to add their own WHERE and ORDER BY to.
const selectUsersQuery = "SELECT id, display_name, " + userOrgIDsColumn + ", role_id FROM users"

// orgIDsOrEmpty returns orgIDs, or an empty slice if it is nil, so that a
// user in no org has org_ids [] in JSON rather than null.
func orgIDsOrEmpty(orgIDs []pgtype.UUID) []pgtype.UUID {
	if orgIDs == nil {
		return []pgtype.UUID{}
	}
	return orgIDs
}

func selectUsers(ctx context.Context, dbPool *pgxpool.Pool, logger *zerolog.Logger, ad cdntypes.AuthData) ([]user, error) {
	var rows pgx.Rows
	var err error
	if ad.Superuser {
		rows, err = dbPool.Query(ctx, selectUsersQuery+" ORDER BY display_name")
		if err != nil {
			logger.Err(err).Msg("unable to query for users")
			return nil, fmt.Errorf("unable to query for users")
		}
	} else if ad.UserID != nil && len(ad.Orgs) > 0 {
		// Only the caller themself. A user in no org stays forbidden.
		rows, err = dbPool.Query(ctx, selectUsersQuery+" WHERE users.id=$1 ORDER BY display_name", *ad.UserID)
		if err != nil {
			return nil, fmt.Errorf("unable to query for users for organization: %w", err)
		}
	} else {
		return nil, cdnerrors.ErrForbidden
	}

	users, err := pgx.CollectRows(rows, pgx.RowToStructByName[user])
	if err != nil {
		logger.Err(err).Msg("unable to CollectRows for users")
		return nil, errors.New("unable to get rows for users")
	}

	for i := range users {
		users[i].OrgIDs = orgIDsOrEmpty(users[i].OrgIDs)
	}

	return users, nil
}

func selectUser(ctx context.Context, dbPool *pgxpool.Pool, userID pgtype.UUID, ad cdntypes.AuthData) (user, error) {
	u := user{}
	if !ad.Superuser && ad.UserID == nil {
		return user{}, cdnerrors.ErrNotFound
	}
	if !ad.Superuser && *ad.UserID != userID {
		return user{}, cdnerrors.ErrNotFound
	}
	err := dbPool.QueryRow(ctx, selectUsersQuery+" WHERE id = $1", userID).Scan(&u.ID, &u.DisplayName, &u.OrgIDs, &u.RoleID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return user{}, cdnerrors.ErrNotFound
		}
		return user{}, fmt.Errorf("selectUser: query failed: %w", err)
	}
	u.OrgIDs = orgIDsOrEmpty(u.OrgIDs)
	return u, nil
}

type argon2Data struct {
	key  []byte
	salt []byte
	argon2Settings
}

func passwordToArgon2(ctx context.Context, a2Slots *argon2Slots, password string) (argon2Data, error) {
	argon2Settings := newArgon2DefaultSettings()

	// Generate 16 byte (128 bit) salt as
	// recommended for argon2 in RFC 9106
	saltLen := 16

	salt := make([]byte, saltLen)
	_, err := rand.Read(salt)
	if err != nil {
		return argon2Data{}, fmt.Errorf("unable to create argon2 salt: %w", err)
	}

	// Protect access to memory intensive hash calculation to not overwhelm server if handling many concurrect connections.
	release, err := a2Slots.acquire(ctx)
	if err != nil {
		return argon2Data{}, err
	}
	defer release()

	key := argon2.IDKey([]byte(password), salt, argon2Settings.argonTime, argon2Settings.argonMemory, argon2Settings.argonThreads, argon2Settings.argonTagSize)

	return argon2Data{
		key:            key,
		salt:           salt,
		argon2Settings: argon2Settings,
	}, nil
}

func upsertArgon2Tx(ctx context.Context, tx pgx.Tx, userID pgtype.UUID, a2Data argon2Data) (pgtype.UUID, error) {
	var keyID pgtype.UUID
	err := tx.QueryRow(
		ctx,
		"INSERT INTO user_argon2keys (key, salt, time, memory, threads, tag_size, user_id) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (user_id) DO UPDATE SET key = $1, salt = $2, time = $3, memory = $4, threads = $5, tag_size = $6 RETURNING id",
		a2Data.key,
		a2Data.salt,
		a2Data.argonTime,
		a2Data.argonMemory,
		a2Data.argonThreads,
		a2Data.argonTagSize,
		userID,
	).Scan(&keyID)
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("unable to UPDATE user argon2 data: %w", err)
	}

	return keyID, nil
}

// argon2KeyUnchanged locks the argon2 row of the user and verifies the stored
// key is still the one an old password was verified against outside of the
// transaction. If not, the password was changed in the meantime.
func argon2KeyUnchanged(ctx context.Context, tx pgx.Tx, userID pgtype.UUID, verifiedKey []byte) error {
	var storedKey []byte
	err := tx.QueryRow(ctx, "SELECT key FROM user_argon2keys WHERE user_id = $1 FOR UPDATE", userID).Scan(&storedKey)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return cdnerrors.ErrBadOldPassword
		}
		return fmt.Errorf("argon2KeyUnchanged: unable to look up argon2 key: %w", err)
	}

	if subtle.ConstantTimeCompare(storedKey, verifiedKey) != 1 {
		return cdnerrors.ErrBadOldPassword
	}

	return nil
}

func getClientCredEncryptionKeys(conf config.Config) ([][]byte, error) {
	if len(conf.KeycloakClientAdmin.EncryptionSalt) != 32 {
		return nil, errors.New("getClientCredEncryptionKeys: client admin salt must be a 32-character hex string")
	}

	salt, err := saltFromHex(conf.KeycloakClientAdmin.EncryptionSalt)
	if err != nil {
		return nil, fmt.Errorf("getClientCredEncryptionKeys: cannot decode salt hex: %w", err)
	}

	argon2Settings := newArgon2DefaultSettings()

	encKeys := [][]byte{}
	for _, password := range conf.KeycloakClientAdmin.EncryptionPasswords {
		encKeys = append(
			encKeys,
			argon2.IDKey(
				[]byte(password),
				salt,
				argon2Settings.argonTime,
				argon2Settings.argonMemory,
				argon2Settings.argonThreads,
				chacha20poly1305.KeySize,
			),
		)
	}

	return encKeys, nil
}

func saltFromHex(hexString string) ([]byte, error) {
	if len(hexString) != 32 {
		return nil, fmt.Errorf("saltFromHex: hex string must be 32 hex characters long")
	}
	salt, err := hex.DecodeString(hexString)
	if err != nil {
		return nil, fmt.Errorf("saltFromHex: cannot decode salt hex: %w", err)
	}
	return salt, nil
}

func setLocalPassword(ctx context.Context, logger *zerolog.Logger, ad cdntypes.AuthData, dbc *dbConn, a2Slots *argon2Slots, loginLimiter *loginRateLimiter, loginCache *lru.Cache[string, struct{}], ipKey netip.Prefix, userID pgtype.UUID, oldPassword string, newPassword string) (pgtype.UUID, error) {
	// A superuser can change any password and a normal user can only change their own password
	if !ad.Superuser && ad.UserID == nil {
		return pgtype.UUID{}, cdnerrors.ErrForbidden
	}
	if !ad.Superuser && *ad.UserID != userID {
		return pgtype.UUID{}, cdnerrors.ErrForbidden
	}

	// Look up the auth provider before hashing anything so a non-local
	// user gets ErrNotLocalUser instead of a misleading "bad old
	// password". The stored argon2 data is fetched by user ID in the same
	// query, so a rename of the user can not affect the old password check
	// below. A user without a password has no user_argon2keys row, so those
	// columns are nullable here.
	found := false
	var stored argon2Data
	if !ad.Superuser {
		var authProviderName string
		var argon2Time, argon2Memory, argon2TagSize *uint32
		var argon2Threads *uint8
		queryCtx, queryCancel := context.WithTimeout(ctx, dbc.queryTimeout)
		err := dbc.dbPool.QueryRow(
			queryCtx,
			`SELECT
				auth_providers.name,
				user_argon2keys.key,
				user_argon2keys.salt,
				user_argon2keys.time,
				user_argon2keys.memory,
				user_argon2keys.threads,
				user_argon2keys.tag_size
			FROM users
			JOIN auth_providers ON users.auth_provider_id = auth_providers.id
			LEFT JOIN user_argon2keys ON users.id = user_argon2keys.user_id
			WHERE users.id = $1`,
			userID,
		).Scan(
			&authProviderName,
			&stored.key,
			&stored.salt,
			&argon2Time,
			&argon2Memory,
			&argon2Threads,
			&argon2TagSize,
		)
		queryCancel()
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return pgtype.UUID{}, cdnerrors.ErrNotFound
			}
			return pgtype.UUID{}, fmt.Errorf("setLocalPassword: unable to look up user: %w", err)
		}

		if authProviderName != cdntypes.LocalAuthProvider {
			return pgtype.UUID{}, cdnerrors.ErrNotLocalUser
		}

		if oldPassword == "" {
			return pgtype.UUID{}, cdnerrors.ErrOldPasswordRequired
		}

		if stored.key != nil {
			found = true
			stored.argonTime = *argon2Time
			stored.argonMemory = *argon2Memory
			stored.argonThreads = *argon2Threads
			stored.argonTagSize = *argon2TagSize
		}
	}

	// A password change can wait for an argon2 slot twice (old password
	// verification, then the new password hash). Both waits share one
	// waitTimeout budget so the request stays within the server write
	// timeout. Only time spent waiting for a slot counts, not time spent
	// hashing, so a slow hash does not make the second wait fail.
	var waited time.Duration

	// A normal user must supply the correct old password. Verify it
	// before the transaction below so no argon2 hashing happens while it
	// is open. The stored key it was verified against is checked again
	// inside the transaction via argon2KeyUnchanged().
	if !ad.Superuser {
		// Verify the old password before hashing the new one so a client
		// guessing old passwords is held back by the rate limiter before
		// costing us a second hash.
		var err error
		waited, err = checkArgon2Password(ctx, logger, a2Slots, loginLimiter, loginCache, ipKey, found, userID, stored, oldPassword)
		if err != nil {
			if errors.Is(err, cdnerrors.ErrBadPassword) {
				logger.Err(err).Msg("old password check failed")
				return pgtype.UUID{}, cdnerrors.ErrBadOldPassword
			}
			return pgtype.UUID{}, fmt.Errorf("setLocalPassword: old password verification failed: %w", err)
		}
	}

	// Hash the new password before the transaction to not keep it open
	// longer than necessary. If the budget is already used up slotCtx is
	// done from the start and acquire() gives up right away.
	slotCtx, slotCancel := context.WithTimeout(ctx, a2Slots.waitTimeout-waited)
	defer slotCancel()
	a2Data, err := passwordToArgon2(slotCtx, a2Slots, newPassword)
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("unable to generate argon2 data from newPassword: %w", err)
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	var keyID pgtype.UUID
	var revoked int64
	err = pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		// Lock the user and its auth provider, we only allow the
		// setting of passwords for users using the "local" auth provider
		var authProviderName string
		err := tx.QueryRow(dbCtx, "SELECT auth_providers.name FROM users JOIN auth_providers ON users.auth_provider_id = auth_providers.id WHERE users.id = $1 FOR SHARE", userID).Scan(&authProviderName)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return cdnerrors.ErrNotFound
			}
			return fmt.Errorf("setLocalPassword: unable to look up auth provider for user with id '%s': %w", userID, err)
		}

		if authProviderName != cdntypes.LocalAuthProvider {
			return cdnerrors.ErrNotLocalUser
		}

		// Make sure the password was not changed since the old
		// password was verified above.
		if !ad.Superuser {
			err := argon2KeyUnchanged(dbCtx, tx, userID, stored.key)
			if err != nil {
				return err
			}
		}

		keyID, err = upsertArgon2Tx(dbCtx, tx, userID, a2Data)
		if err != nil {
			return fmt.Errorf("unable to UPDATE user argon2 data: %w", err)
		}

		// End all console sessions of the user. This has to come after
		// upsertArgon2Tx, which locks the argon2 row: a login that
		// verified the old password either created its session before
		// that lock and it is deleted here, or it waits for this
		// transaction and then sees the new key, see
		// argon2KeyStillCurrent().
		revoked, err = consolesession.DeleteForUserTx(dbCtx, tx, userID)
		if err != nil {
			return fmt.Errorf("unable to end console sessions after password change: %w", err)
		}

		// Clear the login cache if the password is updated correctly. This should not be strictly
		// needed because the random salt added to the account should make sure even reuse of
		// the same password results in a different cache hash, but be careful just in case.
		lenBefore := loginCache.Len()
		loginCache.Purge()
		lenAfter := loginCache.Len()
		logger.Info().Msgf("purged login cache after successful password change, items before: %d, items after: %d", lenBefore, lenAfter)

		return nil
	})
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("setLocalPassword: transaction failed: %w", err)
	}

	logger.Info().Str("reason", "password_change").Str("target_user_id", userID.String()).Int64("count", revoked).Msg("session_revoked")

	return keyID, nil
}

func setCacheNodeMaintenance(ctx context.Context, ad cdntypes.AuthData, dbc *dbConn, cacheNodeNameOrID string, maintenance bool) error {
	if !ad.Superuser {
		return cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		cacheNodeIdent, err := newCacheNodeIdentifierForUpdate(dbCtx, tx, cacheNodeNameOrID)
		if err != nil {
			return fmt.Errorf("unable to parse cache node ID for maintenance: %w", err)
		}

		_, err = tx.Exec(dbCtx, "UPDATE cache_nodes SET maintenance = $1 WHERE id = $2", maintenance, cacheNodeIdent.id)
		if err != nil {
			return fmt.Errorf("unable to update maintenance mode for cache node: %w", err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("setCacheNodeMaintenance: transaction failed: %w", err)
	}

	return nil
}

// setServiceDisabled flips a service's disabled state. Disabling keeps the
// row, its uid_range, IP addresses, versions and quota slot, but removes the
// service from the cache-node and l4lb-node config endpoints, which makes the
// agent tear down its containers, on-disk state and BGP announcements.
func setServiceDisabled(ctx context.Context, ad cdntypes.AuthData, dbc *dbConn, orgNameOrID string, serviceNameOrID string, disabled bool) error {
	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		// lockUpdate because this transaction goes on to UPDATE the
		// services row; resolving with a shared lock first would make two
		// concurrent disable/enable requests for the same service deadlock
		// on the lock upgrade. A service outside the caller's scope is
		// indistinguishable from one that does not exist, and the scoped
		// query means a non-member never locks another org's row.
		serviceIdent, err := resolveService(dbCtx, tx, ad, serviceNameOrID, orgNameOrID, lockUpdate)
		if err != nil {
			return err
		}

		if disabled {
			// "AND time_disabled IS NULL" makes a repeated disable
			// idempotent instead of moving the timestamp forward.
			_, err = tx.Exec(dbCtx, "UPDATE services SET time_disabled = now() WHERE id = $1 AND time_disabled IS NULL", serviceIdent.id)
		} else {
			_, err = tx.Exec(dbCtx, "UPDATE services SET time_disabled = NULL WHERE id = $1", serviceIdent.id)
		}
		if err != nil {
			return fmt.Errorf("unable to update time_disabled for service: %w", err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("setServiceDisabled transaction failed: %w", err)
	}

	return nil
}

// setServiceVersionQuota changes the maximum number of versions a service may
// have. Only superusers may change it, and it cannot go below the number of
// versions the service already has.
func setServiceVersionQuota(ctx context.Context, ad cdntypes.AuthData, dbc *dbConn, orgNameOrID string, serviceNameOrID string, quota int64) error {
	if !ad.Superuser {
		return cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		// The services row is locked FOR UPDATE, the same lock
		// insertServiceVersionTx requires its caller to hold, so the
		// number of versions cannot change between the usage check
		// below and the UPDATE.
		serviceIdent, err := resolveService(dbCtx, tx, ad, serviceNameOrID, orgNameOrID, lockUpdate)
		if err != nil {
			return err
		}

		count, err := countServiceVersionsTx(dbCtx, tx, serviceIdent.id)
		if err != nil {
			return err
		}
		if quota < count {
			return fmt.Errorf("%w (quota %d, usage %d)", cdnerrors.ErrServiceVersionQuotaBelowUsage, quota, count)
		}

		_, err = tx.Exec(dbCtx, "UPDATE services SET version_quota = $1 WHERE id = $2", quota, serviceIdent.id)
		if err != nil {
			return fmt.Errorf("unable to update version_quota for service: %w", err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("setServiceVersionQuota transaction failed: %w", err)
	}

	return nil
}

func setCacheNodeGroup(ctx context.Context, ad cdntypes.AuthData, dbc *dbConn, cacheNodeNameOrID string, nodeGroupNameOrID string) error {
	if !ad.Superuser {
		return cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		// Resolve the node group before the cache node. deleteNodeGroup locks
		// the node_groups row and then, inside its DELETE, takes FOR KEY SHARE
		// on the cache_nodes rows referencing it. Taking these two locks in the
		// other order would let each transaction hold what the other waits for,
		// which PostgreSQL breaks by aborting one with SQLSTATE 40P01.
		nodeGroupIdent, err := newNodeGroupIdentifier(dbCtx, tx, nodeGroupNameOrID)
		if err != nil {
			return fmt.Errorf("unable to parse nodeGroupIdent group ID for cache node-group: %w", err)
		}

		cacheNodeIdent, err := newCacheNodeIdentifierForUpdate(dbCtx, tx, cacheNodeNameOrID)
		if err != nil {
			return fmt.Errorf("unable to parse cacheNodeIdent node ID for node-group: %w", err)
		}

		_, err = tx.Exec(dbCtx, "UPDATE cache_nodes SET node_group_id = $1 WHERE id = $2", nodeGroupIdent.id, cacheNodeIdent.id)
		if err != nil {
			return fmt.Errorf("unable to set node group for cache node: %w", err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("setCacheNodeGroup: transaction failed: %w", err)
	}

	return nil
}

func selectCacheNodes(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData) ([]cdntypes.CacheNode, error) {
	if !ad.Superuser {
		return nil, cdnerrors.ErrForbidden
	}

	var rows pgx.Rows
	var err error

	rows, err = dbc.dbPool.Query(
		ctx,
		`SELECT
			cache_nodes.id,
			cache_nodes.name,
			cache_nodes.description,
			cache_nodes.maintenance,
			COALESCE(agg_addresses.addresses, ARRAY[]::inet[]) as addresses
		FROM cache_nodes
		LEFT JOIN (
			SELECT node_id, array_agg(address ORDER BY address) as addresses
			FROM cache_node_addresses
			GROUP BY node_id
		) AS agg_addresses ON agg_addresses.node_id = cache_nodes.id
		ORDER BY cache_nodes.name
		`,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to query for all cache nodes: %w", err)
	}

	cacheNodes, err := pgx.CollectRows(rows, pgx.RowToStructByName[cdntypes.CacheNode])
	if err != nil {
		return nil, fmt.Errorf("unable to CollectRows for cache nodes: %w", err)
	}

	return cacheNodes, nil
}

func createCacheNode(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, name string, description string, addresses []netip.Addr, maintenance bool) (cdntypes.CacheNode, error) {
	if !ad.Superuser {
		return cdntypes.CacheNode{}, cdnerrors.ErrForbidden
	}

	var err error

	var cacheNodeID pgtype.UUID

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err = pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		cacheNodeID, err = insertCacheNodeTx(dbCtx, tx, name, description, addresses, maintenance)
		return err
	})
	if err != nil {
		if errors.Is(err, cdnerrors.ErrAlreadyExists) {
			return cdntypes.CacheNode{}, err
		}
		return cdntypes.CacheNode{}, fmt.Errorf("createCacheNode: transaction failed: %w", err)
	}

	return cdntypes.CacheNode{
		Name:        name,
		ID:          cacheNodeID,
		Description: description,
		Addresses:   addresses,
		Maintenance: maintenance,
	}, nil
}

func insertCacheNodeTx(ctx context.Context, tx pgx.Tx, name string, description string, addresses []netip.Addr, maintenance bool) (pgtype.UUID, error) {
	var cacheNodeID pgtype.UUID
	err := tx.QueryRow(ctx, "INSERT INTO cache_nodes (name, description, maintenance) VALUES ($1, $2, $3) RETURNING id", name, description, maintenance).Scan(&cacheNodeID)
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
			switch pgErr.Code {
			case pgUniqueViolation:
				return pgtype.UUID{}, cdnerrors.ErrAlreadyExists
			case pgCheckViolation:
				return pgtype.UUID{}, cdnerrors.ErrCheckViolation
			}
		}
		return pgtype.UUID{}, fmt.Errorf("INSERT cache node failed: %w", err)
	}

	for _, address := range addresses {
		var cacheNodeAddressID pgtype.UUID
		err = tx.QueryRow(ctx, "INSERT INTO cache_node_addresses (node_id, address) VALUES ($1, $2) RETURNING id", cacheNodeID, address).Scan(&cacheNodeAddressID)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == pgUniqueViolation {
				return pgtype.UUID{}, &cdnerrors.AddressConflictError{Address: address.String()}
			}
			return pgtype.UUID{}, fmt.Errorf("INSERT cache node address failed: %w", err)
		}
	}

	return cacheNodeID, nil
}

func setL4LBNodeMaintenance(ctx context.Context, ad cdntypes.AuthData, dbc *dbConn, l4lbNodeNameOrID string, maintenance bool) error {
	if !ad.Superuser {
		return cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		l4lbNodeIdent, err := newL4LBNodeIdentifierForUpdate(dbCtx, tx, l4lbNodeNameOrID)
		if err != nil {
			return fmt.Errorf("unable to parse l4lbNodeIdent node ID for maintenance: %w", err)
		}

		_, err = tx.Exec(dbCtx, "UPDATE l4lb_nodes SET maintenance = $1 WHERE id = $2", maintenance, l4lbNodeIdent.id)
		if err != nil {
			return fmt.Errorf("unable to update maintenance mode for l4lb node: %w", err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("setL4LBNodeMaintenance: transaction failed: %w", err)
	}

	return nil
}

func setL4LBNodeGroup(ctx context.Context, ad cdntypes.AuthData, dbc *dbConn, l4lbNodeNameOrID string, nodeGroupNameOrID string) error {
	if !ad.Superuser {
		return cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		// Resolve the node group before the l4lb node, for the lock ordering
		// reason spelled out in setCacheNodeGroup.
		nodeGroupIdent, err := newNodeGroupIdentifier(dbCtx, tx, nodeGroupNameOrID)
		if err != nil {
			return fmt.Errorf("unable to parse nodeGroupIdent group ID for l4lb node-group: %w", err)
		}

		l4lbNodeIdent, err := newL4LBNodeIdentifierForUpdate(dbCtx, tx, l4lbNodeNameOrID)
		if err != nil {
			return fmt.Errorf("unable to parse l4lbNodeIdent node ID for node-group: %w", err)
		}

		_, err = tx.Exec(dbCtx, "UPDATE l4lb_nodes SET node_group_id = $1 WHERE id = $2", nodeGroupIdent.id, l4lbNodeIdent.id)
		if err != nil {
			return fmt.Errorf("unable to set node group for l4lb node: %w", err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("setL4LBNodeGroup: transaction failed: %w", err)
	}

	return nil
}

func selectL4LBNodes(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData) ([]cdntypes.L4LBNode, error) {
	if !ad.Superuser {
		return nil, cdnerrors.ErrForbidden
	}

	var rows pgx.Rows
	var err error

	rows, err = dbc.dbPool.Query(
		ctx,
		`SELECT
			l4lb_nodes.id,
			l4lb_nodes.name,
			l4lb_nodes.description,
			l4lb_nodes.maintenance,
			COALESCE(agg_addresses.addresses, ARRAY[]::inet[]) as addresses
		FROM l4lb_nodes
		LEFT JOIN (
			SELECT node_id, array_agg(address ORDER BY address) as addresses
			FROM l4lb_node_addresses
			GROUP BY node_id
		) AS agg_addresses ON agg_addresses.node_id = l4lb_nodes.id
		ORDER BY name`,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to query for all l4lb nodes: %w", err)
	}

	l4lbNodes, err := pgx.CollectRows(rows, pgx.RowToStructByName[cdntypes.L4LBNode])
	if err != nil {
		return nil, fmt.Errorf("unable to CollectRows for l4lb nodes: %w", err)
	}

	return l4lbNodes, nil
}

func createL4LBNode(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, name string, description string, addresses []netip.Addr, maintenance bool) (cdntypes.L4LBNode, error) {
	if !ad.Superuser {
		return cdntypes.L4LBNode{}, cdnerrors.ErrForbidden
	}

	var err error

	var l4lbNodeID pgtype.UUID

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err = pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		l4lbNodeID, err = insertL4LBNodeTx(dbCtx, tx, name, description, addresses, maintenance)
		return err
	})
	if err != nil {
		if errors.Is(err, cdnerrors.ErrAlreadyExists) {
			return cdntypes.L4LBNode{}, err
		}
		return cdntypes.L4LBNode{}, fmt.Errorf("createL4LBNode: transaction failed: %w", err)
	}

	return cdntypes.L4LBNode{
		Name:        name,
		ID:          l4lbNodeID,
		Description: description,
		Addresses:   addresses,
		Maintenance: maintenance,
	}, nil
}

func insertL4LBNodeTx(ctx context.Context, tx pgx.Tx, name string, description string, addresses []netip.Addr, maintenance bool) (pgtype.UUID, error) {
	var l4lbNodeID pgtype.UUID
	err := tx.QueryRow(ctx, "INSERT INTO l4lb_nodes (name, description, maintenance) VALUES ($1, $2, $3) RETURNING id", name, description, maintenance).Scan(&l4lbNodeID)
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
			switch pgErr.Code {
			case pgUniqueViolation:
				return pgtype.UUID{}, cdnerrors.ErrAlreadyExists
			case pgCheckViolation:
				return pgtype.UUID{}, cdnerrors.ErrCheckViolation
			}
		}
		return pgtype.UUID{}, fmt.Errorf("INSERT l4lb node failed: %w", err)
	}

	for _, address := range addresses {
		var l4lbAddressID pgtype.UUID
		err = tx.QueryRow(ctx, "INSERT INTO l4lb_node_addresses (node_id, address) VALUES ($1, $2) RETURNING id", l4lbNodeID, address).Scan(&l4lbAddressID)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == pgUniqueViolation {
				return pgtype.UUID{}, &cdnerrors.AddressConflictError{Address: address.String()}
			}
			return pgtype.UUID{}, fmt.Errorf("INSERT l4lb node IP address failed: %w", err)
		}
	}

	return l4lbNodeID, nil
}

func createUser(ctx context.Context, dbc *dbConn, displayName string, role string, orgs []string, a2Data *argon2Data, ad cdntypes.AuthData) (user, error) {
	if !ad.Superuser {
		return user{}, cdnerrors.ErrForbidden
	}

	var err error

	var userID pgtype.UUID
	var orgIDs []pgtype.UUID

	var roleIdent roleIdentifier

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err = pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		requestedOrgIDs, err := resolveUserOrgsTx(dbCtx, tx, orgs)
		if err != nil {
			return fmt.Errorf("unable to resolve organizations for user INSERT: %w", err)
		}

		roleIdent, err = newRoleIdentifier(dbCtx, tx, role)
		if err != nil {
			return fmt.Errorf("unable to parse role for user INSERT: %w", err)
		}

		authProviderID, err := authProviderNameToIDTx(dbCtx, tx, cdntypes.LocalAuthProvider)
		if err != nil {
			return fmt.Errorf("unable to resolve authProvider name to ID: %w", err)
		}

		userID, err = insertUserTx(dbCtx, tx, displayName, roleIdent.id, authProviderID)
		if err != nil {
			return fmt.Errorf("createUser: INSERT failed: %w", err)
		}

		// A new user has no console sessions to end, so whether this
		// changed anything does not matter.
		_, err = setUserOrgsTx(dbCtx, tx, userID, requestedOrgIDs)
		if err != nil {
			return fmt.Errorf("createUser: unable to set organizations: %w", err)
		}

		orgIDs, err = selectUserOrgIDsTx(dbCtx, tx, userID)
		if err != nil {
			return fmt.Errorf("createUser: %w", err)
		}

		// When provided, set password atomically with user creation so
		// the operation either fully succeeds or fully rolls back.
		if a2Data != nil {
			_, err = upsertArgon2Tx(dbCtx, tx, userID, *a2Data)
			if err != nil {
				return fmt.Errorf("createUser: password set failed: %w", err)
			}
		}

		return nil
	})
	if err != nil {
		return user{}, fmt.Errorf("createUser: transaction failed: %w", err)
	}

	return user{
		ID:          userID,
		DisplayName: displayName,
		RoleID:      roleIdent.id,
		OrgIDs:      orgIDs,
	}, nil
}

func deleteUser(ctx context.Context, logger *zerolog.Logger, dbc *dbConn, ad cdntypes.AuthData, userID pgtype.UUID) (string, error) {
	if !ad.Superuser {
		return "", cdnerrors.ErrForbidden
	}
	if ad.UserID == nil {
		return "", cdnerrors.ErrForbidden
	}
	if *ad.UserID == userID {
		return "", cdnerrors.ErrSelfDelete
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	var displayName string
	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		err := tx.QueryRow(dbCtx, "DELETE FROM users WHERE id = $1 RETURNING display_name", userID).Scan(&displayName)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return cdnerrors.ErrNotFound
			}
			return fmt.Errorf("unable to DELETE user: %w", err)
		}
		return nil
	})
	if err != nil {
		logger.Err(err).Msg("deleteUser transaction failed")
		return "", fmt.Errorf("deleteUser transaction failed: %w", err)
	}

	return displayName, nil
}

func insertUserTx(ctx context.Context, tx pgx.Tx, displayName string, roleID pgtype.UUID, authProviderID pgtype.UUID) (pgtype.UUID, error) {
	var userID pgtype.UUID
	err := tx.QueryRow(ctx, "INSERT INTO users (display_name, role_id, auth_provider_id) VALUES ($1, $2, $3) RETURNING id", displayName, roleID, authProviderID).Scan(&userID)
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
			switch pgErr.Code {
			case pgUniqueViolation:
				return pgtype.UUID{}, cdnerrors.ErrAlreadyExists
			case pgCheckViolation:
				return pgtype.UUID{}, cdnerrors.ErrCheckViolation
			}
		}
		return pgtype.UUID{}, fmt.Errorf("INSERT user failed: %w", err)
	}

	return userID, nil
}

// Helpers for converting names to IDs and back.
// The use of FOR SHARE in selects is to make sure later operations in the
// already created transaction can know that nothing learned from these selects
// has changed under their feet at the time of a write. FOR SHARE should be
// fairly safe since multiple readers can hold them at once, but we need to be
// careful to not introduce deadlocks if contending with FOR UPDATE calls etc.
func authProviderNameToIDTx(ctx context.Context, tx pgx.Tx, name string) (pgtype.UUID, error) {
	var authProviderID pgtype.UUID
	err := tx.QueryRow(ctx, "SELECT id FROM auth_providers WHERE name=$1 FOR SHARE", name).Scan(&authProviderID)
	if err != nil {
		return pgtype.UUID{}, err
	}
	return authProviderID, nil
}

func updateUserTx(ctx context.Context, tx pgx.Tx, userID pgtype.UUID, displayName string, roleID pgtype.UUID) error {
	_, err := tx.Exec(ctx, "UPDATE users SET display_name = $1, role_id = $2 WHERE id = $3", displayName, roleID, userID)
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
			switch pgErr.Code {
			case pgUniqueViolation:
				return cdnerrors.ErrAlreadyExists
			case pgCheckViolation:
				return cdnerrors.ErrCheckViolation
			}
		}
		return fmt.Errorf("unable to update user with id '%s': %w", userID, err)
	}

	return nil
}

// updateUser sets the display name, role and orgs of a user. orgs replaces
// the user's whole set of orgs, nil or empty meaning no org. The returned
// bool is true whenever the role or the set of orgs changed; the user's
// sessions are ended if any exist, so it does not mean sessions were
// actually deleted.
func updateUser(ctx context.Context, logger *zerolog.Logger, dbc *dbConn, ad cdntypes.AuthData, userID pgtype.UUID, displayName string, orgs []string, role string) (user, bool, error) {
	if !ad.Superuser {
		return user{}, false, cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	var u user
	var sessionsEnded bool
	var revoked int64
	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		// Lock order against deleteOrg. deleteOrg takes FOR UPDATE on
		// the orgs row first. Its DELETE then sets selected_org_id to
		// NULL in the console_sessions rows that selected the org, which
		// locks those rows, and runs the foreign key check on user_orgs.
		// That check takes FOR KEY SHARE on every user_orgs row
		// referencing the org, so it waits for a transaction that has
		// deleted one. deleteOrg never locks a users row.
		//
		// This transaction therefore takes FOR SHARE on every org whose
		// memberships it may write, before writing any user_orgs or
		// console_sessions row:
		//   - the requested orgs, here, before the users row lock;
		//   - the orgs of the current memberships, right after the users
		//     row lock (see there).
		// Then for each such org, one of two things happens. deleteOrg
		// may hold the org first: this waits while holding only the role,
		// the users row and share locks on other orgs, none of which
		// deleteOrg needs. If the org is a current membership, deleteOrg's
		// foreign key check finds it and refuses the delete. Otherwise a
		// deleted org fails this request as not found. Or this holds the
		// org first: deleteOrg waits at its FOR UPDATE until this commits.
		//
		// Without the lock on a current org that is being removed, the two
		// could cross. deleteOrg would lock a session row of this user
		// and then wait for this transaction's removal of the membership
		// row, while this waits for that session row to end the user's
		// sessions. That is a deadlock PostgreSQL breaks by aborting one
		// with SQLSTATE 40P01.
		roleIdent, err := newRoleIdentifier(dbCtx, tx, role)
		if err != nil {
			return fmt.Errorf("unable to parse role name or ID for PUT: %w", err)
		}

		orgIDs, err := resolveUserOrgsTx(dbCtx, tx, orgs)
		if err != nil {
			return fmt.Errorf("unable to resolve organizations for PUT: %w", err)
		}

		var currentDisplayName string
		var currentRoleID pgtype.UUID
		// FOR UPDATE rather than FOR SHARE: this transaction goes on to write
		// this very row, and taking the shared lock first would mean upgrading
		// it. See the lockUpdate const for why that deadlocks. It also
		// serializes updates of the same user, so the membership change
		// below is computed against a set no one else changes meanwhile.
		err = tx.QueryRow(dbCtx, "SELECT display_name, role_id FROM users WHERE id = $1 FOR UPDATE", userID).Scan(&currentDisplayName, &currentRoleID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return cdnerrors.ErrNotFound
			}
			return fmt.Errorf("unable to look up user for PUT: %w", err)
		}

		// The orgs of the current memberships, for the lock order
		// described above. They are read only now because the users row
		// lock is what keeps the set fixed. Memberships are only written
		// here under that lock, and by createUser for a user no one else
		// can see yet. Deleting the user waits for the lock too.
		//
		// Waiting for one of these orgs while holding the users row cannot
		// close a cycle. No transaction that takes FOR UPDATE on an orgs
		// row (deleteOrg, updateOrg, the quota checks) goes on to lock a
		// users row. Concurrent updateUser calls only take FOR SHARE on
		// orgs, which does not conflict with itself.
		currentOrgRows, err := tx.Query(dbCtx, "SELECT o.id FROM user_orgs uo JOIN orgs o ON o.id = uo.org_id WHERE uo.user_id = $1 ORDER BY o.id FOR SHARE OF o", userID)
		if err != nil {
			return fmt.Errorf("unable to lock current organizations for PUT: %w", err)
		}
		_, err = pgx.CollectRows(currentOrgRows, pgx.RowTo[pgtype.UUID])
		if err != nil {
			return fmt.Errorf("unable to lock current organizations for PUT: %w", err)
		}

		// Non-local users (e.g. Keycloak) cannot be renamed — their
		// display name is managed by the identity provider.
		updateDisplayName := displayName
		if updateDisplayName == "" || updateDisplayName == currentDisplayName {
			updateDisplayName = currentDisplayName
		} else {
			var authProviderName string
			err = tx.QueryRow(dbCtx, "SELECT auth_providers.name FROM auth_providers JOIN users ON auth_providers.id = users.auth_provider_id WHERE users.id=$1 FOR SHARE", userID).Scan(&authProviderName)
			if err != nil {
				return fmt.Errorf("updateUser: unable to look up auth provider: %w", err)
			}
			if authProviderName != cdntypes.LocalAuthProvider {
				return cdnerrors.ErrNotLocalUser
			}
		}

		err = updateUserTx(dbCtx, tx, userID, updateDisplayName, roleIdent.id)
		if err != nil {
			return fmt.Errorf("update failed: %w", err)
		}

		orgsChanged, err := setUserOrgsTx(dbCtx, tx, userID, orgIDs)
		if err != nil {
			return fmt.Errorf("unable to set organizations for PUT: %w", err)
		}

		// OWASP: renew the session id after a privilege level change.
		// The admin's request can not give the user's browser a new id,
		// so end the user's console sessions instead: they log in again
		// and get one, and a token from before the change never gains
		// the new rights. Any change to the set of orgs counts, an added
		// org as much as a removed one. A display name change, or the
		// same set of orgs given in another order or by ID instead of
		// name, keeps the sessions.
		if currentRoleID != roleIdent.id || orgsChanged {
			revoked, err = consolesession.DeleteForUserTx(dbCtx, tx, userID)
			if err != nil {
				return fmt.Errorf("unable to end console sessions after role or org change: %w", err)
			}
			sessionsEnded = true
		}

		u.ID = userID
		u.DisplayName = updateDisplayName
		u.RoleID = roleIdent.id
		u.OrgIDs, err = selectUserOrgIDsTx(dbCtx, tx, userID)
		if err != nil {
			return fmt.Errorf("user PUT: %w", err)
		}

		return nil
	})
	if err != nil {
		return user{}, false, fmt.Errorf("user PUT transaction failed: %w", err)
	}

	if revoked > 0 {
		logger.Info().Str("reason", "role_or_org_change").Str("target_user_id", userID.String()).Int64("count", revoked).Msg("session_revoked")
	}

	return u, sessionsEnded, nil
}

// errUserOrgNotFound is returned when an org requested for a user does not
// exist. It wraps cdnerrors.ErrNotFound for callers that only check for that,
// and lets the user handlers tell a missing org apart from a missing user.
var errUserOrgNotFound = fmt.Errorf("%w: organization not found", cdnerrors.ErrNotFound)

// resolveUserOrgsTx resolves the orgs requested for a user, each given by
// name or ID, to their IDs. Every org is locked FOR SHARE until the end of
// the transaction, so none of them can be deleted before the memberships are
// written (see updateUser for the lock order). The first entry that fails
// fails the whole request, so nothing is written for a partly valid list:
// malformed input wraps cdnerrors.ErrUnableToParseNameOrID and an unknown org
// is errUserOrgNotFound.
//
// The same org given twice, say once by name and once by ID, counts once.
// The IDs are returned sorted by their bytes, which puts duplicates next to
// each other and makes the result independent of the input order.
//
// The lookup is not limited to the caller's orgs, and its not-found error
// tells an unknown org apart from an unknown user. That is only safe because
// every caller (createUser, updateUser) is superuser-only and checks that
// before calling this, and superusers can list all orgs anyway. If anyone
// else is ever allowed to set memberships, resolve the orgs with resolveOrg
// instead, so an org outside the caller's scope looks the same as one that
// does not exist.
func resolveUserOrgsTx(ctx context.Context, tx pgx.Tx, orgs []string) ([]pgtype.UUID, error) {
	orgIDs := make([]pgtype.UUID, 0, len(orgs))
	for _, org := range orgs {
		// Rejects input that can never be an org without a query, with
		// the same error as the other org lookups.
		if _, _, err := parseNameOrID(org); err != nil {
			return nil, err
		}

		orgIdent, err := newOrgIdentifier(ctx, tx, org)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, fmt.Errorf("%w: %q", errUserOrgNotFound, org)
			}
			return nil, fmt.Errorf("unable to look up organization %q: %w", org, err)
		}
		orgIDs = append(orgIDs, orgIdent.id)
	}

	slices.SortFunc(orgIDs, func(a pgtype.UUID, b pgtype.UUID) int {
		return bytes.Compare(a.Bytes[:], b.Bytes[:])
	})

	return slices.Compact(orgIDs), nil
}

// setUserOrgsTx makes userID a member of exactly the orgs in orgIDs. It
// deletes the memberships that are no longer wanted and inserts the new
// ones, leaving memberships that stay untouched. It reports whether any
// membership was added or removed, which updateUser uses to decide whether
// to end the user's console sessions.
func setUserOrgsTx(ctx context.Context, tx pgx.Tx, userID pgtype.UUID, orgIDs []pgtype.UUID) (bool, error) {
	// A user with no orgs left must have all memberships deleted, but a
	// nil slice would not do that. pgx sends a nil slice as SQL NULL, and
	// "org_id = ANY(NULL)" evaluates to NULL rather than false. Negating
	// NULL with NOT gives NULL again, and WHERE only keeps rows where the
	// condition is true, so the DELETE below would remove nothing. With an
	// empty array, "org_id = ANY('{}')" is false for every row, NOT makes
	// it true, and every membership is removed.
	if orgIDs == nil {
		orgIDs = []pgtype.UUID{}
	}

	deleted, err := tx.Exec(ctx, "DELETE FROM user_orgs WHERE user_id = $1 AND NOT (org_id = ANY($2))", userID, orgIDs)
	if err != nil {
		return false, fmt.Errorf("unable to remove organization memberships: %w", err)
	}

	// ON CONFLICT skips memberships the user already has, so only new
	// memberships count as inserted rows.
	var inserted int64
	for _, orgID := range orgIDs {
		tag, err := tx.Exec(ctx, "INSERT INTO user_orgs (user_id, org_id) VALUES ($1, $2) ON CONFLICT (user_id, org_id) DO NOTHING", userID, orgID)
		if err != nil {
			// Not expected while resolveUserOrgsTx keeps the orgs
			// locked, but an org deleted under the insert is an org
			// that does not exist rather than a server failure.
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == pgForeignKeyViolation && pgErr.ConstraintName == "user_orgs_org_id_fkey" {
				return false, errUserOrgNotFound
			}
			return false, fmt.Errorf("unable to add organization membership: %w", err)
		}
		inserted += tag.RowsAffected()
	}

	return deleted.RowsAffected()+inserted > 0, nil
}

// selectUserOrgIDsTx returns the IDs of the orgs of userID ordered by org
// name, the same order as selectUsers and selectUser, and an empty slice if
// the user is in no org.
func selectUserOrgIDsTx(ctx context.Context, tx pgx.Tx, userID pgtype.UUID) ([]pgtype.UUID, error) {
	var orgIDs []pgtype.UUID
	err := tx.QueryRow(ctx, "SELECT "+userOrgIDsColumn+" FROM users WHERE id = $1", userID).Scan(&orgIDs)
	if err != nil {
		return nil, fmt.Errorf("unable to look up organizations of user: %w", err)
	}
	return orgIDsOrEmpty(orgIDs), nil
}

func selectUserListItems(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData) ([]cdntypes.UserListItem, error) {
	if !ad.Superuser {
		return nil, cdnerrors.ErrForbidden
	}

	rows, err := dbc.dbPool.Query(ctx,
		`SELECT users.id, users.display_name, r.name AS role_name,
			`+userOrgNamesColumn+`,
			ap.name AS auth_provider
		FROM users
		JOIN roles r ON users.role_id = r.id
		JOIN auth_providers ap ON users.auth_provider_id = ap.id
		ORDER BY users.display_name`)
	if err != nil {
		return nil, fmt.Errorf("unable to query for user list items: %w", err)
	}

	users, err := pgx.CollectRows(rows, pgx.RowToStructByName[cdntypes.UserListItem])
	if err != nil {
		return nil, fmt.Errorf("unable to CollectRows for user list items: %w", err)
	}

	return users, nil
}

func selectRoles(ctx context.Context, dbc *dbConn) ([]cdntypes.Role, error) {
	rows, err := dbc.dbPool.Query(ctx, "SELECT id, name, superuser FROM roles ORDER BY name")
	if err != nil {
		return nil, fmt.Errorf("unable to query for roles: %w", err)
	}

	roles, err := pgx.CollectRows(rows, pgx.RowToStructByName[cdntypes.Role])
	if err != nil {
		return nil, fmt.Errorf("unable to CollectRows for roles: %w", err)
	}

	return roles, nil
}

func selectUserForEdit(ctx context.Context, dbc *dbConn, userID pgtype.UUID, ad cdntypes.AuthData) (cdntypes.UserEditData, error) {
	if !ad.Superuser {
		return cdntypes.UserEditData{}, cdnerrors.ErrForbidden
	}

	var userData cdntypes.UserEditData
	err := dbc.dbPool.QueryRow(ctx,
		`SELECT users.id, users.display_name, r.name AS role_name,
			`+userOrgNamesColumn+`,
			ap.name AS auth_provider
		FROM users
		JOIN roles r ON users.role_id = r.id
		JOIN auth_providers ap ON users.auth_provider_id = ap.id
		WHERE users.id = $1`, userID).Scan(
		&userData.ID, &userData.DisplayName, &userData.RoleName,
		&userData.OrgNames, &userData.AuthProvider,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return cdntypes.UserEditData{}, cdnerrors.ErrNotFound
		}
		return cdntypes.UserEditData{}, fmt.Errorf("selectUserForEdit: query failed: %w", err)
	}

	return userData, nil
}

func selectOrgs(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData) ([]cdntypes.Org, error) {
	var rows pgx.Rows
	var err error
	if ad.Superuser {
		rows, err = dbc.dbPool.Query(ctx, "SELECT id, name, service_quota, domain_quota, client_token_quota FROM orgs ORDER BY time_created")
		if err != nil {
			return nil, fmt.Errorf("unable to query for orgs: %w", err)
		}
	} else if len(ad.Orgs) > 0 {
		rows, err = dbc.dbPool.Query(ctx, "SELECT id, name, service_quota, domain_quota, client_token_quota FROM orgs WHERE id = ANY($1) ORDER BY time_created", ad.OrgIDs())
		if err != nil {
			return nil, fmt.Errorf("unable to query for orgs: %w", err)
		}
	} else {
		return nil, cdnerrors.ErrForbidden
	}

	orgs, err := pgx.CollectRows(rows, pgx.RowToStructByName[cdntypes.Org])
	if err != nil {
		return nil, fmt.Errorf("unable to CollectRows for orgs: %w", err)
	}

	return orgs, nil
}

// selectDomainsQuery is the part of the domain list queries that does not
// vary with which orgs are listed. The org columns are included since a list
// can span several orgs, and the join is safe since domains.org_id is NOT NULL
// and references orgs.
const selectDomainsQuery = "SELECT domains.id, domains.org_id, orgs.name AS org_name, domains.fqdn, domains.verified, domains.verification_token, domains.time_retired IS NOT NULL AS retired, EXISTS (SELECT 1 FROM service_domains WHERE domain_id = domains.id) AS in_use, (SELECT array_agg(services.name ORDER BY services.name) FROM service_domains JOIN service_versions ON service_versions.id = service_domains.service_version_id JOIN services ON services.id = service_versions.service_id WHERE service_domains.domain_id = domains.id AND service_versions.active) AS active_services FROM domains JOIN orgs ON orgs.id = domains.org_id"

func selectDomains(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, orgNameOrID string) ([]cdntypes.Domain, error) {
	domains := []cdntypes.Domain{}

	err := pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		var err error
		var orgFilter pgtype.UUID

		// Must be either superuser or member of an org
		if scopeOf(ad).hasNoAccess() {
			return cdnerrors.ErrForbidden
		}

		if orgNameOrID != "" {
			// An org outside the caller's scope is indistinguishable
			// from one that does not exist.
			orgIdent, err := resolveOrg(ctx, tx, ad, orgNameOrID, lockShare)
			if err != nil {
				return err
			}

			orgFilter = orgIdent.id
		}

		var rows pgx.Rows
		if orgFilter.Valid {
			rows, err = tx.Query(ctx, selectDomainsQuery+" WHERE domains.org_id = $1 ORDER BY domains.fqdn", orgFilter)
			if err != nil {
				return fmt.Errorf("unable to query for domains for specific org: %w", err)
			}
		} else if !ad.Superuser {
			// Without a requested org a non-superuser gets the
			// domains of every org they are a member of.
			rows, err = tx.Query(ctx, selectDomainsQuery+" WHERE domains.org_id = ANY($1) ORDER BY domains.fqdn", ad.OrgIDs())
			if err != nil {
				return fmt.Errorf("unable to query for domains for member orgs: %w", err)
			}
		} else {
			rows, err = tx.Query(ctx, selectDomainsQuery+" ORDER BY domains.fqdn")
			if err != nil {
				return fmt.Errorf("unable to query for all domains: %w", err)
			}
		}

		domains, err = pgx.CollectRows(rows, pgx.RowToStructByName[cdntypes.Domain])
		if err != nil {
			return fmt.Errorf("unable to CollectRows for org domains: %w", err)
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("selectDomains: transaction failed: %w", err)
	}

	return domains, nil
}

// deleteDomain deletes the domain given by name or id and returns its FQDN, for
// display.
func deleteDomain(ctx context.Context, logger *zerolog.Logger, dbc *dbConn, ad cdntypes.AuthData, domainInput string, orgInput string) (string, error) {
	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	var fqdn string
	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		domainIdent, err := resolveDomain(dbCtx, tx, ad, domainInput, orgInput, lockUpdate)
		if err != nil {
			return err
		}

		// This check cannot race with a service version being added:
		// resolveDomain holds FOR UPDATE on the domain row and
		// inserting a service_domains row takes FOR KEY SHARE on it
		// through the foreign key, so the insert waits for this
		// transaction. Inactive versions are included since the foreign
		// key covers every version.
		rows, err := tx.Query(dbCtx, `
			SELECT services.name, service_versions.version, service_versions.active
			FROM service_domains
			JOIN service_versions ON service_versions.id = service_domains.service_version_id
			JOIN services ON services.id = service_versions.service_id
			WHERE service_domains.domain_id = $1
			ORDER BY services.name, service_versions.version`, domainIdent.id)
		if err != nil {
			return fmt.Errorf("deleteDomain: unable to SELECT service versions using domain: %w", err)
		}

		// An active version among them also blocks retiring, so the
		// error must not suggest that.
		usedByActive := false
		usedBy, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (cdnerrors.ServiceVersionRef, error) {
			var ref cdnerrors.ServiceVersionRef
			var active bool
			err := row.Scan(&ref.Service, &ref.Version, &active)
			usedByActive = usedByActive || active
			return ref, err
		})
		if err != nil {
			return fmt.Errorf("deleteDomain: unable to read service versions using domain: %w", err)
		}

		if len(usedBy) > 0 {
			return &cdnerrors.DomainInUseError{Domain: domainIdent.fqdn, Versions: usedBy, Retired: domainIdent.retired, Active: usedByActive}
		}

		err = tx.QueryRow(dbCtx, "DELETE FROM domains WHERE id = $1 RETURNING fqdn", domainIdent.id).Scan(&fqdn)
		if err != nil {
			// Backstop for a reference the check above did not see.
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == pgForeignKeyViolation {
				return fmt.Errorf("deleteDomain: %w: %w", cdnerrors.ErrHasDependents, err)
			}
			return fmt.Errorf("unable to DELETE domain: %w", err)
		}

		return nil
	})
	if err != nil {
		logger.Err(err).Msg("deleteDomain transaction failed")
		return "", fmt.Errorf("deleteDomain transaction failed: %w", err)
	}

	return fqdn, nil
}

// retireDomain marks a domain that service versions still reference as no
// longer in use: it stops being verified, and its name can be added again,
// by this org or another, while the versions keep their reference to the old
// row. A domain no version references is to be deleted instead, since
// retiring it would only leave a row behind.
func retireDomain(ctx context.Context, logger *zerolog.Logger, dbc *dbConn, ad cdntypes.AuthData, domainInput string, orgInput string) (string, error) {
	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	var fqdn string
	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		var err error
		fqdn, err = retireDomainTx(dbCtx, tx, ad, domainInput, orgInput)
		return err
	})
	if err != nil {
		logger.Err(err).Msg("retireDomain transaction failed")
		return "", fmt.Errorf("retireDomain transaction failed: %w", err)
	}

	return fqdn, nil
}

// retireDomainTx does the work of retireDomain in the caller's transaction,
// returning the FQDN of the retired domain, for display.
func retireDomainTx(ctx context.Context, tx pgx.Tx, ad cdntypes.AuthData, domainInput string, orgInput string) (string, error) {
	// FOR UPDATE on the domain row keeps the checks below true until
	// commit. Inserting a service version and activating one both take
	// FOR SHARE on the version's domains (insertServiceVersionTx's domain
	// lookup and unverifiedVersionDomainsTx), so they wait for this
	// transaction and then see the domain as not verified: the insert no
	// longer finds it and fails with ErrUnknownDomain, and the activation
	// is refused. The FOR KEY SHARE the service_domains foreign key takes
	// only orders a concurrent insert after this commit; it checks nothing
	// about verification.
	domainIdent, err := resolveDomain(ctx, tx, ad, domainInput, orgInput, lockUpdate)
	if err != nil {
		return "", err
	}

	if domainIdent.retired {
		return "", cdnerrors.ErrDomainRetired
	}

	rows, err := tx.Query(ctx, `
		SELECT services.name
		FROM service_domains
		JOIN service_versions ON service_versions.id = service_domains.service_version_id
		JOIN services ON services.id = service_versions.service_id
		WHERE service_domains.domain_id = $1 AND service_versions.active
		ORDER BY services.name`, domainIdent.id)
	if err != nil {
		return "", fmt.Errorf("retireDomainTx: unable to SELECT active service versions using domain: %w", err)
	}

	// A service has at most one active version, so each name appears
	// once.
	activeIn, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return "", fmt.Errorf("retireDomainTx: unable to read active service versions using domain: %w", err)
	}

	if len(activeIn) > 0 {
		return "", &cdnerrors.DomainActiveError{Domain: domainIdent.fqdn, Services: activeIn}
	}

	var used bool
	err = tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM service_domains WHERE domain_id = $1)", domainIdent.id).Scan(&used)
	if err != nil {
		return "", fmt.Errorf("retireDomainTx: unable to look up service versions using domain: %w", err)
	}

	if !used {
		return "", cdnerrors.ErrDomainUnused
	}

	// A retired domain must not count as verified, which the
	// retired_not_verified constraint enforces.
	_, err = tx.Exec(ctx, "UPDATE domains SET time_retired = now(), verified = false WHERE id = $1", domainIdent.id)
	if err != nil {
		return "", fmt.Errorf("retireDomainTx: unable to UPDATE domain: %w", err)
	}

	return domainIdent.fqdn, nil
}

func selectServiceIPs(ctx context.Context, dbc *dbConn, serviceNameOrID string, orgNameOrID string, ad cdntypes.AuthData) (serviceAddresses, error) {
	sAddrs := serviceAddresses{}
	var err error
	err = pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		sAddrs, err = selectServiceIPsTx(ctx, tx, serviceNameOrID, orgNameOrID, ad)
		return err
	})
	if err != nil {
		return serviceAddresses{}, fmt.Errorf("selectServiceIPs: transaction failed: %w", err)
	}

	return sAddrs, nil
}

func selectServiceIPsTx(ctx context.Context, tx pgx.Tx, serviceNameOrID string, orgNameOrID string, ad cdntypes.AuthData) (serviceAddresses, error) {
	// An unknown service and one outside the caller's scope both give
	// ErrNotFound.
	serviceIdent, err := resolveService(ctx, tx, ad, serviceNameOrID, orgNameOrID, lockShare)
	if err != nil {
		return serviceAddresses{}, err
	}

	sAddrs := serviceAddresses{
		ServiceID:          serviceIdent.id,
		AllocatedAddresses: []serviceAddress{},
	}

	rows, err := tx.Query(ctx, "SELECT address FROM service_ip_addresses WHERE service_id=$1 ORDER BY address", serviceIdent.id)
	if err != nil {
		return serviceAddresses{}, fmt.Errorf("unable to SELECT IP addresses by Service ID: %w", err)
	}

	addrs, err := pgx.CollectRows(rows, pgx.RowToStructByName[serviceAddress])
	if err != nil {
		return serviceAddresses{}, fmt.Errorf("unable to collect IP addresses from rows: %w", err)
	}

	sAddrs.AllocatedAddresses = append(sAddrs.AllocatedAddresses, addrs...)

	return sAddrs, nil
}

// selectServiceIPsForOrgTx returns the service IP addresses of every service in
// orgID, keyed by service id. orgID must come from a scoped resolver
// (resolveOrg, resolveConsoleOrg, or the org returned by resolveService or
// resolveConsoleService); access is not checked again here.
func selectServiceIPsForOrgTx(ctx context.Context, tx pgx.Tx, orgID pgtype.UUID) (map[pgtype.UUID][]serviceAddress, error) {
	orgServiceAddrs := map[pgtype.UUID][]serviceAddress{}

	rows, err := tx.Query(
		ctx,
		`
		SELECT
		    service_ip_addresses.service_id,
		    service_ip_addresses.address
		FROM service_ip_addresses
		JOIN services ON service_ip_addresses.service_id = services.id
		WHERE services.org_id=$1
		ORDER BY service_ip_addresses.address`,
		orgID,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to SELECT all IP addresses by Org ID: %w", err)
	}

	var serviceID pgtype.UUID
	var a netip.Addr
	_, err = pgx.ForEachRow(rows, []any{&serviceID, &a}, func() error {
		orgServiceAddrs[serviceID] = append(orgServiceAddrs[serviceID], serviceAddress{Address: a})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("failed iterating over org service IP addresses: %w", err)
	}

	return orgServiceAddrs, nil
}

func selectOrg(ctx context.Context, dbc *dbConn, orgNameOrID string, ad cdntypes.AuthData) (cdntypes.Org, error) {
	o := cdntypes.Org{}

	err := pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		orgIdent, err := resolveOrg(ctx, tx, ad, orgNameOrID, lockShare)
		if err != nil {
			return err
		}

		err = tx.QueryRow(ctx, "SELECT id, name, service_quota, domain_quota, client_token_quota FROM orgs WHERE id = $1",
			orgIdent.id).Scan(&o.ID, &o.Name, &o.ServiceQuota, &o.DomainQuota, &o.ClientTokenQuota)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return cdnerrors.ErrNotFound
			}
			return fmt.Errorf("selectOrg: unable to read org quotas: %w", err)
		}

		return nil
	})
	if err != nil {
		return cdntypes.Org{}, fmt.Errorf("selectOrg: transaction failed: %w", err)
	}

	return o, nil
}

func selectSafeOrgClientCredentials(ctx context.Context, dbc *dbConn, orgNameOrID string, ad cdntypes.AuthData) ([]cdntypes.OrgClientCredentialSafe, error) {
	safeOrgClientCredentials := []cdntypes.OrgClientCredentialSafe{}

	err := pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		orgIdent, err := resolveOrg(ctx, tx, ad, orgNameOrID, lockShare)
		if err != nil {
			return err
		}

		rows, err := tx.Query(
			ctx,
			"SELECT id, name, org_id, client_id, description FROM org_keycloak_client_credentials WHERE org_id = $1",
			orgIdent.id,
		)
		if err != nil {
			return fmt.Errorf("unable to query org_keycloak_client_credentials: %w", err)
		}

		safeOrgClientCredentials, err = pgx.CollectRows(rows, pgx.RowToStructByName[cdntypes.OrgClientCredentialSafe])
		if err != nil {
			return fmt.Errorf("collecting rows for org_keycloak_client_credentials failed: %w", err)
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("selectSafeOrgClientCredentials: transaction failed: %w", err)
	}

	return safeOrgClientCredentials, nil
}

type keycloakClientData struct {
	Protocol                  string   `json:"protocol"`
	ClientID                  string   `json:"clientId"`
	PublicClient              bool     `json:"publicClient"`
	StandardFlowEnabled       bool     `json:"standardFlowEnabled"`
	DirectAccessGrantsEnabled bool     `json:"directAccessGrantsEnabled"`
	ServiceAccountsEnabled    bool     `json:"serviceAccountsEnabled"`
	DefaultClientScopes       []string `json:"defaultClientScopes,omitempty"`
}

func newKeycloakClientReq(clientID string, defaultClientScopes []string) keycloakClientData {
	kcd := keycloakClientData{
		Protocol:                  "openid-connect",
		ClientID:                  clientID,
		PublicClient:              false,
		StandardFlowEnabled:       false,
		DirectAccessGrantsEnabled: false,
		ServiceAccountsEnabled:    true,
	}

	kcd.DefaultClientScopes = append(kcd.DefaultClientScopes, defaultClientScopes...)

	return kcd
}

type keycloakClientRegistrationData struct {
	keycloakClientData
	ID                      string `json:"id"`
	Secret                  string `json:"secret"` // #nosec G117 -- Secret is supposed to be returned to client
	RegistrationAccessToken string `json:"registrationAccessToken"`
}

func sendHTTPReq(ctx context.Context, client *http.Client, method string, url string, headers map[string]string, reqBody []byte, queryParams url.Values, expectedStatusCode int) (respBody []byte, err error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}

	for k, v := range headers {
		req.Header.Add(k, v)
	}

	if queryParams != nil {
		req.URL.RawQuery = queryParams.Encode()
	}

	resp, err := client.Do(req) // #nosec G704 -- Currently only called by keycloakClientManager which uses URL from config, not user input, so not susceptible to SSRF
	if err != nil {
		return nil, err
	}
	defer func() {
		if resp != nil {
			err = errors.Join(err, resp.Body.Close())
		}
	}()

	respBody, err = io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != expectedStatusCode {
		return nil, fmt.Errorf("sendHTTPReq: unexpected status code for URL '%s', method '%s', want: %d, have: %d", url, method, expectedStatusCode, resp.StatusCode)
	}

	return respBody, nil
}

// [
//
//	{
//	 "id": "fc687680-0e84-4a67-b26d-985c75a9ff16",
//	 "name": "sunet-cdn-manager-aud",
//	 "description": "Assigned to client credentials used for authenticating to the SUNET CDN Manager API",
//	 "protocol": "openid-connect",
//	 "attributes": {
//	   "include.in.token.scope": "false",
//	   "display.on.consent.screen": "true",
//	   "gui.order": "",
//	   "consent.screen.text": ""
//	 },
//	 "protocolMappers": [
//	   {
//	     "id": "04c78222-4055-496d-828a-233097a28244",
//	     "name": "sunet-cdn-manager-aud",
//	     "protocol": "openid-connect",
//	     "protocolMapper": "oidc-audience-mapper",
//	     "consentRequired": false,
//	     "config": {
//	       "id.token.claim": "false",
//	       "lightweight.claim": "false",
//	       "access.token.claim": "true",
//	       "introspection.token.claim": "true",
//	       "included.custom.audience": "sunet-cdn-manager"
//	     }
//	   }
//	 ]
//	}
//
// ]
type keycloakClientScope struct {
	ID              string                        `json:"id,omitempty"` // omitempty is needed when using this struct to create new scopes in tests
	Protocol        string                        `json:"protocol"`
	Name            string                        `json:"name"`
	Description     string                        `json:"description"`
	Type            string                        `json:"type"`
	Attributes      keycloakClientScopeAttributes `json:"attributes"`
	ProtocolMappers []keycloakClientScopeMapper   `json:"protocolMappers"`
}

type keycloakClientScopeMapper struct {
	Name           string                       `json:"name"`
	Protocol       string                       `json:"protocol"`
	ProtocolMapper string                       `json:"protocolMapper"`
	Config         keycloakProtocolMapperConfig `json:"config"`
}

type keycloakProtocolMapperConfig struct {
	IncludedClientAudience  string `json:"included.client.audience"`
	IncludedCustomAudience  string `json:"included.custom.audience"`
	IDTokenClaim            string `json:"id.token.claim"`
	AccessTokenClaim        string `json:"access.token.claim"`
	LightweightClaim        string `json:"lightweight.claim"`
	IntrospectionTokenClaim string `json:"introspection.token.claim"`
}

type keycloakClientScopeAttributes struct {
	DisplayOnConsentScreen string `json:"display.on.consent.screen"`
	ConsentScreenText      string `json:"consent.screen.text"`
	IncludeInTokenScope    string `json:"include.in.token.scope"`
	GuiOrder               string `json:"gui.order"`
}

// keycloakCleanupContext is used for removing a keycloak client again after
// the database side of creating it failed. That failure may be the request
// running out of time, so the cleanup is detached from the request and gets
// its own timeout.
func keycloakCleanupContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), keycloakTimeout) // #nosec G118 -- caller is responsible for cancelling the context
}

// errKeycloakClientMaybeCreated is returned by createClientCred() when the
// registration request failed but keycloak may still have created the client,
// e.g. because the response never arrived. Without the registration access
// token from the response the client can not be deleted by us.
var errKeycloakClientMaybeCreated = errors.New("keycloak client may have been created")

func (kccm *keycloakClientManager) createClientCred(ctx context.Context, clientID string) (string, string, string, error) {
	ckBody := newKeycloakClientReq(clientID, []string{clientScopeName})

	regURL, err := url.JoinPath(kccm.baseURL.String(), "realms", url.PathEscape(kccm.realm), "clients-registrations/default")
	if err != nil {
		return "", "", "", fmt.Errorf("createClientCred: unable to create client-registrations URL: %w", err)
	}

	ckBytes, err := json.Marshal(ckBody)
	if err != nil {
		return "", "", "", fmt.Errorf("createClientCred: unable to marshal json: %w", err)
	}

	// Fetch the admin token with ctx for each request instead of keeping
	// a long lived token source around. A long lived token source caches
	// the admin token but refreshes it with the context it was created
	// with, so a refresh would not stop at the request deadline. The
	// cost is one admin token request for each client credential
	// created. Fetching it separately also means a failure here is known
	// to have happened before the registration request was sent.
	tokenCtx := context.WithValue(ctx, oauth2.HTTPClient, kccm.client)
	token, err := kccm.clientCreds.Token(tokenCtx)
	if err != nil {
		return "", "", "", fmt.Errorf("createClientCred: unable to get admin token: %w", err)
	}

	regBody, err := sendHTTPReq(
		ctx,
		kccm.client,
		http.MethodPost,
		regURL,
		map[string]string{
			headerContentType: "application/json",
			// The same header oauth2.Transport would set
			"Authorization": token.Type() + " " + token.AccessToken,
		},
		ckBytes,
		nil,
		http.StatusCreated,
	)
	if err != nil {
		// Once the request has been sent keycloak may have created
		// the client, e.g. if there was no response or a server error
		// from a proxy that gave up waiting. Rather than depend on
		// which statuses keycloak uses for a rejection, any failure
		// here is reported as maybe created and the client ID gets
		// logged. If that turns out to be noisy, statuses keycloak is
		// known to reject with can be excluded, each one backed by a
		// test against a real keycloak.
		return "", "", "", fmt.Errorf("createClientCred: unable to POST registration request: %w: %w", errKeycloakClientMaybeCreated, err)
	}

	var regData keycloakClientRegistrationData

	err = json.Unmarshal(regBody, &regData)
	if err != nil {
		return "", "", "", fmt.Errorf("createClientCred: unable to unmarshal client registration JSON: %w: %w", errKeycloakClientMaybeCreated, err)
	}

	return regData.ID, regData.Secret, regData.RegistrationAccessToken, nil
}

func (kccm *keycloakClientManager) deleteClientCred(ctx context.Context, clientID string, registrationAccessToken string) error {
	deleteURL, err := url.JoinPath(kccm.baseURL.String(), "realms", url.PathEscape(kccm.realm), "clients-registrations/default", url.PathEscape(clientID))
	if err != nil {
		return fmt.Errorf("deleteClientCred: unable to create DELETE URL: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, deleteURL, nil)
	if err != nil {
		return fmt.Errorf("deleteClientCred: unable to create DELETE request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+registrationAccessToken)

	resp, err := kccm.client.Do(req) // #nosec G704 -- The URL comes from server config, not user input, so not susceptible to SSRF
	if err != nil {
		return fmt.Errorf("deleteClientCred: unable to do DELETE request: %w", err)
	}
	defer func() {
		err := resp.Body.Close()
		if err != nil {
			kccm.logger.Err(err).Msg("deleteClientCred: unable to close DELETE body")
		}
	}()

	switch resp.StatusCode {
	case http.StatusNoContent:
	case http.StatusUnauthorized:
		// Keycloak answers 401 both for a client that no longer exists
		// and for an invalid registration access token, with the same
		// body (seen with keycloak 26.0.7). Since we can not tell which,
		// fail so the database row is kept, it then needs an operator:
		// * Client already deleted, e.g. by an earlier delete whose
		//   response never arrived: remove the database row.
		// * Token no longer valid, e.g. if the realm keys used for
		//   signing it were removed: remove the client in keycloak, then
		//   the database row.
		return fmt.Errorf("deleteClientCred: keycloak rejected the registration access token for client ID %s, it is either already deleted or the token is no longer valid", clientID)
	default:
		return fmt.Errorf("deleteClientCred: unexpected status code for client deletion: %d", resp.StatusCode)
	}

	return nil
}

func insertOrgClientCredential(ctx context.Context, logger *zerolog.Logger, dbc *dbConn, name string, description string, orgNameOrID string, ad cdntypes.AuthData, kcClientManager *keycloakClientManager, clientCredAEAD cipher.AEAD) (cdntypes.NewOrgClientCredential, error) {
	var orgID, orgClientTokenID pgtype.UUID
	var clientID, clientSecret, registrationAccessToken string
	var clientRegistered, clientMaybeRegistered bool

	if scopeOf(ad).hasNoAccess() {
		return cdntypes.NewOrgClientCredential{}, cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		orgIdent, err := resolveOrg(dbCtx, tx, ad, orgNameOrID, lockUpdate)
		if err != nil {
			return err
		}

		orgID = orgIdent.id

		var clientTokenQuota int64
		// Verify we are not hitting the limit of how many client tokens the
		// org allows. The exclusive lock that locks out any concurrently
		// running function until we are done with counting rows was already
		// taken when the org identifier was resolved; naming it again here
		// keeps the guarantee visible at the point it is relied on.
		err = tx.QueryRow(dbCtx, "SELECT client_token_quota FROM orgs WHERE id=$1 FOR UPDATE", orgIdent.id).Scan(&clientTokenQuota)
		if err != nil {
			return err
		}

		var numClientTokens int64
		err = tx.QueryRow(dbCtx, "SELECT COUNT(*) FROM org_keycloak_client_credentials WHERE org_id=$1", orgIdent.id).Scan(&numClientTokens)
		if err != nil {
			return err
		}

		if numClientTokens >= clientTokenQuota {
			logger.Error().Int64("num_client_tokens", numClientTokens).Int64("client_token_quota", clientTokenQuota).Msg("unable to create additional credential as quota has been reached")
			return &cdnerrors.QuotaError{Quota: cdnerrors.ClientCredentialQuota, Used: numClientTokens, Limit: clientTokenQuota}
		}

		// Mostly the "id" in our database is an UUIDv4 generated for us
		// by the database via "DEFAULT gen_random_uuid()", but in this
		// case since we want to reuse our "id" value in the
		// "client_id" used in keycloak (e.g. sunet-cdn-org-client-<uuid>) instead
		// generate it ourselves here.
		tokenUUID := uuid.NewV4()

		clientID = fmt.Sprintf("sunet-cdn-org-client-%s", tokenUUID)

		// Doing network operations inside transactions is not optimal
		// but this way the database contents are rolled back if the
		// keycloak operation fails.
		_, clientSecret, registrationAccessToken, err = kcClientManager.createClientCred(dbCtx, clientID)
		if err != nil {
			clientMaybeRegistered = errors.Is(err, errKeycloakClientMaybeCreated)
			return fmt.Errorf("unable to register keycloak client: %w", err)
		}

		clientRegistered = true

		// Encrypt client registration token prior to placing it in the database
		// Select a random nonce, and leave capacity for the ciphertext.
		nonce := make([]byte, clientCredAEAD.NonceSize(), clientCredAEAD.NonceSize()+len(registrationAccessToken)+clientCredAEAD.Overhead())
		if _, err := rand.Read(nonce); err != nil {
			return fmt.Errorf("unable to create random nonce for client registration token: %w", err)
		}

		// Encrypt the registration access token and append the ciphertext to the nonce.
		// Include UUID of the table row as additional data so we fail
		// to decrypt it if the ciphertext has somehow been moved to
		// another row.
		cryptRegistrationAccessToken := clientCredAEAD.Seal(nonce, nonce, []byte(registrationAccessToken), tokenUUID[:])

		err = tx.QueryRow(dbCtx, "INSERT INTO org_keycloak_client_credentials (id, org_id, role_id, name, client_id, description, crypt_registration_access_token) VALUES ($1, $2, (SELECT id from roles WHERE name=$3), $4, $5, $6, $7) RETURNING id", tokenUUID, orgIdent.id, userRole, name, clientID, description, cryptRegistrationAccessToken).Scan(&orgClientTokenID)
		if err != nil {
			return fmt.Errorf("unable to INSERT org keycloak client token: %w", err)
		}

		return nil
	})
	if err != nil {
		logger.Err(err).Msg("insertOrgClientCredential transaction failed")
		if clientRegistered {
			logger.Info().Msgf("operation failed after client was successfully registered, cleanup orphaned client: %s", clientID)
			// The transaction may have failed because the request ran
			// out of time, so run the cleanup in the background to not
			// delay the error response past the server WriteTimeout.
			// Run() waits for it on shutdown.
			started := kcClientManager.goCleanup(func() {
				cleanupCtx, cleanupCancel := keycloakCleanupContext(ctx)
				defer cleanupCancel()
				cleanupErr := kcClientManager.deleteClientCred(cleanupCtx, clientID, registrationAccessToken)
				if cleanupErr != nil {
					logger.Err(cleanupErr).Msgf("unable to cleanup orphaned client credential from keycloak service, client ID: %s", clientID)
				}
			})
			if !started {
				logger.Error().Msgf("server is shutting down, unable to cleanup orphaned client credential from keycloak service, client ID: %s", clientID)
			}
		}
		if clientMaybeRegistered {
			// There is no registration access token to delete it
			// with, and the keycloak admin client is deliberately not
			// allowed to look up or delete clients, so leave it to an
			// operator.
			logger.Error().Msgf("keycloak client may have been registered without a response, remove it manually if it exists, client ID: %s", clientID)
		}
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
			switch pgErr.Code {
			case pgUniqueViolation:
				return cdntypes.NewOrgClientCredential{}, cdnerrors.ErrAlreadyExists
			case pgCheckViolation:
				return cdntypes.NewOrgClientCredential{}, cdnerrors.ErrCheckViolation
			}
		}
		return cdntypes.NewOrgClientCredential{}, fmt.Errorf("insertOrgClientCredential transaction failed: %w", err)
	}

	nocd := cdntypes.NewOrgClientCredential{
		ID:           orgClientTokenID,
		Name:         name,
		OrgID:        orgID,
		Description:  description,
		ClientID:     clientID,
		ClientSecret: clientSecret,
	}

	return nocd, nil
}

func deleteOrgClientCredential(ctx context.Context, logger *zerolog.Logger, dbc *dbConn, clientCredAEADs []cipher.AEAD, ad cdntypes.AuthData, kccm *keycloakClientManager, orgNameOrID string, orgClientCredentialNameOrID string) (pgtype.UUID, error) {
	if scopeOf(ad).hasNoAccess() {
		return pgtype.UUID{}, cdnerrors.ErrForbidden
	}

	if len(clientCredAEADs) == 0 {
		logger.Error().Msg("deleteOrgClientCredential: no client credential AEADs configured")
		return pgtype.UUID{}, fmt.Errorf("no client credential AEADs configured")
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	var orgClientCredentialID pgtype.UUID
	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		var orgID pgtype.UUID
		if orgNameOrID != "" {
			orgIdent, err := resolveOrg(dbCtx, tx, ad, orgNameOrID, lockShare)
			if err != nil {
				logger.Err(err).Msg("unable to look up org identifier")
				return err
			}
			orgID = orgIdent.id
		}

		orgClientCredentialIdent, err := newOrgClientCredentialIdentifierForUpdate(dbCtx, tx, orgClientCredentialNameOrID, orgID)
		if err != nil {
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				logger.Err(err).Msg("no such client credential identifier")
				return cdnerrors.ErrNotFound
			case errors.Is(err, errBadIdentifier):
				logger.Err(err).Msg("bad org client credential identifier")
				return cdnerrors.ErrUnprocessable
			default:
				logger.Err(err).Msg("unable to look up org client credential identifier")
				return fmt.Errorf("deleteOrgClientCredential: unable to look up org client credential identifier: %w", err)
			}
		}

		// A normal user can only delete a org client credential belonging to
		// one of the orgs they are a member of
		if !ad.Superuser && !ad.MemberOf(orgClientCredentialIdent.orgID) {
			return cdnerrors.ErrNotFound
		}

		var clientID string
		var cryptRegistrationAccessToken []byte
		err = tx.QueryRow(dbCtx, "DELETE FROM org_keycloak_client_credentials WHERE id = $1 RETURNING id, client_id, crypt_registration_access_token", orgClientCredentialIdent.id).Scan(&orgClientCredentialID, &clientID, &cryptRegistrationAccessToken)
		if err != nil {
			return fmt.Errorf("unable to DELETE org client credential: %w", err)
		}

		// Since we expect all AEADs to be of the same type, just compare nonce
		// size of the first one even if it is not the one used for
		// encrypting this specific ciphertext.
		if len(cryptRegistrationAccessToken) < clientCredAEADs[0].NonceSize() {
			return errors.New("deleteOrgClientCredential: ciphertext too short")
		}

		// Split nonce and ciphertext. Same here: all AEADs are the
		// same type, so just use the first entry for fetching the
		// nonce size
		nonce, ciphertext := cryptRegistrationAccessToken[:clientCredAEADs[0].NonceSize()], cryptRegistrationAccessToken[clientCredAEADs[0].NonceSize():]

		// Decrypt the message and check it wasn't tampered with potentially trying all configured encryption passwords.
		var registrationAccessToken []byte
		decryptionSuccessful := false

		// We expect the last password in the encryption password list
		// to be used for encrypting new values, so check the list
		// backwards when doing decryption.
		for i, clientCredAEAD := range slices.Backward(clientCredAEADs) {
			registrationAccessToken, err = clientCredAEAD.Open(nil, nonce, ciphertext, orgClientCredentialID.Bytes[:])
			if err != nil {
				logger.Debug().Err(err).Int("key_offset", i).Msg("deleteOrgClientCredential: unable to decrypt registration access token with offset")
				continue
			}
			decryptionSuccessful = true
			break
		}
		if !decryptionSuccessful {
			// We expect err to be set to the last err seen in decryption here
			return fmt.Errorf("deleteOrgClientCredential: unable to decrypt registration access token: %w", err)
		}

		// It is not great to perform network calls inside database
		// transaction but if the request fails we probably want to
		// roll back the DELETE so we do not get orphaned clients in
		// keycloak
		err = kccm.deleteClientCred(dbCtx, clientID, string(registrationAccessToken))
		if err != nil {
			return fmt.Errorf("unable to delete org client credential from keycloak service: %w", err)
		}

		return nil
	})
	if err != nil {
		logger.Err(err).Msg("deleteOrgClientCredential transaction failed")
		return pgtype.UUID{}, fmt.Errorf("deleteOrgClientCredential transaction failed: %w", err)
	}

	return orgClientCredentialID, nil
}

func reEncryptOrgClientCredentials(ctx context.Context, logger *zerolog.Logger, dbc *dbConn, ad cdntypes.AuthData, clientCredAEADs []cipher.AEAD) (cdntypes.OrgClientRegistrationTokenReEncryptResult, error) {
	if !ad.Superuser {
		return cdntypes.OrgClientRegistrationTokenReEncryptResult{}, cdnerrors.ErrForbidden
	}

	// We can only attempt reencryption if there is at least two encryption passwords in the config file
	if len(clientCredAEADs) < 2 {
		return cdntypes.OrgClientRegistrationTokenReEncryptResult{}, cdnerrors.ErrReEncryptionMissingPassword
	}

	// The re-encryption is one transaction over all client credentials
	// which can take longer than db.query_timeout, so it is only bounded by
	// the request deadline. If it runs out of time it is rolled back, raise
	// server.write_timeout temporarily and run it again.
	dbCtx, cancel := detachedRequestContext(ctx)
	defer cancel()

	// We use the last encryption password in the configuration file for
	// encryption
	encryptionClientCredAEAD := clientCredAEADs[len(clientCredAEADs)-1]

	reEncryptRes := cdntypes.OrgClientRegistrationTokenReEncryptResult{}

	type cryptToken struct {
		id    pgtype.UUID
		crypt []byte
	}

	startTime := time.Now()
	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		// Fetch all registration access tokens and related id so we
		// can attempt reencryption (the id is needed as well since we
		// use that for additional data). Do FOR UPDATE to lock out
		// concurrent modifications to the data until this transaction
		// is complete.

		var cryptoTokens []cryptToken
		rows, err := tx.Query(dbCtx, "SELECT id, crypt_registration_access_token FROM org_keycloak_client_credentials ORDER BY id FOR UPDATE")
		if err != nil {
			return fmt.Errorf("failed selecting encrypted registration tokens: %w", err)
		}

		{
			// Scope temporary id/cryptRegistrationAccessToken
			// so we dont accidentally use them further down when
			// we iterate over cryptoTokens.
			var id pgtype.UUID
			var cryptRegistrationAccessToken []byte
			_, err = pgx.ForEachRow(rows, []any{&id, &cryptRegistrationAccessToken}, func() error {
				cryptoTokens = append(cryptoTokens, cryptToken{id: id, crypt: cryptRegistrationAccessToken})
				return nil
			})
			if err != nil {
				return fmt.Errorf("failed iterating over registration tokens: %w", err)
			}
		}

		reEncryptRes.TotalTokens = int64(len(cryptoTokens))
		for _, ct := range cryptoTokens {
			// Since we expect all AEADs to be of the same type, just compare nonce
			// size of the first one even if it is not the one used for
			// encrypting this specific ciphertext.
			if len(ct.crypt) < clientCredAEADs[0].NonceSize() {
				logger.Error().
					Str("id", ct.id.String()).
					Int("token_length", len(ct.crypt)).
					Int("required_nonce_size", clientCredAEADs[0].NonceSize()).
					Msg("reEncryptOrgClientCredentials: cryptRegistrationAccessToken too short to contain nonce")
				reEncryptRes.FailedTokens++
				continue
			}

			// Split nonce and ciphertext. Same here: all AEADs are the
			// same type, so just use the first entry for fetching the
			// nonce size
			oldNonce, oldCiphertext := ct.crypt[:clientCredAEADs[0].NonceSize()], ct.crypt[clientCredAEADs[0].NonceSize():]

			// As the goal is to reencrypt with the last password
			// in the list, keep track of what offset that is so we
			// can tell if a value is already encrypted with that
			// one, in that case we do not need to encrypt again.
			latestPasswordOffset := len(clientCredAEADs) - 1

			// We expect the last password in the encryption password list
			// to be used for encrypting new values, so check the list
			// backwards when doing decryption to hopefully skip
			// unnecessary decryption work.
			decryptionSuccessful := false
			var registrationAccessTokenBytes []byte
			successfulOffset := 0
			var lastErr error
			for i := latestPasswordOffset; i >= 0; i-- {
				registrationAccessTokenBytes, err = clientCredAEADs[i].Open(nil, oldNonce, oldCiphertext, ct.id.Bytes[:])
				if err != nil {
					logger.Debug().Err(err).Str("id", ct.id.String()).Int("password_offset", i).Msg("reEncryptOrgClientCredentials: unable to decrypt registration access token")
					lastErr = err
					continue
				}
				decryptionSuccessful = true
				successfulOffset = i
				break
			}
			if !decryptionSuccessful {
				logger.Err(lastErr).Str("id", ct.id.String()).Msg("reEncryptOrgClientCredentials: unable to decrypt registration access token with any available encryption passwords")
				reEncryptRes.FailedTokens++
				continue
			}

			if successfulOffset == latestPasswordOffset {
				logger.Info().Str("id", ct.id.String()).Msg("token already encrypted with latest password")
				reEncryptRes.SkippedTokens++
				continue
			}

			// Select a new random nonce so we don't accidentally reuse nonce+key more than once
			newNonce := make([]byte, encryptionClientCredAEAD.NonceSize(), encryptionClientCredAEAD.NonceSize()+len(registrationAccessTokenBytes)+encryptionClientCredAEAD.Overhead())
			if _, err := rand.Read(newNonce); err != nil {
				return fmt.Errorf("unable to create new random nonce for client registration token re-encryption: %w", err)
			}

			newCryptRegistrationAccessToken := encryptionClientCredAEAD.Seal(newNonce, newNonce, registrationAccessTokenBytes, ct.id.Bytes[:])

			_, err = tx.Exec(dbCtx, "UPDATE org_keycloak_client_credentials SET crypt_registration_access_token = $1 WHERE id = $2", newCryptRegistrationAccessToken, ct.id)
			if err != nil {
				return fmt.Errorf("unable to UPDATE org keycloak client token: %w", err)
			}

			reEncryptRes.UpdatedTokens++
		}

		return nil
	})
	if err != nil {
		logger.Err(err).Msg("reEncryptOrgClientCredentials transaction failed")
		return cdntypes.OrgClientRegistrationTokenReEncryptResult{}, fmt.Errorf("reEncryptOrgClientCredentials transaction failed: %w", err)
	}
	reEncryptRes.Duration = time.Since(startTime)

	if reEncryptRes.FailedTokens != 0 {
		return reEncryptRes, cdnerrors.ErrReEncryptionFailed
	}

	return reEncryptRes, nil
}

func insertOrg(ctx context.Context, dbc *dbConn, name string, serviceQuota, domainQuota, clientTokenQuota *int64, ad cdntypes.AuthData) (cdntypes.Org, error) {
	if !ad.Superuser {
		return cdntypes.Org{}, cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	// Build INSERT dynamically so omitted quotas get their DB column defaults.
	// Column names and placeholders are static strings — no injection risk.
	cols := []string{"name"}
	args := []any{name}
	vals := []string{"$1"}
	for _, q := range []struct {
		col string
		val *int64
	}{
		{"service_quota", serviceQuota},
		{"domain_quota", domainQuota},
		{"client_token_quota", clientTokenQuota},
	} {
		if q.val != nil {
			args = append(args, *q.val)
			cols = append(cols, q.col)
			vals = append(vals, fmt.Sprintf("$%d", len(args)))
		}
	}
	var o cdntypes.Org
	query := fmt.Sprintf("INSERT INTO orgs (%s) VALUES (%s) RETURNING id, name, service_quota, domain_quota, client_token_quota",
		strings.Join(cols, ", "), strings.Join(vals, ", "))
	err := dbc.dbPool.QueryRow(dbCtx, query, args...).Scan(&o.ID, &o.Name, &o.ServiceQuota, &o.DomainQuota, &o.ClientTokenQuota)
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
			switch pgErr.Code {
			case pgUniqueViolation:
				return cdntypes.Org{}, cdnerrors.ErrAlreadyExists
			case pgCheckViolation:
				return cdntypes.Org{}, cdnerrors.ErrCheckViolation
			}
		}
		return cdntypes.Org{}, fmt.Errorf("unable to INSERT organization: %w", err)
	}

	return o, nil
}

func selectOrgListItems(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData) ([]cdntypes.OrgListItem, error) {
	if !ad.Superuser {
		return nil, cdnerrors.ErrForbidden
	}

	rows, err := dbc.dbPool.Query(ctx,
		`SELECT
			orgs.id,
			orgs.name,
			orgs.service_quota,
			orgs.domain_quota,
			orgs.client_token_quota,
			COALESCE(svc.cnt, 0) AS service_count,
			COALESCE(dom.cnt, 0) AS domain_count,
			COALESCE(cred.cnt, 0) AS client_token_count,
			COALESCE(mem.cnt, 0) AS user_count
		FROM orgs
		LEFT JOIN (SELECT org_id, COUNT(*) AS cnt FROM services GROUP BY org_id) AS svc ON svc.org_id = orgs.id
		LEFT JOIN (SELECT org_id, COUNT(*) AS cnt FROM domains WHERE time_retired IS NULL GROUP BY org_id) AS dom ON dom.org_id = orgs.id
		LEFT JOIN (SELECT org_id, COUNT(*) AS cnt FROM org_keycloak_client_credentials GROUP BY org_id) AS cred ON cred.org_id = orgs.id
		LEFT JOIN (SELECT org_id, COUNT(*) AS cnt FROM user_orgs GROUP BY org_id) AS mem ON mem.org_id = orgs.id
		ORDER BY orgs.name`)
	if err != nil {
		return nil, fmt.Errorf("selectOrgListItems: unable to query orgs: %w", err)
	}

	orgItems, err := pgx.CollectRows(rows, pgx.RowToStructByName[cdntypes.OrgListItem])
	if err != nil {
		return nil, fmt.Errorf("selectOrgListItems: unable to CollectRows: %w", err)
	}

	return orgItems, nil
}

// orgResourceCounts is what countOrgResources reports. Retired domains are
// kept apart from live ones since they only count towards some decisions.
type orgResourceCounts struct {
	services int64
	// liveDomains excludes retired domains. It is what domain_quota is
	// compared against and what is shown as usage.
	liveDomains int64
	// allDomains includes retired domains, which still belong to the org
	// and so block deleting it.
	allDomains   int64
	clientTokens int64
	// users is the number of memberships in user_orgs.
	users int64
}

// countOrgResources returns how many services, domains, client tokens and users
// belong to the org. Callers making decisions that must exclude concurrent
// resource creation should hold the org row lock (see
// newOrgIdentifierForUpdate). The lock does not block deletion of those
// resources, so the counts can still decrease while the caller runs.
func countOrgResources(ctx context.Context, tx pgx.Tx, orgID pgtype.UUID) (orgResourceCounts, error) {
	var c orgResourceCounts
	err := tx.QueryRow(ctx,
		`SELECT
			(SELECT COUNT(*) FROM services WHERE org_id = $1),
			(SELECT COUNT(*) FROM domains WHERE org_id = $1 AND time_retired IS NULL),
			(SELECT COUNT(*) FROM domains WHERE org_id = $1),
			(SELECT COUNT(*) FROM org_keycloak_client_credentials WHERE org_id = $1),
			(SELECT COUNT(*) FROM user_orgs WHERE org_id = $1)`,
		orgID).Scan(&c.services, &c.liveDomains, &c.allDomains, &c.clientTokens, &c.users)
	if err != nil {
		return orgResourceCounts{}, err
	}
	return c, nil
}

func updateOrg(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, orgNameOrID string, name string, serviceQuota, domainQuota, clientTokenQuota int64) (cdntypes.Org, error) {
	if !ad.Superuser {
		return cdntypes.Org{}, cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	var updatedOrg cdntypes.Org
	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		orgIdent, err := newOrgIdentifierForUpdate(dbCtx, tx, orgNameOrID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return cdnerrors.ErrNotFound
			}
			return fmt.Errorf("updateOrg: unable to parse org identifier: %w", err)
		}

		// Do not allow setting a quota below what the org is already
		// using. The org row was locked when the identifier was resolved,
		// and the functions creating services, domains and client tokens
		// take the same lock before checking their quota, so the counts
		// can not increase until we are done. Deletions do not take the
		// org lock, so a count can decrease concurrently, which at worst
		// rejects a quota that would just have become valid. All quotas
		// are checked so every violation can be reported at once.
		counts, err := countOrgResources(dbCtx, tx, orgIdent.id)
		if err != nil {
			return fmt.Errorf("updateOrg: unable to count quota usage: %w", err)
		}

		var quotaErrs []error
		if serviceQuota < counts.services {
			quotaErrs = append(quotaErrs, fmt.Errorf("%w (quota %d, usage %d)", cdnerrors.ErrServiceQuotaBelowUsage, serviceQuota, counts.services))
		}
		if domainQuota < counts.liveDomains {
			quotaErrs = append(quotaErrs, fmt.Errorf("%w (quota %d, usage %d)", cdnerrors.ErrDomainQuotaBelowUsage, domainQuota, counts.liveDomains))
		}
		if clientTokenQuota < counts.clientTokens {
			quotaErrs = append(quotaErrs, fmt.Errorf("%w (quota %d, usage %d)", cdnerrors.ErrClientTokenQuotaBelowUsage, clientTokenQuota, counts.clientTokens))
		}
		if len(quotaErrs) > 0 {
			return errors.Join(quotaErrs...)
		}

		err = tx.QueryRow(dbCtx,
			"UPDATE orgs SET name = $1, service_quota = $2, domain_quota = $3, client_token_quota = $4 WHERE id = $5 RETURNING id, name, service_quota, domain_quota, client_token_quota",
			name, serviceQuota, domainQuota, clientTokenQuota, orgIdent.id).Scan(
			&updatedOrg.ID, &updatedOrg.Name, &updatedOrg.ServiceQuota, &updatedOrg.DomainQuota, &updatedOrg.ClientTokenQuota,
		)
		if err != nil {
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
				switch pgErr.Code {
				case pgUniqueViolation:
					return cdnerrors.ErrAlreadyExists
				case pgCheckViolation:
					return cdnerrors.ErrCheckViolation
				}
			}
			return fmt.Errorf("updateOrg: UPDATE failed: %w", err)
		}

		return nil
	})
	if err != nil {
		// The quota errors are returned as-is so callers can get at every
		// violation joined together by errors.Join above.
		if errors.Is(err, cdnerrors.ErrNotFound) || errors.Is(err, cdnerrors.ErrAlreadyExists) || errors.Is(err, cdnerrors.ErrCheckViolation) ||
			errors.Is(err, cdnerrors.ErrServiceQuotaBelowUsage) || errors.Is(err, cdnerrors.ErrDomainQuotaBelowUsage) || errors.Is(err, cdnerrors.ErrClientTokenQuotaBelowUsage) {
			return cdntypes.Org{}, err
		}
		return cdntypes.Org{}, fmt.Errorf("updateOrg: transaction failed: %w", err)
	}

	return updatedOrg, nil
}

func deleteOrg(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, orgNameOrID string) error {
	if !ad.Superuser {
		return cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		orgIdent, err := newOrgIdentifierForUpdate(dbCtx, tx, orgNameOrID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return cdnerrors.ErrNotFound
			}
			return fmt.Errorf("deleteOrg: unable to parse org identifier: %w", err)
		}

		counts, err := countOrgResources(dbCtx, tx, orgIdent.id)
		if err != nil {
			return fmt.Errorf("deleteOrg: unable to count dependents: %w", err)
		}

		// Retired domains are included: they are still the org's data
		// and can be deleted once no service version references them.
		//
		// Memberships block deletion instead of cascading: they only
		// ever change through updateUser, which ends the affected
		// user's sessions, and a silent cascade would change a user's
		// org set without going through that path.
		if counts.services > 0 || counts.allDomains > 0 || counts.clientTokens > 0 || counts.users > 0 {
			return &cdnerrors.DependentsError{
				Name:         orgIdent.name,
				Services:     counts.services,
				Domains:      counts.allDomains,
				ClientTokens: counts.clientTokens,
				Users:        counts.users,
			}
		}

		_, err = tx.Exec(dbCtx, "DELETE FROM orgs WHERE id = $1", orgIdent.id)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == pgForeignKeyViolation {
				return &cdnerrors.DependentsError{Name: orgIdent.name}
			}
			return fmt.Errorf("deleteOrg: DELETE failed: %w", err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("deleteOrg: transaction failed: %w", err)
	}

	return nil
}

func selectServices(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, orgNameOrID string) ([]cdntypes.Service, error) {
	var services []cdntypes.Service
	var err error
	err = pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		services, err = selectServicesTx(ctx, tx, ad, orgNameOrID)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("selectServices: transaction failed: %w", err)
	}

	return services, nil
}

// selectServicesQuery selects every cdntypes.Service field. The list, single
// service and create endpoints all build their response from it so they
// return the same fields for the same service.
const selectServicesQuery = "SELECT services.id, services.org_id, services.name, lower(services.uid_range) AS uid_range_first, upper(services.uid_range)-1 AS uid_range_last, orgs.name AS org_name, services.time_disabled, services.version_quota FROM services JOIN orgs ON services.org_id = orgs.id"

// selectServiceByIDTx returns the service with the given ID. It does no
// authorization; callers resolve the service against the caller's scope
// first.
func selectServiceByIDTx(ctx context.Context, tx pgx.Tx, serviceID pgtype.UUID) (cdntypes.Service, error) {
	rows, err := tx.Query(ctx, selectServicesQuery+" WHERE services.id = $1", serviceID)
	if err != nil {
		return cdntypes.Service{}, fmt.Errorf("unable to query for service: %w", err)
	}

	service, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[cdntypes.Service])
	if err != nil {
		return cdntypes.Service{}, fmt.Errorf("unable to collect service: %w", err)
	}

	return service, nil
}

func selectServicesTx(ctx context.Context, tx pgx.Tx, ad cdntypes.AuthData, orgNameOrID string) ([]cdntypes.Service, error) {
	var err error
	var orgFilter pgtype.UUID

	// Must be either superuser or member of an org
	if scopeOf(ad).hasNoAccess() {
		return []cdntypes.Service{}, cdnerrors.ErrForbidden
	}

	if orgNameOrID != "" {
		// An org outside the caller's scope is indistinguishable
		// from one that does not exist.
		orgIdent, err := resolveOrg(ctx, tx, ad, orgNameOrID, lockShare)
		if err != nil {
			return []cdntypes.Service{}, err
		}

		orgFilter = orgIdent.id
	}

	var rows pgx.Rows
	if orgFilter.Valid {
		rows, err = tx.Query(ctx, selectServicesQuery+" WHERE services.org_id=$1 ORDER BY services.time_created", orgFilter)
		if err != nil {
			return []cdntypes.Service{}, fmt.Errorf("unable to query for services for specific org: %w", err)
		}
	} else if !ad.Superuser {
		// Without a requested org a non-superuser gets the services
		// of every org they are a member of.
		rows, err = tx.Query(ctx, selectServicesQuery+" WHERE services.org_id = ANY($1) ORDER BY services.time_created", ad.OrgIDs())
		if err != nil {
			return []cdntypes.Service{}, fmt.Errorf("unable to query for services for member orgs: %w", err)
		}
	} else {
		rows, err = tx.Query(ctx, selectServicesQuery+" ORDER BY services.time_created")
		if err != nil {
			return []cdntypes.Service{}, fmt.Errorf("unable to query for all services: %w", err)
		}
	}

	services, err := pgx.CollectRows(rows, pgx.RowToStructByName[cdntypes.Service])
	if err != nil {
		return []cdntypes.Service{}, fmt.Errorf("unable to CollectRows for services: %w", err)
	}

	return services, nil
}

func selectService(ctx context.Context, dbc *dbConn, orgNameOrID string, serviceNameOrID string, ad cdntypes.AuthData) (cdntypes.Service, error) {
	var s cdntypes.Service

	err := pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		// Looking up a service by ID works without supplying an org,
		// for looking up service by name an org must be included. A
		// service outside the caller's scope is indistinguishable from
		// one that does not exist.
		serviceIdent, err := resolveService(ctx, tx, ad, serviceNameOrID, orgNameOrID, lockShare)
		if err != nil {
			return err
		}

		s, err = selectServiceByIDTx(ctx, tx, serviceIdent.id)
		if err != nil {
			return fmt.Errorf("selectService: %w", err)
		}

		return nil
	})
	if err != nil {
		return cdntypes.Service{}, fmt.Errorf("selectService: transaction failed: %w", err)
	}

	return s, nil
}

type resourceIdentifier struct {
	name string
	id   pgtype.UUID
}

type orgIdentifier struct {
	resourceIdentifier
}

type serviceIdentifier struct {
	resourceIdentifier
	orgID pgtype.UUID
}

type roleIdentifier struct {
	resourceIdentifier
}

type cacheNodeIdentifier struct {
	resourceIdentifier
}

type l4lbNodeIdentifier struct {
	resourceIdentifier
}

type nodeGroupIdentifier struct {
	resourceIdentifier
}

// domainIdentifier does not embed resourceIdentifier because domains
// use an FQDN instead of the DNS-label "name" other resources use.
type domainIdentifier struct {
	id      pgtype.UUID
	fqdn    string
	orgID   pgtype.UUID
	retired bool
}

type orgClientCredentialIdentifier struct {
	resourceIdentifier
	orgID pgtype.UUID
}

// errBadIdentifier is wrapped into the error a new*Identifier helper returns
// when the identifier given by the client is the problem: it is empty or
// malformed, it is a name that needs an org to be resolved but none was given,
// or nothing matches it. Any other error from a helper is a server-side
// failure, such as a lost connection, a cancelled context or a lock timeout.
//
// Callers use it to answer the client's mistakes with a 4xx while server-side
// failures stay a 500:
//
//	if errors.Is(err, errBadIdentifier) {
//		return cdnerrors.ErrUnprocessable
//	}
//	return fmt.Errorf("...: %w", err)
//
// Returning cdnerrors.ErrUnprocessable or cdnerrors.ErrUnableToParseNameOrID
// for every failed lookup would make a database problem look like a client
// error, since api_errors.go maps both to 4xx.
var errBadIdentifier = errors.New("bad identifier")

var errEmptyInputIdentifier = fmt.Errorf("%w: input identifier is empty", errBadIdentifier)

// identifierQueryErr marks a failed identifier lookup query as errBadIdentifier
// when nothing matched. pgx.ErrNoRows stays in the chain for callers that
// check for it, and any other query error is returned as is.
func identifierQueryErr(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: %w", errBadIdentifier, err)
	}
	return err
}

// rowLock selects the row lock taken while resolving a resource identifier.
//
// The helpers below append a static lock clause to queries with no outside
// input, so safe from SQL injection.
type rowLock int

const (
	// lockShare is for read-only paths. It stops the row being deleted
	// or renamed under the transaction without blocking other readers.
	lockShare rowLock = iota
	// lockUpdate is for transactions that go on to modify or delete the
	// row they resolved.
	// Using FOR SHARE and then doing modifications upgrades ShareLock to
	// ExclusiveLock on the same row. Two such transactions can both take the
	// shared lock and then each wait for the other to release it before its
	// own upgrade can proceed leading to a deadlock, which PostgreSQL breaks after
	// deadlock_timeout by aborting one of them with SQLSTATE 40P01. Acquiring
	// the exclusive lock up front makes the second transaction queue behind
	// the first instead, so one waits and both succeed.
	//
	// A transaction that writes only rows in other tables referencing the row
	// it resolved does not need this. The foreign key check takes FOR KEY
	// SHARE, which is weaker than the shared lock already held, so there is no
	// upgrade to deadlock over.
	lockUpdate
)

// clause returns the row lock clause to append to a lookup query.
//
// The base queries stay literal and stay next to the function that runs them;
// only this suffix is shared, so the lock mode is decided in one place rather
// than restated per query. rowLock has two values, so the complete set of
// queries any helper can build is fixed at compile time. There is no outside
// input of any kind on this path.
func (l rowLock) clause() string {
	if l == lockUpdate {
		return " FOR UPDATE"
	}

	return " FOR SHARE"
}

func newOrgIdentifier(ctx context.Context, tx pgx.Tx, input string) (orgIdentifier, error) {
	return newOrgIdentifierWithLock(ctx, tx, input, lockShare)
}

// newOrgIdentifierForUpdate resolves an org the way newOrgIdentifier does but
// takes an exclusive row lock, for callers that will write to or delete the
// orgs row in the same transaction, or that lock it to serialise a quota
// check.
func newOrgIdentifierForUpdate(ctx context.Context, tx pgx.Tx, input string) (orgIdentifier, error) {
	return newOrgIdentifierWithLock(ctx, tx, input, lockUpdate)
}

func newOrgIdentifierWithLock(ctx context.Context, tx pgx.Tx, input string, lock rowLock) (orgIdentifier, error) {
	if input == "" {
		return orgIdentifier{}, errEmptyInputIdentifier
	}

	byIDQuery := "SELECT id, name FROM orgs WHERE id = $1" + lock.clause()
	byNameQuery := "SELECT id, name FROM orgs WHERE name = $1" + lock.clause()

	var id pgtype.UUID
	var name string

	inputID := new(pgtype.UUID)
	err := inputID.Scan(input)
	if err == nil {
		// This is a valid UUID, treat it as an ID and collect the name (also verifying the id exists in the process)
		err := tx.QueryRow(ctx, byIDQuery, *inputID).Scan(&id, &name)
		if err != nil {
			return orgIdentifier{}, identifierQueryErr(err)
		}
	} else {
		// This is not a valid UUID, treat it as a name and validate it by mapping it to an ID (org names are globally unique)
		err := tx.QueryRow(ctx, byNameQuery, input).Scan(&id, &name)
		if err != nil {
			return orgIdentifier{}, identifierQueryErr(err)
		}
	}

	return orgIdentifier{
		name: name,
		id:   id,
	}, nil
}

func newServiceIdentifier(ctx context.Context, tx pgx.Tx, input string, inputOrgID pgtype.UUID) (serviceIdentifier, error) {
	return newServiceIdentifierWithLock(ctx, tx, input, inputOrgID, lockShare)
}

func newServiceIdentifierWithLock(ctx context.Context, tx pgx.Tx, input string, inputOrgID pgtype.UUID, lock rowLock) (serviceIdentifier, error) {
	if input == "" {
		return serviceIdentifier{}, errEmptyInputIdentifier
	}

	byIDQuery := "SELECT id, name, org_id FROM services WHERE id = $1" + lock.clause()
	byIDInOrgQuery := "SELECT id, name, org_id FROM services WHERE id = $1 AND org_id = $2" + lock.clause()
	byNameQuery := "SELECT id, name, org_id FROM services WHERE name = $1 and org_id = $2" + lock.clause()

	var id, orgID pgtype.UUID
	var name string

	inputID := new(pgtype.UUID)
	err := inputID.Scan(input)
	if err == nil {
		// This is a valid UUID, treat it as an ID and collect the name
		// (also verifying the id exists in the process).
		//
		// When the caller also supplies an org, the lookup is constrained to
		// that org. A service UUID is globally unique, but resolving one
		// outside the org the caller named lets the two disagree: callers that
		// look a service up by ID and then act on it by name instead
		// of UUID within the supplied org end up potentially
		// describing one service and modifying another.
		// Constraining here makes a cross-org UUID behave like an
		// unknown one.
		//
		// Omitting the org stays supported: the API by-ID endpoints accept a
		// UUID with no ?org= at all.
		if inputOrgID.Valid {
			err := tx.QueryRow(ctx, byIDInOrgQuery, *inputID, inputOrgID).Scan(&id, &name, &orgID)
			if err != nil {
				return serviceIdentifier{}, identifierQueryErr(err)
			}
		} else {
			err := tx.QueryRow(ctx, byIDQuery, *inputID).Scan(&id, &name, &orgID)
			if err != nil {
				return serviceIdentifier{}, identifierQueryErr(err)
			}
		}
	} else {
		if !inputOrgID.Valid {
			return serviceIdentifier{}, fmt.Errorf("%w: %w", errBadIdentifier, cdnerrors.ErrServiceByNameNeedsOrg)
		}
		// This is not a valid UUID, treat it as a name and validate it by mapping it to an ID (service names are only unique per org)
		err := tx.QueryRow(ctx, byNameQuery, input, inputOrgID).Scan(&id, &name, &orgID)
		if err != nil {
			return serviceIdentifier{}, identifierQueryErr(err)
		}
	}

	return serviceIdentifier{
		name:  name,
		id:    id,
		orgID: orgID,
	}, nil
}

// newRoleIdentifier has no exclusive variant: no caller writes the roles row,
// they only reference it from a users or credentials row they are writing, and
// that foreign key check takes a weaker lock than the shared one held here.
func newRoleIdentifier(ctx context.Context, tx pgx.Tx, input string) (roleIdentifier, error) {
	if input == "" {
		return roleIdentifier{}, errEmptyInputIdentifier
	}

	var id pgtype.UUID
	var name string

	inputID := new(pgtype.UUID)
	err := inputID.Scan(input)
	if err == nil {
		// This is a valid UUID, treat it as an ID and collect the name (also verifying the id exists in the process)
		err := tx.QueryRow(ctx, "SELECT id, name FROM roles WHERE id = $1 FOR SHARE", *inputID).Scan(&id, &name)
		if err != nil {
			return roleIdentifier{}, identifierQueryErr(err)
		}
	} else {
		// This is not a valid UUID, treat it as a name and validate it by mapping it to an ID (role names are globally unique)
		err := tx.QueryRow(ctx, "SELECT id, name FROM roles WHERE name = $1 FOR SHARE", input).Scan(&id, &name)
		if err != nil {
			return roleIdentifier{}, identifierQueryErr(err)
		}
	}

	return roleIdentifier{
		name: name,
		id:   id,
	}, nil
}

func newCacheNodeIdentifier(ctx context.Context, tx pgx.Tx, input string) (cacheNodeIdentifier, error) {
	return newCacheNodeIdentifierWithLock(ctx, tx, input, lockShare)
}

// newCacheNodeIdentifierForUpdate resolves a cache node the way
// newCacheNodeIdentifier does but takes an exclusive row lock, for callers
// that will write to or delete the cache_nodes row in the same transaction.
func newCacheNodeIdentifierForUpdate(ctx context.Context, tx pgx.Tx, input string) (cacheNodeIdentifier, error) {
	return newCacheNodeIdentifierWithLock(ctx, tx, input, lockUpdate)
}

func newCacheNodeIdentifierWithLock(ctx context.Context, tx pgx.Tx, input string, lock rowLock) (cacheNodeIdentifier, error) {
	if input == "" {
		return cacheNodeIdentifier{}, errEmptyInputIdentifier
	}

	byIDQuery := "SELECT id, name FROM cache_nodes WHERE id = $1" + lock.clause()
	byNameQuery := "SELECT id, name FROM cache_nodes WHERE name = $1" + lock.clause()

	var id pgtype.UUID
	var name string

	inputID := new(pgtype.UUID)
	err := inputID.Scan(input)
	if err == nil {
		// This is a valid UUID, treat it as an ID and collect the name (also verifying the id exists in the process)
		err := tx.QueryRow(ctx, byIDQuery, *inputID).Scan(&id, &name)
		if err != nil {
			return cacheNodeIdentifier{}, identifierQueryErr(err)
		}
	} else {
		// This is not a valid UUID, treat it as a name and validate it by mapping it to an ID (cache node names are globally unique)
		err := tx.QueryRow(ctx, byNameQuery, input).Scan(&id, &name)
		if err != nil {
			return cacheNodeIdentifier{}, identifierQueryErr(err)
		}
	}

	return cacheNodeIdentifier{
		name: name,
		id:   id,
	}, nil
}

func newL4LBNodeIdentifier(ctx context.Context, tx pgx.Tx, input string) (l4lbNodeIdentifier, error) {
	return newL4LBNodeIdentifierWithLock(ctx, tx, input, lockShare)
}

// newL4LBNodeIdentifierForUpdate resolves an l4lb node the way
// newL4LBNodeIdentifier does but takes an exclusive row lock, for callers that
// will write to or delete the l4lb_nodes row in the same transaction.
func newL4LBNodeIdentifierForUpdate(ctx context.Context, tx pgx.Tx, input string) (l4lbNodeIdentifier, error) {
	return newL4LBNodeIdentifierWithLock(ctx, tx, input, lockUpdate)
}

func newL4LBNodeIdentifierWithLock(ctx context.Context, tx pgx.Tx, input string, lock rowLock) (l4lbNodeIdentifier, error) {
	if input == "" {
		return l4lbNodeIdentifier{}, errEmptyInputIdentifier
	}

	byIDQuery := "SELECT id, name FROM l4lb_nodes WHERE id = $1" + lock.clause()
	byNameQuery := "SELECT id, name FROM l4lb_nodes WHERE name = $1" + lock.clause()

	var id pgtype.UUID
	var name string

	inputID := new(pgtype.UUID)
	err := inputID.Scan(input)
	if err == nil {
		// This is a valid UUID, treat it as an ID and collect the name (also verifying the id exists in the process)
		err := tx.QueryRow(ctx, byIDQuery, *inputID).Scan(&id, &name)
		if err != nil {
			return l4lbNodeIdentifier{}, identifierQueryErr(err)
		}
	} else {
		// This is not a valid UUID, treat it as a name and validate it by mapping it to an ID (l4lb node names are globally unique)
		err := tx.QueryRow(ctx, byNameQuery, input).Scan(&id, &name)
		if err != nil {
			return l4lbNodeIdentifier{}, identifierQueryErr(err)
		}
	}

	return l4lbNodeIdentifier{
		name: name,
		id:   id,
	}, nil
}

func newNodeGroupIdentifier(ctx context.Context, tx pgx.Tx, input string) (nodeGroupIdentifier, error) {
	return newNodeGroupIdentifierWithLock(ctx, tx, input, lockShare)
}

// newNodeGroupIdentifierForUpdate resolves a node group the way
// newNodeGroupIdentifier does but takes an exclusive row lock, for callers
// that will write to or delete the node_groups row in the same transaction.
// Callers that only point a node at the group keep using the shared variant:
// the foreign key check on the node write takes a weaker lock than the shared
// one, so there is no upgrade.
func newNodeGroupIdentifierForUpdate(ctx context.Context, tx pgx.Tx, input string) (nodeGroupIdentifier, error) {
	return newNodeGroupIdentifierWithLock(ctx, tx, input, lockUpdate)
}

func newNodeGroupIdentifierWithLock(ctx context.Context, tx pgx.Tx, input string, lock rowLock) (nodeGroupIdentifier, error) {
	if input == "" {
		return nodeGroupIdentifier{}, errEmptyInputIdentifier
	}

	byIDQuery := "SELECT id, name FROM node_groups WHERE id = $1" + lock.clause()
	byNameQuery := "SELECT id, name FROM node_groups WHERE name = $1" + lock.clause()

	var id pgtype.UUID
	var name string

	inputID := new(pgtype.UUID)
	err := inputID.Scan(input)
	if err == nil {
		// This is a valid UUID, treat it as an ID and collect the name (also verifying the id exists in the process)
		err := tx.QueryRow(ctx, byIDQuery, *inputID).Scan(&id, &name)
		if err != nil {
			return nodeGroupIdentifier{}, identifierQueryErr(err)
		}
	} else {
		// This is not a valid UUID, treat it as a name and validate it by mapping it to an ID (node group names are globally unique)
		err := tx.QueryRow(ctx, byNameQuery, input).Scan(&id, &name)
		if err != nil {
			return nodeGroupIdentifier{}, identifierQueryErr(err)
		}
	}

	return nodeGroupIdentifier{
		name: name,
		id:   id,
	}, nil
}

// newOrgClientCredentialIdentifierForUpdate takes an exclusive row lock and
// has no shared variant: its only caller deletes the row it resolved. Should a
// read-only caller appear, give it a shared variant the way the org and node
// helpers have one, rather than reusing this.
func newOrgClientCredentialIdentifierForUpdate(ctx context.Context, tx pgx.Tx, input string, inputOrgID pgtype.UUID) (orgClientCredentialIdentifier, error) {
	if input == "" {
		return orgClientCredentialIdentifier{}, errEmptyInputIdentifier
	}

	var id, orgID pgtype.UUID
	var name string

	inputID := new(pgtype.UUID)
	err := inputID.Scan(input)
	if err == nil {
		// This is a valid UUID, treat it as an ID and collect the name (also verifying the id exists in the process)
		err := tx.QueryRow(ctx, "SELECT id, name, org_id FROM org_keycloak_client_credentials WHERE id = $1 FOR UPDATE", *inputID).Scan(&id, &name, &orgID)
		if err != nil {
			return orgClientCredentialIdentifier{}, identifierQueryErr(err)
		}
	} else {
		if !inputOrgID.Valid {
			return orgClientCredentialIdentifier{}, fmt.Errorf("%w: %w", errBadIdentifier, cdnerrors.ErrUnprocessable)
		}
		// This is not a valid UUID, treat it as a name and validate it by mapping it to an ID (org client credential names are only unique per org)
		err := tx.QueryRow(ctx, "SELECT id, name, org_id FROM org_keycloak_client_credentials WHERE name = $1 and org_id = $2 FOR UPDATE", input, inputOrgID).Scan(&id, &name, &orgID)
		if err != nil {
			return orgClientCredentialIdentifier{}, identifierQueryErr(err)
		}
	}

	return orgClientCredentialIdentifier{
		name:  name,
		id:    id,
		orgID: orgID,
	}, nil
}

type serviceIPAddr struct {
	networkID pgtype.UUID
	Address   netip.Addr
}

func allocateServiceIPs(ctx context.Context, tx pgx.Tx, serviceID pgtype.UUID, requestedV4 int, requestedV6 int) ([]serviceIPAddr, error) {
	if requestedV4 == 0 && requestedV6 == 0 {
		return nil, errors.New("must allocate at least one address")
	}

	// Get available networks, order by network, FOR UPDATE to lock out
	// any concurrently runnnig allocateServiceIPs() from allocating addresses at
	// the same time.
	rows, err := tx.Query(ctx, "SELECT id, network FROM ip_networks ORDER BY network FOR UPDATE")
	if err != nil {
		return nil, fmt.Errorf("unable to query for networks: %w", err)
	}

	ipNetworks, err := pgx.CollectRows(rows, pgx.RowToStructByName[ipNetwork])
	if err != nil {
		return nil, fmt.Errorf("unable to collect rows for networks: %w", err)
	}

	// Collect all currently used addresses, FOR SHARE since we probably
	// dont want anyone changing these during allocation as well.
	rows, err = tx.Query(ctx, "SELECT address FROM service_ip_addresses ORDER BY address FOR SHARE")
	if err != nil {
		return nil, fmt.Errorf("unable to query for service addresses: %w", err)
	}

	usedAddrs, err := pgx.CollectRows(rows, pgx.RowToStructByName[serviceIPAddr])
	if err != nil {
		return nil, fmt.Errorf("unable to collect rows for addresses: %w", err)
	}

	var usedAddrBuilder netipx.IPSetBuilder

	for _, used := range usedAddrs {
		usedAddrBuilder.Add(used.Address)
	}

	usedAddrSet, err := usedAddrBuilder.IPSet()
	if err != nil {
		return nil, fmt.Errorf("failed creating IPset of used addresses: %w", err)
	}

	allocatedV4 := []serviceIPAddr{}
	allocatedV6 := []serviceIPAddr{}

	for _, ipNet := range ipNetworks {
		r := netipx.RangeOfPrefix(ipNet.Network)
		if !r.IsValid() {
			return nil, errors.New("range is not valid")
		}

		// Iterate over all addresses of the network, including network
		// and broadcast address since that does not matter when using
		// these as /32 or /128 routing announcements.
		if ipNet.Network.Addr().Is4() && len(allocatedV4) < requestedV4 {
			for a := r.From(); a != r.To().Next(); a = a.Next() {
				if !usedAddrSet.Contains(a) {
					allocatedV4 = append(allocatedV4, serviceIPAddr{networkID: ipNet.ID, Address: a})
				}

				if len(allocatedV4) == requestedV4 {
					break
				}
			}
		}

		if ipNet.Network.Addr().Is6() && len(allocatedV6) < requestedV6 {
			for a := r.From(); a != r.To().Next(); a = a.Next() {
				if !usedAddrSet.Contains(a) {
					allocatedV6 = append(allocatedV6, serviceIPAddr{networkID: ipNet.ID, Address: a})
				}

				if len(allocatedV6) == requestedV6 {
					break
				}
			}
		}

		if len(allocatedV4) == requestedV4 && len(allocatedV6) == requestedV6 {
			break
		}
	}

	if len(allocatedV4) != requestedV4 {
		return nil, &cdnerrors.IPAllocationError{Family: "IPv4", Requested: requestedV4}
	}

	if len(allocatedV6) != requestedV6 {
		return nil, &cdnerrors.IPAllocationError{Family: "IPv6", Requested: requestedV6}
	}

	allocatedIPs := []serviceIPAddr{}

	allocatedIPs = append(allocatedIPs, allocatedV4...)
	allocatedIPs = append(allocatedIPs, allocatedV6...)

	for _, allocIP := range allocatedIPs {
		var serviceIPID pgtype.UUID
		err = tx.QueryRow(ctx, "INSERT INTO service_ip_addresses (service_id, network_id, address) VALUES ($1, $2, $3) returning id", serviceID, allocIP.networkID, allocIP.Address).Scan(&serviceIPID)
		if err != nil {
			return nil, fmt.Errorf("unable to insert ip %s into service_ip_addresses: %w", allocIP.Address, err)
		}
	}

	return allocatedIPs, nil
}

func selectNodeGroups(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData) ([]cdntypes.NodeGroup, error) {
	if !ad.Superuser {
		return nil, cdnerrors.ErrForbidden
	}

	nodeGroups := []cdntypes.NodeGroup{}
	err := pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		var err error
		nodeGroups, err = selectNodeGroupsTx(ctx, tx)
		if err != nil {
			return fmt.Errorf("selectNodeGroups: unable to collect node group rows: %w", err)
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("selectNodeGroups: transaction failed: %w", err)
	}

	return nodeGroups, nil
}

func selectNodeGroupsTx(ctx context.Context, tx pgx.Tx) ([]cdntypes.NodeGroup, error) {
	rows, err := tx.Query(
		ctx,
		"SELECT id, name, description FROM node_groups ORDER BY name",
	)
	if err != nil {
		return nil, fmt.Errorf("selectNodeGroupsTx: unable to select node group rows: %w", err)
	}

	nodeGroups, err := pgx.CollectRows(rows, pgx.RowToStructByName[cdntypes.NodeGroup])
	if err != nil {
		return nil, fmt.Errorf("selectNodeGroupsTx: unable to collect node group rows: %w", err)
	}

	return nodeGroups, nil
}

func insertNodeGroup(ctx context.Context, logger *zerolog.Logger, ad cdntypes.AuthData, dbc *dbConn, name string, description string) (cdntypes.NodeGroup, error) {
	if !ad.Superuser {
		logger.Error().Msg("insertNodeGroup: not superuser")
		return cdntypes.NodeGroup{}, cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	var nodeGroup cdntypes.NodeGroup
	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		nodeGroupID, err := insertNodeGroupTx(dbCtx, tx, name, description)
		if err != nil {
			return fmt.Errorf("insertNodeGroup: unable to create node group: %w", err)
		}

		nodeGroup.ID = nodeGroupID
		nodeGroup.Name = name
		nodeGroup.Description = description

		return nil
	})
	if err != nil {
		logger.Err(err).Msg("insertNodeGroup transaction failed")
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
			if pgErr.Code == pgUniqueViolation {
				return cdntypes.NodeGroup{}, cdnerrors.ErrAlreadyExists
			}
		}
		return cdntypes.NodeGroup{}, fmt.Errorf("insertNodeGroup transaction failed: %w", err)
	}

	return nodeGroup, nil
}

func insertNodeGroupTx(ctx context.Context, tx pgx.Tx, name string, description string) (pgtype.UUID, error) {
	var nodeGroupID pgtype.UUID
	err := tx.QueryRow(ctx, "INSERT INTO node_groups (name, description) VALUES ($1, $2) returning id", name, description).Scan(&nodeGroupID)
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
			switch pgErr.Code {
			case pgUniqueViolation:
				return pgtype.UUID{}, cdnerrors.ErrAlreadyExists
			case pgCheckViolation:
				return pgtype.UUID{}, cdnerrors.ErrCheckViolation
			}
		}
		return pgtype.UUID{}, fmt.Errorf("unable to insert node group %s into node_groups: %w", name, err)
	}
	return nodeGroupID, nil
}

func insertDomain(ctx context.Context, logger *zerolog.Logger, dbc *dbConn, fqdn string, orgNameOrID *string, ad cdntypes.AuthData) (cdntypes.Domain, error) {
	var domainID pgtype.UUID
	var verificationToken string
	var inUse bool

	var orgIdent orgIdentifier
	var err error

	if scopeOf(ad).hasNoAccess() {
		return cdntypes.Domain{}, cdnerrors.ErrForbidden
	}

	// A missing org is a missing parameter (422), not a malformed identifier.
	if orgNameOrID == nil || *orgNameOrID == "" {
		return cdntypes.Domain{}, cdnerrors.ErrUnprocessable
	}

	fqdn, err = canonicalizeDomain(fqdn)
	if err != nil {
		return cdntypes.Domain{}, fmt.Errorf("insertDomain: %w", err)
	}

	// Make sure we have room in the domain for adding our challenge label,
	// otherwise we can never verify it anyway. "fqdn" has no trailing root
	// dot here so the text format limit is 253
	if len(cdntypes.DomainChallengeLabel+"."+fqdn) > 253 {
		return cdntypes.Domain{}, cdnerrors.ErrDomainChallengeTooLong
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err = pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		orgIdent, err = resolveOrg(dbCtx, tx, ad, *orgNameOrID, lockUpdate)
		if err != nil {
			// The org comes from the ?org= query parameter, which is
			// treated like a path lookup: unknown and out-of-scope orgs
			// both give the same ErrNotFound (404).
			return err
		}

		// A live domain with this name in any org blocks the add, and
		// this org's own retired row, if any, is the one to revive. The
		// rows are locked so neither can change before we are done. The
		// partial unique index on live FQDNs still backs this up when two
		// orgs add the same name at once.
		rows, err := tx.Query(dbCtx, "SELECT id, org_id, time_retired IS NOT NULL FROM domains WHERE fqdn = $1 AND (time_retired IS NULL OR org_id = $2) FOR UPDATE", fqdn, orgIdent.id)
		if err != nil {
			return fmt.Errorf("insertDomain: unable to SELECT existing domains: %w", err)
		}
		type existingDomain struct {
			id      pgtype.UUID
			orgID   pgtype.UUID
			retired bool
		}
		existing, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (existingDomain, error) {
			var e existingDomain
			err := row.Scan(&e.id, &e.orgID, &e.retired)
			return e, err
		})
		if err != nil {
			return fmt.Errorf("insertDomain: unable to read existing domains: %w", err)
		}

		var retiredID pgtype.UUID
		for _, e := range existing {
			if !e.retired {
				// Answering 409 for an FQDN another org already holds
				// reveals that it is taken. That is kept since the DNS
				// validation record already makes domain ownership
				// discoverable.
				return cdnerrors.ErrAlreadyExists
			}
			retiredID = e.id
		}

		var domainQuota int64
		// Verify we are not hitting the limit of how many domains the
		// org allows. The exclusive lock that locks out any concurrently
		// running function until we are done with counting rows was already
		// taken when the org identifier was resolved; naming it again here
		// keeps the guarantee visible at the point it is relied on.
		err = tx.QueryRow(dbCtx, "SELECT domain_quota FROM orgs WHERE id=$1 FOR UPDATE", orgIdent.id).Scan(&domainQuota)
		if err != nil {
			return err
		}

		var numDomains int64
		// Retired domains do not count towards the quota.
		err = tx.QueryRow(dbCtx, "SELECT COUNT(*) FROM domains WHERE org_id=$1 AND time_retired IS NULL", orgIdent.id).Scan(&numDomains)
		if err != nil {
			return err
		}

		if numDomains >= domainQuota {
			logger.Error().Int64("num_domains", numDomains).Int64("domain_quota", domainQuota).Msg("unable to create additional domain as quota has been reached")
			return &cdnerrors.QuotaError{Quota: cdnerrors.DomainQuota, Used: numDomains, Limit: domainQuota}
		}

		// Generate verification token, just reuse our password generation function for now
		verificationToken, err = generatePassword(40)
		if err != nil {
			return fmt.Errorf("failed generating verification token: %w", err)
		}

		if retiredID.Valid {
			// Bring the org's retired row back rather than adding a
			// second one, so service versions that still reference it
			// keep pointing at the same domain. It has to be verified
			// again with the new token.
			_, err = tx.Exec(dbCtx, "UPDATE domains SET time_retired = NULL, verified = false, verification_token = $1 WHERE id = $2", verificationToken, retiredID)
			if err != nil {
				return fmt.Errorf("unable to revive retired domain: %w", err)
			}
			domainID = retiredID

			// The versions that used the domain before it was retired
			// usually still reference it.
			err = tx.QueryRow(dbCtx, "SELECT EXISTS (SELECT 1 FROM service_domains WHERE domain_id = $1)", retiredID).Scan(&inUse)
			if err != nil {
				return fmt.Errorf("unable to check if revived domain is in use: %w", err)
			}
			return nil
		}

		err = tx.QueryRow(dbCtx, "INSERT INTO domains (fqdn, verification_token, org_id) VALUES ($1, $2, $3) RETURNING id", fqdn, verificationToken, orgIdent.id).Scan(&domainID)
		if err != nil {
			return fmt.Errorf("unable to INSERT domain: %w", err)
		}

		return nil
	})
	if err != nil {
		logger.Err(err).Msg("insertDomain transaction failed")
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
			// Answering 409 for an FQDN another org already holds
			// reveals that it is taken. That is kept since the DNS
			// validation record already makes domain ownership
			// discoverable.
			if pgErr.Code == pgUniqueViolation {
				return cdntypes.Domain{}, cdnerrors.ErrAlreadyExists
			}
		}
		return cdntypes.Domain{}, fmt.Errorf("insertDomain transaction failed: %w", err)
	}

	// ActiveServices stays empty: a new domain has no versions, and a
	// revived one was retired, which requires that no active version uses
	// it, and a version with an unverified domain cannot be activated since.
	d := cdntypes.Domain{
		ID:                domainID,
		OrgID:             orgIdent.id,
		OrgName:           orgIdent.name,
		FQDN:              fqdn,
		Verified:          false,
		VerificationToken: verificationToken,
		InUse:             inUse,
	}

	return d, nil
}

const (
	// uidRangeStart is the first UID handed out to services, and must
	// match the lower bound in the services_uid_range_check constraint.
	uidRangeStart int64 = 1000010000

	// uidRangeEnd is the exclusive upper bound for service UID ranges,
	// keeping handed-out IDs well inside the 32-bit range Linux can
	// represent. The last usable UID is 1999999999. Must match the upper
	// bound in the services_uid_range_check constraint.
	uidRangeEnd int64 = 2000000000

	// uidRangeSize is the number of UIDs allocated to each service.
	uidRangeSize int64 = 10000
)

// advisoryLockID is a key for pg_advisory_xact_lock. Every key the server
// takes is listed in the block below so iota keeps them distinct. It starts
// at 1 so an unset value is never a valid key.
type advisoryLockID int64

const (
	// uidRangeAllocLockID is held while insertService picks a uid_range.
	uidRangeAllocLockID advisoryLockID = iota + 1
)

func insertService(ctx context.Context, logger *zerolog.Logger, dbc *dbConn, name string, orgNameOrID *string, ad cdntypes.AuthData) (cdntypes.Service, error) {
	var service cdntypes.Service

	var orgIdent orgIdentifier
	var err error

	if scopeOf(ad).hasNoAccess() {
		logger.Error().Msg("insertService: not superuser or member of an org")
		return cdntypes.Service{}, cdnerrors.ErrForbidden
	}

	if orgNameOrID == nil {
		logger.Error().Msg("insertService: missing orgNameOrID")
		return cdntypes.Service{}, cdnerrors.ErrUnprocessable
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err = pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		orgIdent, err = resolveOrg(dbCtx, tx, ad, *orgNameOrID, lockUpdate)
		if err != nil {
			// The org is named by the caller in the request rather
			// than addressed by the URL, so an org the caller may
			// not see is reported as a bad reference.
			if errors.Is(err, cdnerrors.ErrNotFound) {
				return cdnerrors.ErrReferencedOrgNotFound
			}
			return err
		}

		var serviceQuota int64
		// Verify we are not hitting the limit of how many services the
		// org allows. The exclusive lock that locks out any concurrently
		// running function until we are done with counting rows was already
		// taken when the org identifier was resolved; naming it again here
		// keeps the guarantee visible at the point it is relied on.
		err = tx.QueryRow(dbCtx, "SELECT service_quota FROM orgs WHERE id=$1 FOR UPDATE", orgIdent.id).Scan(&serviceQuota)
		if err != nil {
			return err
		}

		var numServices int64
		err = tx.QueryRow(dbCtx, "SELECT COUNT(*) FROM services WHERE org_id=$1", orgIdent.id).Scan(&numServices)
		if err != nil {
			return err
		}

		if numServices >= serviceQuota {
			logger.Error().Int64("num_services", numServices).Int64("service_quota", serviceQuota).Msg("unable to create additional service as quota has been reached")
			return &cdnerrors.QuotaError{Quota: cdnerrors.ServiceQuota, Used: numServices, Limit: serviceQuota}
		}

		// uid_range is unique across all orgs, so the org row lock above
		// does not protect it: two orgs creating a service at the same
		// time would both pick the same free range and one would fail on
		// the services exclusion constraint. Serialize allocation across
		// all orgs for the rest of the transaction.
		_, err = tx.Exec(dbCtx, "SELECT pg_advisory_xact_lock($1)", uidRangeAllocLockID)
		if err != nil {
			return fmt.Errorf("unable to take uid_range allocation lock: %w", err)
		}

		// Take the lowest free uidRangeSize UID block. Reusing the ranges of
		// deleted services keeps the UID space in use bounded by the
		// number of live services rather than by how many have ever been
		// created, since the space has an upper bound. Reuse is safe
		// because a service must be disabled before it can be deleted
		// and the agent clears out old services before setting up new
		// ones. A free block can only start at the base of the UID space
		// or where an existing range ends, so those are the only
		// candidates to check. The services_uid_range_check constraint
		// already rejects a block past uidRangeEnd, but checking the
		// bound here as well means running out of UID space is
		// reported as such rather than as a generic check violation.
		var uidRange pgtype.Range[pgtype.Int8]
		err = tx.QueryRow(dbCtx, `
			SELECT int8range(start, start+$2)
			FROM (SELECT $1 AS start UNION SELECT upper(uid_range) FROM services) AS candidates
			WHERE start+$2 <= $3
			  AND NOT EXISTS (SELECT 1 FROM services WHERE uid_range && int8range(start, start+$2))
			ORDER BY start LIMIT 1`, uidRangeStart, uidRangeSize, uidRangeEnd).Scan(&uidRange)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				logger.Error().Int64("uid_range_end", uidRangeEnd).Msg("no free service UID range left below the upper bound")
				return cdnerrors.ErrNoServiceUIDRanges
			}
			return err
		}

		var serviceID pgtype.UUID
		err = tx.QueryRow(dbCtx, "INSERT INTO services (name, org_id, uid_range) VALUES ($1, $2, $3) RETURNING id", name, orgIdent.id, uidRange).Scan(&serviceID)
		if err != nil {
			return fmt.Errorf("unable to INSERT service: %w", err)
		}

		// Allocate 1 IPv4 and 1 IPv6 address for the service
		_, err := allocateServiceIPs(dbCtx, tx, serviceID, 1, 1)
		if err != nil {
			return fmt.Errorf("unable to allocate service IPs: %w", err)
		}

		// Read the row back so the response carries the same fields
		// as the list and single service endpoints, including the
		// column defaults.
		service, err = selectServiceByIDTx(dbCtx, tx, serviceID)
		if err != nil {
			return err
		}

		return nil
	})
	if err != nil {
		logger.Err(err).Msg("insertService transaction failed")
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
			switch pgErr.Code {
			case pgUniqueViolation:
				return cdntypes.Service{}, cdnerrors.ErrAlreadyExists
			case pgCheckViolation:
				return cdntypes.Service{}, cdnerrors.ErrCheckViolation
			}
		}
		return cdntypes.Service{}, fmt.Errorf("insertService transaction failed: %w", err)
	}

	return service, nil
}

// deleteService permanently removes a service and everything cascading from
// it: its IP addresses (releasing them for reallocation), its uid_range, and
// every version with its origins, domain bindings and VCL.
//
// Three preconditions guard it:
// * It is superuser-only
// * The service must already be disabled, which means the agent has already stopped its
// containers, cleared its on-disk state and withdrawn its announcements, so
// deletion only ever discards configuration for something already torn down.
// * confirmName must equal the service name, so a tired superuser is less
// likely to remove the wrong service by reflex.
func deleteService(ctx context.Context, logger *zerolog.Logger, dbc *dbConn, orgNameOrID string, serviceNameOrID string, confirmName string, ad cdntypes.AuthData) (pgtype.UUID, error) {
	if !ad.Superuser {
		return pgtype.UUID{}, cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	var serviceID pgtype.UUID
	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		// lockUpdate because this transaction goes on to DELETE the services
		// row.
		serviceIdent, err := resolveService(dbCtx, tx, ad, serviceNameOrID, orgNameOrID, lockUpdate)
		if err != nil {
			return err
		}

		// Lock the row so the disabled check cannot race an enable.
		var timeDisabled *time.Time
		err = tx.QueryRow(dbCtx, "SELECT time_disabled FROM services WHERE id = $1 FOR UPDATE", serviceIdent.id).Scan(&timeDisabled)
		if err != nil {
			return fmt.Errorf("deleteService: unable to select time_disabled: %w", err)
		}

		if timeDisabled == nil {
			return cdnerrors.ErrServiceNotDisabled
		}

		if confirmName != serviceIdent.name {
			return cdnerrors.ErrConfirmNameMismatch
		}

		err = tx.QueryRow(dbCtx, "DELETE FROM services WHERE id = $1 RETURNING id", serviceIdent.id).Scan(&serviceID)
		if err != nil {
			return fmt.Errorf("unable to DELETE service: %w", err)
		}

		return nil
	})
	if err != nil {
		logger.Err(err).Msg("deleteService transaction failed")
		switch {
		case errors.Is(err, cdnerrors.ErrNotFound),
			errors.Is(err, cdnerrors.ErrUnableToParseNameOrID),
			errors.Is(err, cdnerrors.ErrServiceNotDisabled),
			errors.Is(err, cdnerrors.ErrConfirmNameMismatch):
			return pgtype.UUID{}, err
		}
		return pgtype.UUID{}, fmt.Errorf("deleteService transaction failed: %w", err)
	}

	return serviceID, nil
}

// selectCacheNodeTx uses INNER JOIN: intentionally excludes nodes without addresses — only addressable nodes can appear in configs.
func selectCacheNodeTx(ctx context.Context, tx pgx.Tx, cacheNodeID pgtype.UUID) (cdntypes.CacheNode, error) {
	rows, err := tx.Query(
		ctx,
		`SELECT
			cache_nodes.id,
			cache_nodes.name,
			cache_nodes.description,
			cache_nodes.maintenance,
			agg_addresses.addresses
		FROM cache_nodes
		JOIN (
			SELECT node_id, array_agg(address ORDER BY address) as addresses
			FROM cache_node_addresses
			GROUP BY node_id
		) AS agg_addresses ON agg_addresses.node_id = cache_nodes.id
		WHERE id = $1`,
		cacheNodeID,
	)
	if err != nil {
		return cdntypes.CacheNode{}, fmt.Errorf("selectCacheNode: unable to select cache node for id '%s': %w", cacheNodeID, err)
	}

	cacheNode, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[cdntypes.CacheNode])
	if err != nil {
		return cdntypes.CacheNode{}, fmt.Errorf("selectCacheNode: unable to collect l4lb node for id '%s': %w", cacheNodeID, err)
	}

	return cacheNode, nil
}

func selectCacheNodeConfig(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, confTemplates configTemplates, cacheNodeNameOrID string) (cdntypes.CacheNodeConfig, error) {
	if !ad.Superuser && ad.RoleName != nodeRole {
		return cdntypes.CacheNodeConfig{}, cdnerrors.ErrForbidden
	}

	if cacheNodeNameOrID == "" {
		return cdntypes.CacheNodeConfig{}, cdnerrors.ErrUnprocessable
	}

	// Usage of JOIN with subqueries based on
	// https://stackoverflow.com/questions/27622398/multiple-array-agg-calls-in-a-single-query
	rows, err := dbc.dbPool.Query(
		ctx,
		`SELECT
		       orgs.id AS org_id,
		       services.id AS service_id,
		       services.uid_range,
		       service_versions.id AS service_version_id,
		       service_versions.version,
		       service_versions.active,
		       service_vcls.vcl_template,
		       agg_service_ip_addresses.service_ip_addresses,
		       agg_domains.domains,
		       agg_origins.origins,
		       agg_service_origin_groups.origin_groups
	       FROM
		       orgs
		       JOIN services ON orgs.id = services.org_id
		       JOIN service_versions ON services.id = service_versions.service_id
		       JOIN service_vcls ON service_versions.id = service_vcls.service_version_id
		       JOIN (
				SELECT service_id, array_agg(address ORDER BY address) as service_ip_addresses
				FROM service_ip_addresses
				GROUP BY service_id
			) AS agg_service_ip_addresses ON agg_service_ip_addresses.service_id = services.id
		       JOIN (
			       -- A version with any retired or unverified domain is left out
			       -- entirely rather than sent with only its verified domains.
			       -- Nodes then never run a half-configured version, and a
			       -- certificate that can never be issued for the unverified
			       -- domain cannot stall the whole service.
			       SELECT service_version_id, array_agg(domains.fqdn ORDER BY domains.fqdn) AS domains
			       FROM service_domains
			       JOIN domains ON service_domains.domain_id = domains.id
			       GROUP BY service_version_id
			       HAVING bool_and(domains.verified)
		       ) AS agg_domains ON agg_domains.service_version_id = service_versions.id
		       JOIN (
			       SELECT service_version_id, array_agg((origin_group_id, host, port, tls, verify_tls) ORDER BY host, port) AS origins
			       FROM service_origins
			       GROUP BY service_version_id
		       ) AS agg_origins ON agg_origins.service_version_id = service_versions.id
		       JOIN (
				SELECT service_version_id, array_agg((id, default_group, name, condition, position) ORDER BY position) as origin_groups
				FROM service_origin_groups
				GROUP BY service_version_id
			) AS agg_service_origin_groups ON agg_service_origin_groups.service_version_id = service_versions.id
	       WHERE services.time_disabled IS NULL
	       ORDER BY orgs.name`,
	)
	if err != nil {
		return cdntypes.CacheNodeConfig{}, fmt.Errorf("unable to query for cache node config: %w", err)
	}

	cnc := cdntypes.CacheNodeConfig{
		Orgs: map[string]cdntypes.OrgWithServices{},
	}

	var orgID, serviceID, serviceVersionID pgtype.UUID
	var serviceIPAddresses []netip.Addr
	var serviceUIDRange pgtype.Range[pgtype.Int8]
	var serviceVersion int64
	var serviceVersionActive bool
	var vclTemplate string
	var domains []cdntypes.DomainString
	var originGroups []cdntypes.OriginGroup
	var origins []cdntypes.Origin
	_, err = pgx.ForEachRow(
		rows,
		[]any{
			&orgID,
			&serviceID,
			&serviceUIDRange,
			&serviceVersionID,
			&serviceVersion,
			&serviceVersionActive,
			&vclTemplate,
			&serviceIPAddresses,
			&domains,
			&origins,
			&originGroups,
		},
		func() error {
			if _, orgExists := cnc.Orgs[orgID.String()]; !orgExists {
				cnc.Orgs[orgID.String()] = cdntypes.OrgWithServices{
					ID:       orgID,
					Services: map[string]cdntypes.ServiceWithVersions{},
				}
			}

			if _, serviceExists := cnc.Orgs[orgID.String()].Services[serviceID.String()]; !serviceExists {
				cnc.Orgs[orgID.String()].Services[serviceID.String()] = cdntypes.ServiceWithVersions{
					ID:              serviceID,
					IPAddresses:     serviceIPAddresses,
					UIDRangeFirst:   serviceUIDRange.Lower.Int64,
					UIDRangeLast:    serviceUIDRange.Upper.Int64 - 1,
					ServiceVersions: map[int64]cdntypes.ServiceVersionWithConfig{},
				}
			}

			// We only expect to see a given service version once for a given service
			if _, serviceVersionExists := cnc.Orgs[orgID.String()].Services[serviceID.String()].ServiceVersions[serviceVersion]; serviceVersionExists {
				return fmt.Errorf("%s, %s: saw service version %d a second time, this is unpexpected", orgID, serviceID, serviceVersion)
			}

			vcl, err := generateCompleteVcl(
				confTemplates,
				originGroups,
				origins,
				vclTemplate,
			)
			if err != nil {
				return fmt.Errorf("unable to generate VCL for cache node config: %w", err)
			}

			haProxyConf, err := generateCompleteHaProxyConf(confTemplates.haproxy, orgID, serviceID, serviceVersion, serviceIPAddresses, originGroups, origins)
			if err != nil {
				return fmt.Errorf("unable to generate haproxy conf for cache node config: %w", err)
			}

			tlsActive := false
			for _, origin := range origins {
				if origin.TLS {
					tlsActive = true
					break
				}
			}

			cnc.Orgs[orgID.String()].Services[serviceID.String()].ServiceVersions[serviceVersion] = cdntypes.ServiceVersionWithConfig{
				ID:            serviceVersionID,
				Version:       serviceVersion,
				Active:        serviceVersionActive,
				TLS:           tlsActive,
				Domains:       domains,
				VCL:           vcl,
				HAProxyConfig: haProxyConf,
			}

			return nil
		},
	)
	if err != nil {
		return cdntypes.CacheNodeConfig{}, fmt.Errorf("ForEachRow of cache node config failed: %w", err)
	}

	// Include what service networks have been added to the system so we
	// can create firewall rules on the cache nodes.
	cnc.IPNetworks, err = selectIPNetworks(ctx, dbc.dbPool)
	if err != nil {
		return cdntypes.CacheNodeConfig{}, fmt.Errorf("selectCacheNodeConfig: %w", err)
	}

	err = pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		cacheNodeIdent, err := newCacheNodeIdentifier(ctx, tx, cacheNodeNameOrID)
		if err != nil {
			if errors.Is(err, errBadIdentifier) {
				return cdnerrors.ErrUnableToParseNameOrID
			}
			return fmt.Errorf("selectCacheNodeConfig: unable to look up cache node identifier: %w", err)
		}

		cnc.L4LBNodes, err = selectL4LBMembersForCacheNode(ctx, tx, cacheNodeIdent.id)
		if err != nil {
			return fmt.Errorf("selectCacheNodeConfig: unable to get L4LB members of same node group: %w", err)
		}

		cnc.CacheNode, err = selectCacheNodeTx(ctx, tx, cacheNodeIdent.id)
		if err != nil {
			return fmt.Errorf("selectCacheNodeConfig: unable to get cache node: %w", err)
		}

		return nil
	})
	if err != nil {
		return cdntypes.CacheNodeConfig{}, fmt.Errorf("selectCacheNodeConfig: transaction failed %w", err)
	}

	return cnc, nil
}

func selectIPNetworks(ctx context.Context, dbPool *pgxpool.Pool) ([]netip.Prefix, error) {
	rows, err := dbPool.Query(
		ctx,
		`SELECT network FROM ip_networks ORDER BY network`,
	)
	if err != nil {
		return nil, fmt.Errorf("selectIPNetworks: unable to query for networks: %w", err)
	}

	ipNetworks, err := pgx.CollectRows(rows, pgx.RowTo[netip.Prefix])
	if err != nil {
		return nil, fmt.Errorf("selectIPNetworks: pgx.CollectRows of IP networks failed: %w", err)
	}

	return ipNetworks, nil
}

// selectL4LBMembersForCacheNode uses INNER JOIN: intentionally excludes nodes without addresses — only addressable nodes can appear in configs.
func selectL4LBMembersForCacheNode(ctx context.Context, tx pgx.Tx, cacheNodeID pgtype.UUID) ([]cdntypes.L4LBNode, error) {
	rows, err := tx.Query(
		ctx,
		`SELECT
			l4lb_nodes.id,
			l4lb_nodes.name,
			l4lb_nodes.description,
			l4lb_nodes.maintenance,
			agg_addresses.addresses
		FROM l4lb_nodes
		JOIN node_groups ON node_groups.id = l4lb_nodes.node_group_id
		JOIN (
			SELECT node_id, array_agg(address ORDER BY address) as addresses
			FROM l4lb_node_addresses
			GROUP BY node_id
		) AS agg_addresses ON agg_addresses.node_id = l4lb_nodes.id
		WHERE node_groups.id = (SELECT node_group_id FROM cache_nodes WHERE id = $1)
		ORDER BY l4lb_nodes.name
		`,
		cacheNodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("selectL4LBMembersForCacheNode: unable to select l4lb nodes for cache node '%s': %w", cacheNodeID, err)
	}

	l4lbNodes, err := pgx.CollectRows(rows, pgx.RowToStructByName[cdntypes.L4LBNode])
	if err != nil {
		return nil, fmt.Errorf("selectL4LBMembersForCacheNode unable to collect l4lb node groups: %w", err)
	}

	return l4lbNodes, nil
}

// selectCacheMembersForL4LBNode uses INNER JOIN: intentionally excludes nodes without addresses — only addressable nodes can appear in configs.
func selectCacheMembersForL4LBNode(ctx context.Context, tx pgx.Tx, l4lbNodeID pgtype.UUID) ([]cdntypes.CacheNode, error) {
	rows, err := tx.Query(
		ctx,
		`SELECT
				cache_nodes.id,
				cache_nodes.name,
				cache_nodes.description,
				cache_nodes.maintenance,
				agg_addresses.addresses
			FROM cache_nodes
			JOIN node_groups ON node_groups.id = cache_nodes.node_group_id
			JOIN (
				SELECT node_id, array_agg(address ORDER BY address) as addresses
				FROM cache_node_addresses
				GROUP BY node_id
			) AS agg_addresses ON agg_addresses.node_id = cache_nodes.id
			WHERE node_groups.id = (SELECT node_group_id FROM l4lb_nodes WHERE id = $1)
			ORDER BY cache_nodes.name
			`,
		l4lbNodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("selectCacheMembersForL4LBNode: unable to select cache nodes for l4lb node '%s': %w", l4lbNodeID, err)
	}

	cacheNodes, err := pgx.CollectRows(rows, pgx.RowToStructByName[cdntypes.CacheNode])
	if err != nil {
		return nil, fmt.Errorf("selectCacheMembersForL4LBNode: unable to collect cache node groups: %w", err)
	}

	return cacheNodes, nil
}

// selectL4LBNodeTx uses INNER JOIN: intentionally excludes nodes without addresses — only addressable nodes can appear in configs.
func selectL4LBNodeTx(ctx context.Context, tx pgx.Tx, l4lbNodeID pgtype.UUID) (cdntypes.L4LBNode, error) {
	rows, err := tx.Query(
		ctx,
		`SELECT
			l4lb_nodes.id,
			l4lb_nodes.name,
			l4lb_nodes.description,
			l4lb_nodes.maintenance,
			agg_addresses.addresses
		FROM l4lb_nodes
		JOIN (
			SELECT node_id, array_agg(address ORDER BY address) as addresses
			FROM l4lb_node_addresses
			GROUP BY node_id
		) AS agg_addresses ON agg_addresses.node_id = l4lb_nodes.id
		WHERE id = $1`,
		l4lbNodeID,
	)
	if err != nil {
		return cdntypes.L4LBNode{}, fmt.Errorf("selectL4LBNode: unable to select l4lb node for id '%s': %w", l4lbNodeID, err)
	}

	l4lbNode, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[cdntypes.L4LBNode])
	if err != nil {
		return cdntypes.L4LBNode{}, fmt.Errorf("selectL4LBNode: unable to collect l4lb node for id '%s': %w", l4lbNodeID, err)
	}

	return l4lbNode, nil
}

type serviceIPInfo struct {
	ServiceID          pgtype.UUID
	ServiceIPAddresses []netip.Addr
	OriginTLSStatus    []bool
}

func selectL4LBNodeConfig(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, l4lbNodeNameOrID string) (cdntypes.L4LBNodeConfig, error) {
	if !ad.Superuser && ad.RoleName != nodeRole {
		return cdntypes.L4LBNodeConfig{}, cdnerrors.ErrForbidden
	}

	serviceIPInfos := []serviceIPInfo{}

	l4lbNode := cdntypes.L4LBNode{}
	cacheNodes := []cdntypes.CacheNode{}

	err := pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		l4lbNodeIdent, err := newL4LBNodeIdentifier(ctx, tx, l4lbNodeNameOrID)
		if err != nil {
			if errors.Is(err, errBadIdentifier) {
				return cdnerrors.ErrUnableToParseNameOrID
			}
			return fmt.Errorf("selectL4LBNodeConfig: unable to look up l4lb node identifier: %w", err)
		}

		cacheNodes, err = selectCacheMembersForL4LBNode(ctx, tx, l4lbNodeIdent.id)
		if err != nil {
			return fmt.Errorf("unable to select cache node information: %w", err)
		}

		l4lbNode, err = selectL4LBNodeTx(ctx, tx, l4lbNodeIdent.id)
		if err != nil {
			return fmt.Errorf("unable to select l4lb node: %w", err)
		}

		// Collect IP addresses, TLS status and Service ID of every active service version
		rows, err := tx.Query(
			ctx,
			`SELECT
			service_versions.service_id,
			( SELECT
				array_agg(address)
				FROM service_ip_addresses
				WHERE service_ip_addresses.service_id = service_versions.service_id
			) AS service_ip_addresses,
			( SELECT
				array_agg(tls)
				FROM service_origins
				WHERE service_origins.service_version_id = service_versions.id
			) AS origin_tls_status
			FROM service_versions
			JOIN services ON services.id = service_versions.service_id
			WHERE service_versions.active=true
			AND services.time_disabled IS NULL
			ORDER BY service_versions.service_id
	`,
		)
		if err != nil {
			return fmt.Errorf("selectL4LBNodeConfig: unable to select active service IP info: %w", err)
		}

		serviceIPInfos, err = pgx.CollectRows(rows, pgx.RowToStructByName[serviceIPInfo])
		if err != nil {
			return fmt.Errorf("unable to collect service IP info rows: %w", err)
		}

		return nil
	})
	if err != nil {
		return cdntypes.L4LBNodeConfig{}, fmt.Errorf("l4lb node config transaction failed: %w", err)
	}

	lnc := cdntypes.L4LBNodeConfig{
		L4LBNode:   l4lbNode,
		CacheNodes: cacheNodes,
	}

	// Include what service networks have been added to the system so we
	// can create bird export filters on the l4lb nodes.
	lnc.IPNetworks, err = selectIPNetworks(ctx, dbc.dbPool)
	if err != nil {
		return cdntypes.L4LBNodeConfig{}, fmt.Errorf("selectL4LBNodeConfig: %w", err)
	}

	for _, sii := range serviceIPInfos {
		if len(sii.OriginTLSStatus) < 1 {
			return cdntypes.L4LBNodeConfig{}, fmt.Errorf("we expect at least one origin in the set, this is odd, serviceID: %s", sii.ServiceID)
		}

		sConn := cdntypes.ServiceConnectivity{
			ServiceID:          sii.ServiceID,
			ServiceIPAddresses: sii.ServiceIPAddresses,
		}

		// Loop over the collected TLS status of each origin to figure
		// out if either HTTP, HTTPS or both is expected. This will
		// decide if we open up port 443/80 on the l4lb
		for _, originHasTLS := range sii.OriginTLSStatus {
			if originHasTLS {
				sConn.HTTPS = true
			} else {
				sConn.HTTP = true
			}

			if sConn.HTTPS && sConn.HTTP {
				// We have found both, no need to inspect
				// additional origins
				break
			}
		}

		lnc.Services = append(lnc.Services, sConn)
	}

	return lnc, nil
}

// selectServiceVersions returns a service's versions along with the service
// identifier it resolved to get them. Callers that go on to build URLs or
// act on the service must use that identifier rather than resolving the name
// a second time: the FOR SHARE lock taken here is released when this
// transaction commits, so a second lookup can land on a different service
// that has since taken the name. The returned slice may be empty, but the
// identifier is always valid when err is nil. The returned int64 is the
// service's version quota, read in the same transaction as the versions so
// the usage shown against it is consistent.
func selectServiceVersions(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, serviceNameOrID string, orgNameOrID string) ([]cdntypes.ServiceVersionListItem, serviceIdentifier, int64, error) {
	var rows pgx.Rows

	var err error
	var resolvedService serviceIdentifier
	var versionQuota int64
	serviceVersions := []cdntypes.ServiceVersionListItem{}
	err = pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		// Looking up a service by ID works without supplying an org,
		// for looking up service by name an org must be included. A
		// service outside the caller's scope is indistinguishable from one
		// that does not exist.
		serviceIdent, err := resolveService(ctx, tx, ad, serviceNameOrID, orgNameOrID, lockShare)
		if err != nil {
			return err
		}

		resolvedService = serviceIdent

		err = tx.QueryRow(ctx, "SELECT version_quota FROM services WHERE id = $1", serviceIdent.id).Scan(&versionQuota)
		if err != nil {
			return fmt.Errorf("unable to query for service version quota: %w", err)
		}

		rows, err = tx.Query(
			ctx,
			`SELECT service_versions.id, service_versions.version, service_versions.active, service_versions.description, orgs.name,
				(SELECT array_agg(domains.fqdn ORDER BY domains.fqdn)
					FROM service_domains
					JOIN domains ON service_domains.domain_id = domains.id
					WHERE service_domains.service_version_id = service_versions.id AND NOT domains.verified
				) AS unusable_domains
			FROM service_versions
			JOIN services ON service_versions.service_id = services.id
			JOIN orgs ON services.org_id = orgs.id
			WHERE service_id = $1
			ORDER BY service_versions.version`,
			serviceIdent.id,
		)
		if err != nil {
			return fmt.Errorf("unable to query for service versions: %w", err)
		}

		var id pgtype.UUID
		var orgName string
		var version int64
		var active bool
		var description string
		// NULL (no unverified domains) leaves this nil, so the JSON field is omitted.
		var unusableDomains []string
		_, err = pgx.ForEachRow(rows, []any{&id, &version, &active, &description, &orgName, &unusableDomains}, func() error {
			serviceVersions = append(
				serviceVersions,
				cdntypes.ServiceVersionListItem{
					ID:              id,
					ServiceID:       serviceIdent.id,
					ServiceName:     serviceIdent.name,
					Version:         version,
					Active:          active,
					Description:     description,
					OrgID:           serviceIdent.orgID,
					OrgName:         orgName,
					UnusableDomains: unusableDomains,
				},
			)

			return nil
		})
		if err != nil {
			return fmt.Errorf("unable to ForEachRow over service versions: %w", err)
		}

		return nil
	})
	if err != nil {
		return nil, serviceIdentifier{}, 0, fmt.Errorf("selectServiceVersions: transaction failed: %w", err)
	}

	return serviceVersions, resolvedService, versionQuota, nil
}

var hostnameProfile = idna.New(
	idna.MapForLookup(),
	idna.VerifyDNSLength(true),
	idna.BidiRule(),
)

// canonicalizeDomain validates a DNS name and returns it in lowercase
// punycode ASCII form. Besides being syntactically valid the name must have at
// least one label above a suffix listed in the public suffix list (PSL), so
// arbitrary DNS-looking strings (foo.notatld, foo.internal, localhost,
// intranet) and bare suffixes (se, co.uk, github.io) are refused. The name does
// not have to be a registrable domain (eTLD+1): stuff.example.se and
// srv-www1.example.se are expected input, both for domains and origin hosts.
//
// Both PSL sections count. The private section lists zones that hand
// subdomains to independent parties (github.io, cloudfront.net), and a name
// below one of those is still a plausible name for us. The only practical
// effect of including the section is that the bare private suffix itself is
// refused.
//
// This is also used when looking up existing domains by name, so a stored
// domain that fails the rule can only be addressed by its UUID. That is
// accepted rather than keeping a second, more lenient, path for old rows.
//
// The PSL is a snapshot embedded in golang.org/x/net at build time, so a
// newly delegated TLD is rejected until that dependency is updated.
func canonicalizeDomain(domain string) (string, error) {
	// Make sure we have a valid domain name and in
	// the case of an IDN domain update it to the
	// equivalent punycode ASCII format.
	var err error

	// Cleanup a trailing "." in domain FQDN
	domain = strings.TrimSuffix(domain, ".")

	domain, err = hostnameProfile.ToASCII(domain)
	if err != nil {
		return "", fmt.Errorf("canonicalizeDomain: unable to do IDN domain parsing: %w", err)
	}

	// Verify we have not been passed some strange domain name like
	// "127.0.0.1." which would pass ToASCII() without issue after the dot
	// has been stripped above.
	_, err = netip.ParseAddr(domain)
	if err == nil {
		return "", fmt.Errorf("canonicalizeDomain: domain looks like an IP address")
	}

	// PublicSuffix never fails: for a name whose last label is not in the
	// PSL it returns that label as the suffix with icann=false (the PSL
	// default "*" rule). icann=false is also what private section entries
	// return, so tell them apart the way the publicsuffix documentation
	// does: only ICANN managed suffixes can have a single label, privately
	// managed ones must have several. A single-label suffix that is not
	// ICANN managed is therefore an unlisted name.
	suffix, icann := publicsuffix.PublicSuffix(domain)
	if !icann && strings.IndexByte(suffix, '.') < 0 {
		return "", fmt.Errorf("canonicalizeDomain: %q has suffix %q which is not in the public suffix list", domain, suffix)
	}

	// A name that is itself a public suffix has no label above it. The name
	// has already been validated above, so that is the only way
	// EffectiveTLDPlusOne can fail here.
	_, err = publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		return "", fmt.Errorf("canonicalizeDomain: %q is itself a public suffix: %w", domain, err)
	}

	return domain, nil
}

func canonicalizeOriginHost(host string) (string, error) {
	a, err := netip.ParseAddr(host)
	if err != nil {
		// This is not a valid IPv4 or IPv6 address,
		// validate as a DNS hostname and if successful overwrite
		// the value with the resulting punycode ASCII so we
		// store the plain ASCII string instead of whatever
		// international unicode characters might have been
		// inputted by the user. It is the punycode ASCII
		// version we want to use internally in configuration
		// etc anyway.
		a, err := canonicalizeDomain(host)
		if err != nil {
			return "", fmt.Errorf("canonicalizeOriginHost: origin host is neither an IPv4 address nor an IPv6 address nor a valid DNS hostname")
		}
		// This is valid domain name, make sure we store the plain punycode format.
		return a, nil
	}

	// This is valid IP address, verify it has no unexpected content.
	// Convert potentially IPv4-mapped IPv6 addresses (e.g.
	// ::ffff:127.0.0.1) to real IPv4 addresses so it is less ambiguous
	// what we are dealing with.
	a = a.Unmap()

	// Keep in mind that these checks only helps people trying to
	// input literal IP addresses as origins. There is nothing stopping
	// someone from instead adding a DNS hostname that resolves to any of
	// these addresses. These checks needs to be combined with network
	// filtering on cache nodes to actually stop traffic from being able to
	// reach local services.
	if err := addressIsValid(a); err != nil {
		return "", fmt.Errorf("canonicalizeOriginHost: %w", err)
	}

	return a.String(), nil
}

// Some special networks not matchable via existing netip functions like
// IsMulticast or IsPrivate. We specifically skip adding test and documentation
// prefixes here since those are usable for tests of the system etc. The main
// goal is not be able to add addresses pointing to networks that might be
// internally routable. If modifying this list make sure to also update
// related places:
// * firewall skuid-based rule generation in sunet-cdn-agent
// * unbound private-address configuration in cdn-ops puppet cache class.
var specialIPPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT, RFC 6598
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.88.99.0/24"),  // 6to4 relay anycast
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking, RFC 2544
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use translation
	netip.MustParsePrefix("100::/64"),        // discard-only
	netip.MustParsePrefix("5f00::/16"),       // SRv6, RFC 9602
	netip.MustParsePrefix("fec0::/10"),       // deprecated site-local
	netip.MustParsePrefix("2001:2::/48"),     // benchmarking, RFC 5180
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known prefix, RFC 6052
	netip.MustParsePrefix("2001::/32"),       // Teredo
	netip.MustParsePrefix("2002::/16"),       // 6to4
	netip.MustParsePrefix("::/96"),           // deprecated IPv4-compatible IPv6 address, RFC 4291
	netip.MustParsePrefix("::ffff:0:0:0/96"), // IPv4-translated, RFC 2765
}

// addressIsValid is supposed to control what origin hosts are allowed to be
// configured. If modifying this function make sure to also take a look at
// nftables rules generated by sunet-cdn-agent which filters out these networks
// as well (to handle the case where an origin references a DNS name
// instead of a literal IP address where we do not know what the name resolves
// to over time).
func addressIsValid(a netip.Addr) error {
	if !a.IsValid() {
		return fmt.Errorf("addressIsValid: origin host must be an initialized address")
	}

	// Make sure a is unmapped
	a = a.Unmap()

	// IPv6 addresses with zone indexes (e.g. the string after the percent
	// sign in "fe80::1ff:fe23:4567:890a%eth2") are not allowed since it is
	// not usable on global scoped addresses anyway and could be an
	// opportunity for injecting weirdness in config file generation.
	if a.Zone() != "" {
		return fmt.Errorf("addressIsValid: origin host must not include an IPv6 zone")
	}

	if a.IsLoopback() {
		// There is probably no good reason for being able to
		// target the cache nodes themselves locally.
		return fmt.Errorf("addressIsValid: origin host must not be a loopback address")
	}
	if a.IsPrivate() {
		// Since cache nodes can sit in different datacenters
		// the routing for e.g. "10.0.0.1" can lead to
		// different hosts for different cache nodes so let's not
		// even try to support it.
		return fmt.Errorf("addressIsValid: origin host must not be a private address")
	}
	if a.IsUnspecified() {
		return fmt.Errorf("addressIsValid: origin host must not be an unspecified address")
	}
	if a.IsInterfaceLocalMulticast() {
		return fmt.Errorf("addressIsValid: origin host must not be an interface-local multicast address")
	}
	if a.IsLinkLocalMulticast() {
		return fmt.Errorf("addressIsValid: origin host must not be a link local multicast address")
	}
	if a.IsLinkLocalUnicast() {
		return fmt.Errorf("addressIsValid: origin host must not be a link local unicast address")
	}
	if a.IsMulticast() {
		return fmt.Errorf("addressIsValid: origin host must not be a multicast address")
	}
	if !a.IsGlobalUnicast() {
		return fmt.Errorf("addressIsValid: origin host must be a global unicast address")
	}

	for _, specialPrefix := range specialIPPrefixes {
		if specialPrefix.Contains(a) {
			return fmt.Errorf("addressIsValid: origin host belongs to a special prefix: %s", specialPrefix)
		}
	}

	return nil
}

func validateInputOrigins(origins []cdntypes.InputOrigin) error {
	// Verify the origin host is either an IPv4 or IPv6 address or a valid
	// DNS hostname, overwriting the origins host content if the hostname
	// needs to be converted to punycode.
	var err error
	for i := range origins {
		origins[i].Host, err = canonicalizeOriginHost(origins[i].Host)
		if err != nil {
			return fmt.Errorf("validateInputOrigins: origin %d: %w", i, err)
		}
	}

	return nil
}

// validateOriginGroupInput rejects duplicate group names (across the
// conditional groups and the default group) and duplicate conditions
// (across the conditional groups) before any VCL is generated or rows are
// inserted. Duplicate names would otherwise surface as a vinyl
// duplicate-backend compiler error (the DB UNIQUE(service_version_id,
// name) constraint is the backstop); duplicate conditions would compile
// fine but leave the later group as a dead branch the ordered
// if/elseif chain can never reach — almost certainly a copy-paste
// mistake. Logically equivalent but textually different conditions are out of
// scope.
func validateOriginGroupInput(defaultOriginGroup *cdntypes.InputDefaultOriginGroup, conditionalGroups []cdntypes.InputConditionalOriginGroup) error {
	if defaultOriginGroup == nil {
		panic("validateOriginGroupInput: defaultOriginGroup must not be nil")
	}

	err := validateInputOrigins(defaultOriginGroup.Origins)
	if err != nil {
		return cdnerrors.NewValidationError(fmt.Sprintf("default origin group has invalid origin: %s", err))
	}

	seenNames := map[string]struct{}{cdntypes.DefaultOriginGroupName: {}}
	seenConditions := map[string]string{}
	for i, group := range conditionalGroups {
		if _, ok := seenNames[group.Name]; ok {
			return cdnerrors.NewValidationError(fmt.Sprintf("duplicate origin group name: %s", group.Name))
		}
		seenNames[group.Name] = struct{}{}

		if firstName, ok := seenConditions[group.Condition]; ok {
			return cdnerrors.NewValidationError(fmt.Sprintf("origin groups %s and %s have identical conditions, the later group would never be selected", firstName, group.Name))
		}
		seenConditions[group.Condition] = group.Name

		err := validateInputOrigins(conditionalGroups[i].Origins)
		if err != nil {
			return cdnerrors.NewValidationError(fmt.Sprintf("origin group %s has invalid origin: %s", conditionalGroups[i].Name, err))
		}
	}

	return nil
}

// ephemeralOriginGroupConfig converts version input to the
// OriginGroup/Origin shape consumed by config generation, so candidate VCL
// can be compiled BEFORE anything is inserted. The result is throwaway:
// the group IDs are synthetic (index-based) and exist only to link origins
// to groups consistently within the generated config. Nothing returned
// here is ever persisted — the insert path works from the input types and
// the database assigns the real UUIDs.
func ephemeralOriginGroupConfig(conditionalGroups []cdntypes.InputConditionalOriginGroup, defaultGroup cdntypes.InputDefaultOriginGroup) ([]cdntypes.OriginGroup, []cdntypes.Origin) {
	// syntheticID returns, on each call, the next value of a full-width
	// counter encoded into the last eight bytes of an otherwise all-zero
	// UUID: 00000000-0000-0000-0000-000000000000, ...-000000000001, and
	// so on (rendered in hex; UUIDs are big-endian by definition, so the
	// string form reads naturally). A uint64 counter cannot wrap for any
	// realistic group count, so no truncating conversion is needed. Valid
	// is set so that the first ID differs from the zero pgtype.UUID{},
	// which the codebase treats as a matches-nothing sentinel.
	var idCounter uint64
	syntheticID := func() pgtype.UUID {
		var id pgtype.UUID
		binary.BigEndian.PutUint64(id.Bytes[8:16], idCounter)
		idCounter++
		id.Valid = true
		return id
	}

	originGroups := []cdntypes.OriginGroup{}
	origins := []cdntypes.Origin{}

	appendGroup := func(n int, name string, condition *string, isDefault bool, groupOrigins []cdntypes.InputOrigin) {
		id := syntheticID()
		originGroups = append(originGroups, cdntypes.OriginGroup{
			ID:           id,
			DefaultGroup: isDefault,
			Name:         name,
			Condition:    condition,
			Position:     int64(n),
		})
		for _, o := range groupOrigins {
			origins = append(origins, cdntypes.Origin{
				OriginGroupID: id,
				Host:          o.Host,
				Port:          o.Port,
				TLS:           o.TLS,
				VerifyTLS:     o.VerifyTLS,
			})
		}
	}

	for i, group := range conditionalGroups {
		condition := group.Condition
		appendGroup(i, group.Name, &condition, false, group.Origins)
	}
	appendGroup(len(conditionalGroups), cdntypes.DefaultOriginGroupName, nil, true, defaultGroup.Origins)

	return originGroups, origins
}

func getServiceVersionConfig(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, orgNameOrID string, serviceNameOrID string, version int64) (cdntypes.ServiceVersionConfig, error) {
	var svc cdntypes.ServiceVersionConfig
	err := pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		serviceIdent, err := resolveService(ctx, tx, ad, serviceNameOrID, orgNameOrID, lockShare)
		if err != nil {
			return err
		}

		// The version is looked up only after the service has been
		// resolved within the caller's scope, so a missing version never
		// tells the caller anything about services they cannot see.
		// Usage of JOIN with subqueries based on
		// https://stackoverflow.com/questions/27622398/multiple-array-agg-calls-in-a-single-query
		rows, err := tx.Query(
			ctx,
			`SELECT
			orgs.id AS org_id,
			orgs.name AS org_name,
			services.id AS service_id,
			services.name AS service_name,
			service_versions.id,
			service_versions.version,
			service_versions.active,
			service_versions.description,
			service_vcls.vcl_template,
			(SELECT
				array_agg(address ORDER BY address)
				FROM service_ip_addresses
				WHERE service_id = services.id
			) AS service_ip_addresses,
			-- All the version's domains, not only verified ones, so the
			-- version page can show which ones block activation.
			(SELECT
				array_agg(domains.fqdn ORDER BY domains.fqdn)
				FROM domains
				JOIN service_domains ON service_domains.domain_id = domains.id
				WHERE service_version_id = service_versions.id
			) AS domains,
			(SELECT
				array_agg(domains.fqdn ORDER BY domains.fqdn)
				FROM domains
				JOIN service_domains ON service_domains.domain_id = domains.id
				WHERE NOT domains.verified AND service_version_id = service_versions.id
			) AS unusable_domains,
			(SELECT
				array_agg((origin_group_id, host, port, tls, verify_tls) ORDER BY host, port)
				FROM service_origins
				WHERE service_version_id = service_versions.id
			) AS origins,
			(SELECT
				array_agg((id, default_group, name, condition, position) ORDER BY position)
				FROM service_origin_groups
				WHERE service_version_id = service_versions.id
			) AS origin_groups
		FROM
			orgs
			JOIN services ON orgs.id = services.org_id
			JOIN service_versions ON services.id = service_versions.service_id
			JOIN service_vcls ON service_versions.id = service_vcls.service_version_id
		WHERE services.id=$1 AND service_versions.version=$2`,
			serviceIdent.id,
			version,
		)
		if err != nil {
			return fmt.Errorf("unable to query for service version config: %w", err)
		}

		svc, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[cdntypes.ServiceVersionConfig])
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return cdnerrors.ErrNotFound
			}
			return fmt.Errorf("unable to collect service version config into struct: %w", err)
		}

		return nil
	})
	if err != nil {
		return cdntypes.ServiceVersionConfig{}, fmt.Errorf("getServiceVersionConfig transaction failed: %w", err)
	}

	return svc, nil
}

type serviceVersionInsertResult struct {
	versionID     pgtype.UUID
	version       int64
	active        bool
	description   string
	domainIDs     []pgtype.UUID
	originIDs     []pgtype.UUID
	deactivatedID *pgtype.UUID
	vclID         pgtype.UUID
	// existing is set when the submitted content matched an existing
	// version, which is what the other fields then describe. Only
	// versionID, version, active and description are filled in for it.
	existing bool
}

func deactivatePreviousServiceVersionTx(ctx context.Context, tx pgx.Tx, serviceIdent serviceIdentifier) (*pgtype.UUID, error) {
	var deactivatedServiceVersionID *pgtype.UUID

	// Start with finding out if there even is any active version at all,
	// if not there is nothing more to do.
	var found bool
	err := tx.QueryRow(
		ctx,
		"SELECT TRUE FROM service_versions WHERE service_id=$1 AND active=true FOR UPDATE",
		serviceIdent.id,
	).Scan(&found)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}

	err = tx.QueryRow(
		ctx,
		"UPDATE service_versions SET active=false WHERE service_id=$1 AND active=true returning id",
		serviceIdent.id,
	).Scan(&deactivatedServiceVersionID)
	if err != nil {
		return nil, fmt.Errorf("unable to UPDATE active status for previous service version: %w", err)
	}

	return deactivatedServiceVersionID, nil
}

// serviceVersionForeignKeys lists migrations.ServiceVersionForeignKeys for
// SET CONSTRAINTS, which insertServiceVersionTx uses to insert a version's
// rows before its service_versions row.
var serviceVersionForeignKeys = strings.Join(migrations.ServiceVersionForeignKeys, ", ")

// errIdenticalServiceVersion rolls back the savepoint in
// insertServiceVersionTx when the submitted content matches an existing
// version. It never leaves insertServiceVersionTx.
var errIdenticalServiceVersion = errors.New("service version content matches an existing version")

// countServiceVersionsTx returns how many versions a service has.
func countServiceVersionsTx(ctx context.Context, tx pgx.Tx, serviceID pgtype.UUID) (int64, error) {
	var count int64
	err := tx.QueryRow(ctx, "SELECT count(*) FROM service_versions WHERE service_id = $1", serviceID).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("unable to count service versions: %w", err)
	}
	return count, nil
}

// insertServiceVersionTx creates a service version, unless its content is
// identical to an existing version of the service (see migration 00021 for
// what counts as content). In that case nothing is inserted, the existing
// version is returned with existing set, and it is activated if active is
// requested. A matching version is never deactivated.
//
// The caller must hold the services row FOR UPDATE. That serializes every
// version insert for the service, so the lookup of a matching version below
// cannot race with another insert of the same content.
func insertServiceVersionTx(ctx context.Context, tx pgx.Tx, orgIdent orgIdentifier, serviceIdent serviceIdentifier, domains []cdntypes.DomainString, conditionalGroups []cdntypes.InputConditionalOriginGroup, defaultGroup cdntypes.InputDefaultOriginGroup, active bool, vclTemplate string, description string) (serviceVersionInsertResult, error) {
	// The content hash is computed by the database from the version's
	// rows, so the rows are inserted before the service_versions row they
	// point to, which carries the hash. The foreign keys are deferred for
	// that and set back to immediate below, which checks them right away
	// rather than at commit.
	_, err := tx.Exec(ctx, "SET CONSTRAINTS "+serviceVersionForeignKeys+" DEFERRED")
	if err != nil {
		return serviceVersionInsertResult{}, fmt.Errorf("unable to defer service version foreign keys: %w", err)
	}

	var res serviceVersionInsertResult
	var existing serviceVersionInsertResult

	// Everything is written in a savepoint, so content matching an
	// existing version is undone completely, the version_counter bump
	// included: a duplicate does not use up a version number. Because
	// BeginFunc is given tx, an open transaction, rather than the pool, it
	// starts a SAVEPOINT instead of a new transaction: returning an error
	// rolls back to the savepoint, and the outer transaction carries on
	// with the service row still locked.
	err = pgx.BeginFunc(ctx, tx, func(sp pgx.Tx) error {
		var err error
		res, err = insertServiceVersionRowsTx(ctx, sp, orgIdent, serviceIdent, domains, conditionalGroups, defaultGroup, active, vclTemplate, description)
		if err != nil {
			return err
		}

		var contentHash []byte
		err = sp.QueryRow(ctx, "SELECT service_version_content_hash($1)", res.versionID).Scan(&contentHash)
		if err != nil {
			return fmt.Errorf("unable to hash service version content: %w", err)
		}

		err = sp.QueryRow(
			ctx,
			"SELECT id, version, active, description FROM service_versions WHERE service_id=$1 AND content_hash=$2",
			serviceIdent.id,
			contentHash,
		).Scan(&existing.versionID, &existing.version, &existing.active, &existing.description)
		switch {
		case err == nil:
			return errIdenticalServiceVersion
		case !errors.Is(err, pgx.ErrNoRows):
			return fmt.Errorf("unable to look up service version by content: %w", err)
		}

		// The quota is checked here, after the dedup lookup, because a
		// duplicate creates no row and so must still succeed when the
		// service is full. Returning the error from the savepoint rolls
		// back the version_counter bump, so a refused attempt does not
		// use up a version number. The caller holds the services row
		// FOR UPDATE, which serializes this count with other inserts
		// and with setServiceVersionQuota. It counts rows rather than
		// reading version_counter because the row count is what the
		// quota bounds.
		var quota int64
		err = sp.QueryRow(ctx, "SELECT version_quota FROM services WHERE id = $1", serviceIdent.id).Scan(&quota)
		if err != nil {
			return fmt.Errorf("unable to read service version quota: %w", err)
		}
		count, err := countServiceVersionsTx(ctx, sp, serviceIdent.id)
		if err != nil {
			return err
		}
		if count >= quota {
			return &cdnerrors.QuotaError{Quota: cdnerrors.ServiceVersionQuota, Used: count, Limit: quota}
		}

		if active {
			res.deactivatedID, err = deactivatePreviousServiceVersionTx(ctx, sp, serviceIdent)
			if err != nil {
				return err
			}
		}

		_, err = sp.Exec(
			ctx,
			"INSERT INTO service_versions (id, service_id, version, active, description, content_hash) VALUES ($1, $2, $3, $4, $5, $6)",
			res.versionID,
			serviceIdent.id,
			res.version,
			active,
			description,
			contentHash,
		)
		if err != nil {
			return fmt.Errorf("unable to INSERT service version: %w", err)
		}

		return nil
	})
	identical := errors.Is(err, errIdenticalServiceVersion)
	if err != nil && !identical {
		return serviceVersionInsertResult{}, err
	}

	_, err = tx.Exec(ctx, "SET CONSTRAINTS "+serviceVersionForeignKeys+" IMMEDIATE")
	if err != nil {
		return serviceVersionInsertResult{}, fmt.Errorf("unable to check service version foreign keys: %w", err)
	}

	if !identical {
		return res, nil
	}

	existing.existing = true
	if active && !existing.active {
		// Through activateServiceVersionTx rather than flipping the flag:
		// an existing version gets the same domain checks as any other
		// activation.
		_, err = activateServiceVersionTx(ctx, tx, serviceIdent, existing.version)
		if err != nil {
			return serviceVersionInsertResult{}, err
		}
		existing.active = true
	}

	return existing, nil
}

// insertServiceVersionRowsTx bumps the service's version counter and inserts
// the domain, origin group, origin and VCL rows of a new version, all pointing
// at a new version id. It does not insert the service_versions row itself,
// see insertServiceVersionTx.
func insertServiceVersionRowsTx(ctx context.Context, tx pgx.Tx, orgIdent orgIdentifier, serviceIdent serviceIdentifier, domains []cdntypes.DomainString, conditionalGroups []cdntypes.InputConditionalOriginGroup, defaultGroup cdntypes.InputDefaultOriginGroup, active bool, vclTemplate string, description string) (serviceVersionInsertResult, error) {
	// The id is generated here rather than by the column default, since
	// the rows below point to it before the service_versions row exists.
	// NewV4 matches the gen_random_uuid() the other tables default to.
	serviceVersionID := pgtype.UUID{Bytes: uuid.NewV4(), Valid: true}
	var versionCounter int64

	err := tx.QueryRow(
		ctx,
		"UPDATE services SET version_counter=version_counter+1 WHERE id=$1 RETURNING version_counter",
		serviceIdent.id,
	).Scan(&versionCounter)
	if err != nil {
		return serviceVersionInsertResult{}, fmt.Errorf("unable to UPDATE version_counter for service version: %w", err)
	}

	var serviceDomainIDs []pgtype.UUID
	for _, domain := range domains {
		// Map domain name to correct ID.
		//
		// FOR SHARE makes a concurrent retireDomain, which holds
		// FOR UPDATE on the domain, finish first. The row is then
		// evaluated again as retired and no longer matches
		// verified=true, so the version is refused with
		// ErrUnknownDomain instead of being bound to a retired domain.
		// A retire that starts after this waits for the version to be
		// committed and then finds it if it is active. The lock also
		// stands in for the activation check: only verified domains
		// get here, so a version inserted as active needs no
		// unverifiedVersionDomainsTx.
		var domainID pgtype.UUID
		err = tx.QueryRow(
			ctx,
			"SELECT id FROM domains WHERE fqdn=$1 AND org_id=$2 AND verified=$3 FOR SHARE",
			domain,
			orgIdent.id,
			true,
		).Scan(&domainID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return serviceVersionInsertResult{}, &cdnerrors.UnknownDomainError{Domain: string(domain)}
			}
			return serviceVersionInsertResult{}, fmt.Errorf("mapping domain name to existing domain failed: %w", err)
		}

		var serviceDomainID pgtype.UUID
		err = tx.QueryRow(
			ctx,
			"INSERT INTO service_domains (service_version_id, domain_id) VALUES ($1, $2) RETURNING id",
			serviceVersionID,
			domainID,
		).Scan(&serviceDomainID)
		if err != nil {
			return serviceVersionInsertResult{}, fmt.Errorf("unable to INSERT service domain: %w", err)
		}
		serviceDomainIDs = append(serviceDomainIDs, serviceDomainID)
	}

	var serviceOriginIDs []pgtype.UUID

	insertGroup := func(name string, condition *string, isDefault bool, position int64, groupOrigins []cdntypes.InputOrigin) error {
		var originGroupID pgtype.UUID
		err := tx.QueryRow(
			ctx,
			"INSERT INTO service_origin_groups (service_version_id, default_group, name, condition, position) VALUES ($1, $2, $3, $4, $5) RETURNING id",
			serviceVersionID,
			isDefault,
			name,
			condition,
			position,
		).Scan(&originGroupID)
		if err != nil {
			return fmt.Errorf("unable to INSERT service origin group %s: %w", name, err)
		}
		for _, origin := range groupOrigins {
			var serviceOriginID pgtype.UUID
			err = tx.QueryRow(
				ctx,
				"INSERT INTO service_origins (service_version_id, origin_group_id, host, port, tls, verify_tls) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
				serviceVersionID,
				originGroupID,
				origin.Host,
				origin.Port,
				origin.TLS,
				origin.VerifyTLS,
			).Scan(&serviceOriginID)
			if err != nil {
				return fmt.Errorf("unable to INSERT service origin: %w", err)
			}
			serviceOriginIDs = append(serviceOriginIDs, serviceOriginID)
		}
		return nil
	}

	for i, group := range conditionalGroups {
		condition := group.Condition
		if err := insertGroup(group.Name, &condition, false, int64(i), group.Origins); err != nil {
			return serviceVersionInsertResult{}, err
		}
	}
	if err := insertGroup(cdntypes.DefaultOriginGroupName, nil, true, int64(len(conditionalGroups)), defaultGroup.Origins); err != nil {
		return serviceVersionInsertResult{}, err
	}

	var serviceVclID pgtype.UUID
	err = tx.QueryRow(
		ctx,
		`INSERT INTO service_vcls (service_version_id, vcl_template) VALUES ($1, $2) RETURNING id`,
		serviceVersionID,
		vclTemplate,
	).Scan(&serviceVclID)
	if err != nil {
		return serviceVersionInsertResult{}, fmt.Errorf("unable to INSERT service vcl: %w", err)
	}

	res := serviceVersionInsertResult{
		versionID:   serviceVersionID,
		version:     versionCounter,
		domainIDs:   serviceDomainIDs,
		originIDs:   serviceOriginIDs,
		vclID:       serviceVclID,
		active:      active,
		description: description,
	}

	return res, nil
}

func insertServiceVersion(ctx context.Context, logger *zerolog.Logger, confTemplates configTemplates, ad cdntypes.AuthData, dbc *dbConn, vclValidator *vclValidatorClient, orgNameOrID string, serviceNameOrID string, domains []cdntypes.DomainString, conditionalGroups []cdntypes.InputConditionalOriginGroup, defaultGroup cdntypes.InputDefaultOriginGroup, active bool, vclTemplate string, description string) (serviceVersionInsertResult, error) {
	// Normalize before validation so the validated template and conditions
	// are the ones that get stored. The conditional groups are copied so
	// the caller's slice is not modified.
	vclTemplate = normalizeVCLLineEndings(vclTemplate)
	conditionalGroups = slices.Clone(conditionalGroups)
	for i := range conditionalGroups {
		conditionalGroups[i].Condition = normalizeVCLLineEndings(conditionalGroups[i].Condition)
	}

	// The VCL validator is called between two transactions rather than
	// inside one. A transaction held open across that HTTP round-trip ties
	// up a pooled connection, and the services row lock taken for the
	// insert, for as long as the validator takes (up to
	// vclValidatorTimeout), so a burst of submissions could exhaust the pool
	// for every other request. Validation only reads the submitted input and
	// confTemplates, so nothing looked up here needs to survive into it.
	// The lookup transaction exists so that the scoped lookups still come
	// before any validator work: an unknown or out-of-scope service in the path
	// (404), an unknown or out-of-scope org in the body (422) and a caller with
	// no org (403) are all answered ahead of VCL errors.
	var orgIdent orgIdentifier
	var serviceIdent serviceIdentifier

	lookupCtx, lookupCancel := dbc.detachedContext(ctx)
	defer lookupCancel()

	err := pgx.BeginFunc(lookupCtx, dbc.dbPool, func(tx pgx.Tx) error {
		var err error
		orgIdent, err = resolveOrg(lookupCtx, tx, ad, orgNameOrID, lockShare)
		if err != nil {
			// The org is named by the caller in the request body rather
			// than addressed by the URL, so an org the caller may not
			// see is reported as a bad reference.
			if errors.Is(err, cdnerrors.ErrNotFound) {
				return cdnerrors.ErrReferencedOrgNotFound
			}
			return err
		}

		// The service is addressed by the URL, so one the caller may not
		// see is simply not found. The org was resolved above, so the
		// service is looked up in it by the ID rather than the name the
		// caller used.
		serviceIdent, err = resolveService(lookupCtx, tx, ad, serviceNameOrID, orgIdent.id.String(), lockShare)
		if err != nil {
			return err
		}

		return nil
	})
	if err != nil {
		return serviceVersionInsertResult{}, fmt.Errorf("service version lookup transaction failed: %w", err)
	}

	// The request context rather than a detached one: nothing has been
	// written yet, so a client that goes away should not keep a validator
	// request running on its behalf.
	err = vclValidator.validateServiceVersionConfig(
		ctx,
		confTemplates,
		cdntypes.InputServiceVersion{
			VCLTemplate:             vclTemplate,
			ConditionalOriginGroups: conditionalGroups,
			DefaultOriginGroup:      defaultGroup,
			Domains:                 domains,
		},
	)
	if err != nil {
		return serviceVersionInsertResult{}, fmt.Errorf("VCL validation failed: %w", err)
	}

	var serviceVersionResult serviceVersionInsertResult

	writeCtx, writeCancel := dbc.detachedContext(ctx)
	defer writeCancel()

	err = pgx.BeginFunc(writeCtx, dbc.dbPool, func(tx pgx.Tx) error {
		// The service may have been deleted or moved while the VCL was
		// validated. Resolving it again by the UUIDs pinned in the lookup
		// transaction, rather than by orgNameOrID and serviceNameOrID,
		// means a rename cannot point this insert at a different service.
		// The lookup is scoped to the caller like the one above, so a
		// service that moved out of the caller's reach meanwhile is not found.
		// Domains need no re-check here: insertServiceVersionTx only accepts
		// domains that are verified in this transaction.
		//
		// ForUpdate because insertServiceVersionTx bumps
		// services.version_counter. Concurrent version creations for the same
		// service validate in parallel and serialize only here. With a shared
		// lock they would deadlock on the upgrade instead (see lockUpdate).
		lockedService, err := resolveService(writeCtx, tx, ad, serviceIdent.id.String(), orgIdent.id.String(), lockUpdate)
		if err != nil {
			logger.Err(err).Msg("service changed during VCL validation")
			return err
		}

		serviceVersionResult, err = insertServiceVersionTx(writeCtx, tx, orgIdent, lockedService, domains, conditionalGroups, defaultGroup, active, vclTemplate, description)
		if err != nil {
			return fmt.Errorf("unable to INSERT service version with org ID: %w", err)
		}

		return nil
	})
	if err != nil {
		// User-supplied conditional group names can pass huma's request
		// pattern while still failing the DB's stricter valid_name/DNS
		// label CHECK constraint, and origins across different groups of
		// the same version can collide on the service_origins
		// UNIQUE(service_version_id, host, port) constraint. Map both to
		// the cdnerrors sentinels the callers (API and console handlers)
		// already switch on, instead of falling through to a generic
		// wrapped error that turns into a 500.
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
			switch pgErr.Code {
			case pgUniqueViolation:
				// Distinguish a duplicate host:port within the submitted
				// origin data (client input problem, handled as a
				// DuplicateOriginError below) from a genuine
				// already-exists-in-the-database race on
				// service_versions' UNIQUE(service_id, version).
				switch pgErr.ConstraintName {
				case "service_origins_service_version_id_host_port_key":
					return serviceVersionInsertResult{}, &cdnerrors.DuplicateOriginError{}
				case "service_domains_service_version_id_domain_id_key":
					return serviceVersionInsertResult{}, cdnerrors.ErrUnprocessable
				case "service_versions_service_id_version_key", "service_versions_active_only_1_true":
					return serviceVersionInsertResult{}, cdnerrors.ErrAlreadyExists
				case "service_versions_service_id_content_hash_key":
					// Not expected: inserts for a service are
					// serialized on its row lock and look for a
					// matching version first. Reported like the
					// other already-exists races if it happens.
					return serviceVersionInsertResult{}, cdnerrors.ErrAlreadyExists
				}
			case pgCheckViolation:
				return serviceVersionInsertResult{}, cdnerrors.ErrCheckViolation
			}
		}
		return serviceVersionInsertResult{}, fmt.Errorf("service version INSERT transaction failed: %w", err)
	}

	return serviceVersionResult, nil
}

func activateServiceVersion(ctx context.Context, ad cdntypes.AuthData, dbc *dbConn, orgNameOrID string, serviceNameOrID string, version int64) error {
	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		// Only service_versions rows are written below, so FOR SHARE
		// would avoid the lock-upgrade deadlock described at rowLock.
		// lockUpdate is used anyway to serialize activations of the
		// same service: with a shared lock two concurrent activations
		// can both find no active version, and the second then fails
		// on service_versions_active_only_1_true instead of
		// deactivating the first. A service outside the caller's scope
		// is indistinguishable from one that does not exist.
		serviceIdent, err := resolveService(dbCtx, tx, ad, serviceNameOrID, orgNameOrID, lockUpdate)
		if err != nil {
			return err
		}

		// Only reachable for a service the caller may see, so a missing
		// version (pgx.ErrNoRows below) reveals nothing about other orgs.
		_, err = activateServiceVersionTx(dbCtx, tx, serviceIdent, version)
		if err != nil {
			return fmt.Errorf("unable to activate service version with version: %w", err)
		}

		return nil
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return cdnerrors.ErrNotFound
		}
		return fmt.Errorf("service version activation transaction failed: %w", err)
	}

	return nil
}

func activateServiceVersionTx(ctx context.Context, tx pgx.Tx, serviceIdent serviceIdentifier, version int64) (pgtype.UUID, error) {
	// A missing version stays pgx.ErrNoRows in the chain, which callers
	// map to not found.
	//
	// The caller holds the service row FOR UPDATE, which serializes every
	// write to this service's versions, so this row needs no lock of its
	// own.
	var serviceVersionID pgtype.UUID
	err := tx.QueryRow(ctx, "SELECT id FROM service_versions WHERE service_id=$1 AND version=$2", serviceIdent.id, version).Scan(&serviceVersionID)
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("unable to look up service version: %w", err)
	}

	// Checked before the current version is deactivated, so a refused
	// activation leaves the service as it was.
	unverified, err := unverifiedVersionDomainsTx(ctx, tx, serviceVersionID)
	if err != nil {
		return pgtype.UUID{}, err
	}
	if len(unverified) > 0 {
		return pgtype.UUID{}, &cdnerrors.DomainsNotVerifiedError{Domains: unverified}
	}

	_, err = deactivatePreviousServiceVersionTx(ctx, tx, serviceIdent)
	if err != nil {
		return pgtype.UUID{}, err
	}

	_, err = tx.Exec(ctx, "UPDATE service_versions SET active=true WHERE id=$1", serviceVersionID)
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("unable to UPDATE service version to active: %w", err)
	}

	return serviceVersionID, nil
}

// unverifiedVersionDomainsTx returns the FQDNs of the domains of a service
// version that are not verified, sorted. A retired domain is never verified,
// so this covers retired as well as pending domains.
//
// FOR SHARE is taken on all of the version's domain rows, not only the
// unverified ones, and held until the transaction ends. Without it a retire
// still in progress would leave the domain looking verified here, and its
// own check for active versions would not see this activation either.
// retireDomain takes FOR UPDATE on the domain before that check, so with the
// lock a retire either commits first, and this query waits for it and then
// sees the domain as not verified, or it waits until this transaction has
// committed and then finds the version active.
func unverifiedVersionDomainsTx(ctx context.Context, tx pgx.Tx, serviceVersionID pgtype.UUID) ([]string, error) {
	rows, err := tx.Query(ctx, `
		SELECT domains.fqdn, domains.verified
		FROM service_domains
		JOIN domains ON domains.id = service_domains.domain_id
		WHERE service_domains.service_version_id = $1
		ORDER BY domains.fqdn
		FOR SHARE OF domains`, serviceVersionID)
	if err != nil {
		return nil, fmt.Errorf("unable to SELECT domains of service version: %w", err)
	}

	unverified := []string{}
	var fqdn string
	var verified bool
	_, err = pgx.ForEachRow(rows, []any{&fqdn, &verified}, func() error {
		if !verified {
			unverified = append(unverified, fqdn)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("unable to read domains of service version: %w", err)
	}

	return unverified, nil
}

type vclPreambleInput struct {
	VCLVersion   string
	Modules      []string
	OriginGroups []enrichedOriginGroup
}

type vclMacroInput struct {
	HTTPSEnabled   bool
	HTTPEnabled    bool
	HTTPSSelection string
	HTTPSelection  string
}

// Make it easier to generate vinyl configuration
type enrichedOriginGroup struct {
	cdntypes.OriginGroup
	HTTP  bool
	HTTPS bool
}

// buildBackendSelection renders the vcl_recv statements that pick a
// backend for one scheme ("HTTPS" or "HTTP"). No conditional groups:
// the historical plain default assignment (or nothing when the default
// group has no backend for the scheme). With conditional groups: an
// if/elseif/else chain in position order. A matched group without a
// backend for the scheme returns a synth error instead of silently
// falling through to another group's origins.
func buildBackendSelection(scheme string, conditionalGroups []enrichedOriginGroup, defaultGroup *enrichedOriginGroup) string {
	schemeLower := strings.ToLower(scheme)

	available := func(g enrichedOriginGroup) bool {
		if schemeLower == "https" {
			return g.HTTPS
		}
		return g.HTTP
	}

	action := func(g enrichedOriginGroup, indent string) string {
		if available(g) {
			return fmt.Sprintf("%sset req.backend_hint = %s_%s;\n", indent, g.Name, schemeLower)
		}
		return fmt.Sprintf("%sreturn(synth(400, \"%s request but origin group %s has no %s origin\"));\n", indent, scheme, g.Name, scheme)
	}

	if len(conditionalGroups) == 0 {
		if defaultGroup != nil && available(*defaultGroup) {
			return fmt.Sprintf("    set req.backend_hint = %s_%s;", defaultGroup.Name, schemeLower)
		}
		return ""
	}

	var b strings.Builder
	for i, g := range conditionalGroups {
		keyword := "if"
		if i > 0 {
			keyword = "} elseif"
		}
		fmt.Fprintf(&b, "    %s (%s) { # origin group \"%s\" (%d/%d)\n", keyword, *g.Condition, g.Name, i+1, len(conditionalGroups))
		b.WriteString(action(g, "      "))
	}
	if defaultGroup != nil {
		fmt.Fprintf(&b, "    } else { # default origin group \"%s\"\n", defaultGroup.Name)
		b.WriteString(action(*defaultGroup, "      "))
	} else {
		fmt.Fprintf(&b, "    } else { # default origin group has no origins\n")
		fmt.Fprintf(&b, "      return(synth(400, \"%s request but no origin group matched\"));\n", scheme)
	}
	b.WriteString("    }")
	return b.String()
}

// renderVclSnippet executes a VCL template and returns the output without
// trailing whitespace. Template files end with a newline, and conditionals
// near the end can leave further whitespace-only lines, so the raw output
// ends in an unpredictable amount of whitespace. Normalizing it here means
// the rendered content is the same no matter how the template file happens
// to end, and each place that inserts it adds exactly the line breaks it
// needs. Leading whitespace is kept since the first line is indented VCL.
// A template rendering only whitespace yields "", i.e. no content.
func renderVclSnippet(tmpl *template.Template, data any) (string, error) {
	var buf strings.Builder
	err := tmpl.Execute(&buf, data)
	if err != nil {
		return "", err
	}
	return strings.TrimRightFunc(buf.String(), unicode.IsSpace), nil
}

func generateCompleteVcl(confTemplates configTemplates, originGroups []cdntypes.OriginGroup, origins []cdntypes.Origin, vclTemplate string) (string, error) {
	if err := validateVCLMacros(vclTemplate); err != nil {
		return "", cdnerrors.NewValidationError(err.Error())
	}

	// If we blindly add all existing origin groups to the vinyl
	// configuration it will fail to load:
	// ===
	// Unused backend http_origin-group-2, defined:
	// ('/tmp/vcl-content2391245548' Line 11 Pos 9)
	// backend http_origin-group-2 {
	// --------###########################--
	//
	// Running VCC-compiler failed, exited with 2
	// VCL compilation failed
	// ===
	// ... so filter out any groups not referenced by origins
	originGroupIDs := map[pgtype.UUID][]cdntypes.Origin{}
	for _, origin := range origins {
		originGroupIDs[origin.OriginGroupID] = append(originGroupIDs[origin.OriginGroupID], origin)
	}

	// Detect what haproxy backends should be present
	haProxyHTTP := false
	haProxyHTTPS := false

	referencedOriginGroups := []enrichedOriginGroup{}
	for _, originGroup := range originGroups {
		if origins, ok := originGroupIDs[originGroup.ID]; ok {
			groupHasHTTPS := false
			groupHasHTTP := false
			for _, origin := range origins {
				if origin.TLS {
					haProxyHTTPS = true
					groupHasHTTPS = true
				} else {
					haProxyHTTP = true
					groupHasHTTP = true
				}
			}
			referencedOriginGroups = append(
				referencedOriginGroups,
				enrichedOriginGroup{
					OriginGroup: originGroup,
					HTTP:        groupHasHTTP,
					HTTPS:       groupHasHTTPS,
				},
			)
		}
	}

	// Partition the referenced groups for chain generation: conditional
	// groups (position order) and the default group. All non-default
	// groups must have a condition set, required by the database.
	conditionalGroups := []enrichedOriginGroup{}
	var defaultEnriched *enrichedOriginGroup
	for i := range referencedOriginGroups {
		g := referencedOriginGroups[i]
		switch {
		case g.DefaultGroup:
			defaultEnriched = &referencedOriginGroups[i]
		case g.Condition != nil:
			conditionalGroups = append(conditionalGroups, g)
		default:
			return "", fmt.Errorf("non-default origin group '%s' has no condition, this is unexpected", g.Name)
		}
	}
	slices.SortStableFunc(conditionalGroups, func(a, b enrichedOriginGroup) int {
		switch {
		case a.Position < b.Position:
			return -1
		case a.Position > b.Position:
			return 1
		default:
			return 0
		}
	})

	if !haProxyHTTP && !haProxyHTTPS {
		return "", fmt.Errorf("neither HTTPS or HTTP origin assigned, this is unexpected")
	}

	// Find the name of the default origin group
	defaultOriginGroup := ""
	for _, originGroup := range originGroups {
		if originGroup.DefaultGroup {
			defaultOriginGroup = originGroup.Name
		}
	}
	if defaultOriginGroup == "" {
		return "", fmt.Errorf("unable to find default origin group name, this is unexpected")
	}

	// Render preamble
	preambleInput := vclPreambleInput{
		VCLVersion: "4.1",
		Modules: []string{
			"proxy",
		},
		OriginGroups: referencedOriginGroups,
	}

	preamble, err := renderVclSnippet(confTemplates.vclPreamble, preambleInput)
	if err != nil {
		return "", fmt.Errorf("generateCompleteVcl: unable to execute preamble template: %w", err)
	}

	macroInput := vclMacroInput{
		HTTPSEnabled:   haProxyHTTPS,
		HTTPEnabled:    haProxyHTTP,
		HTTPSSelection: buildBackendSelection("HTTPS", conditionalGroups, defaultEnriched),
		HTTPSelection:  buildBackendSelection("HTTP", conditionalGroups, defaultEnriched),
	}

	// Render vcl_recv macro content
	recv, err := renderVclSnippet(confTemplates.vclMacroRecv, macroInput)
	if err != nil {
		return "", fmt.Errorf("generateCompleteVcl: unable to execute vcl_recv macro template: %w", err)
	}

	// Render vcl_deliver macro content
	deliver, err := renderVclSnippet(confTemplates.vclMacroDeliver, macroInput)
	if err != nil {
		return "", fmt.Errorf("generateCompleteVcl: unable to execute vcl_deliver macro template: %w", err)
	}

	// Render vcl_backend_fetch macro content
	backendFetch, err := renderVclSnippet(confTemplates.vclMacroBackendFetch, macroInput)
	if err != nil {
		return "", fmt.Errorf("generateCompleteVcl: unable to execute vcl_backend_fetch macro template: %w", err)
	}

	// Render vcl_backend_response macro content
	backendResp, err := renderVclSnippet(confTemplates.vclMacroBackendResp, macroInput)
	if err != nil {
		return "", fmt.Errorf("generateCompleteVcl: unable to execute vcl_backend_response macro template: %w", err)
	}

	// Render vcl_backend_error macro content
	backendError, err := renderVclSnippet(confTemplates.vclMacroBackendError, macroInput)
	if err != nil {
		return "", fmt.Errorf("generateCompleteVcl: unable to execute vcl_backend_error macro template: %w", err)
	}

	// Build macro name -> rendered content mapping. All required macros
	// are present in the map; those without system-generated content
	// expand to empty delimiter blocks. When adding system-generated
	// content for a new macro, add its template to configTemplates and
	// set the corresponding entry here.
	//
	// vcl_backend_refresh, called when a revalidation gets a 304 response,
	// needs no content of its own: after a merge, beresp or obj_stale
	// return Vinyl still runs vcl_backend_response, so the rules in
	// sunet_cdn_stored_object already apply to refreshed objects. The
	// remaining returns skip vcl_backend_response: retry starts the fetch
	// over, abandon and fail store nothing, and error goes through
	// vcl_backend_error, which calls sunet_cdn_stored_object as well.
	macroContent := map[string]string{}
	for _, name := range cdntypes.VCLRequiredMacros() {
		macroContent[name] = ""
	}
	macroContent[cdntypes.VCLMacroPreamble] = preamble
	macroContent[cdntypes.VCLMacroRecv] = recv
	macroContent[cdntypes.VCLMacroDeliver] = deliver
	macroContent[cdntypes.VCLMacroBackendFetch] = backendFetch
	macroContent[cdntypes.VCLMacroBackendResponse] = backendResp
	macroContent[cdntypes.VCLMacroBackendError] = backendError

	// Replace macro lines in the user template with delimiter-wrapped content.
	// Use line-based replacement to avoid matching macro text inside user
	// comments or strings — only lines where the trimmed content is exactly
	// a macro directive are replaced.
	//
	// The loop terminates every line it outputs with "\n". If the template
	// ends with a newline, SplitSeq yields a final empty piece, which the
	// loop would then output as a stray blank line. Trimming trailing
	// newlines from the template first avoids that and makes the result
	// end in exactly one newline regardless of how the template ends.
	var resultBuf strings.Builder
	for line := range strings.SplitSeq(strings.TrimRight(vclTemplate, "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(trimmed, cdntypes.VCLMacroPrefix); ok {
			macroName := strings.TrimSpace(after)
			if content, ok := macroContent[macroName]; ok {
				// Content from renderVclSnippet has no trailing
				// newline, so it is placed on its own lines here.
				if content != "" {
					fmt.Fprintf(&resultBuf, "# begin SUNET-CDN-MANAGER %s\n%s\n# end SUNET-CDN-MANAGER %s\n", macroName, content, macroName)
				} else {
					fmt.Fprintf(&resultBuf, "# begin SUNET-CDN-MANAGER %s\n# end SUNET-CDN-MANAGER %s\n", macroName, macroName)
				}
				continue
			}
		}
		resultBuf.WriteString(line)
		resultBuf.WriteByte('\n')
	}

	return resultBuf.String(), nil
}

type haproxyConfInput struct {
	OrgID          pgtype.UUID
	ServiceID      pgtype.UUID
	ServiceVersion int64
	OriginGroups   []enrichedOriginGroup
	Origins        []cdntypes.Origin
	HTTPSEnabled   bool
	HTTPEnabled    bool
	AddressStrings []string
}

func generateCompleteHaProxyConf(tmpl *template.Template, orgID pgtype.UUID, serviceID pgtype.UUID, serviceVersion int64, serviceIPAddresses []netip.Addr, originGroups []cdntypes.OriginGroup, origins []cdntypes.Origin) (string, error) {
	// Get a list of all origin groups that are actually referenced by
	// origins, we do the same for vinyl where it is required but might
	// as well do it here so the config only contains exactly what is
	// needed.
	originGroupIDs := map[pgtype.UUID][]cdntypes.Origin{}
	for _, origin := range origins {
		originGroupIDs[origin.OriginGroupID] = append(originGroupIDs[origin.OriginGroupID], origin)
	}

	// Detect what haproxy backends should be present
	haProxyHTTP := false
	haProxyHTTPS := false
	referencedOriginGroups := []enrichedOriginGroup{}
	for _, originGroup := range originGroups {
		if origins, ok := originGroupIDs[originGroup.ID]; ok {
			groupHasHTTPS := false
			groupHasHTTP := false
			for _, origin := range origins {
				if origin.TLS {
					haProxyHTTPS = true
					groupHasHTTPS = true
				} else {
					haProxyHTTP = true
					groupHasHTTP = true
				}
			}
			referencedOriginGroups = append(
				referencedOriginGroups,
				enrichedOriginGroup{
					OriginGroup: originGroup,
					HTTP:        groupHasHTTP,
					HTTPS:       groupHasHTTPS,
				},
			)
		}
	}
	if !haProxyHTTP && !haProxyHTTPS {
		return "", fmt.Errorf("neither HTTPS or HTTP origin assigned, this is unexpected")
	}

	addressStrings := []string{}

	// While HAProxy understands IPv6 addresses either with or without
	// brackets we add brackets since this makes it easier to quickly see
	// what is a port and what is part of the address when reading the
	// config.
	for _, addr := range serviceIPAddresses {
		if addr.Unmap().Is4() {
			addressStrings = append(addressStrings, addr.Unmap().String())
		} else if addr.Unmap().Is6() {
			addressStrings = append(addressStrings, fmt.Sprintf("[%s]", addr.Unmap()))
		} else {
			return "", fmt.Errorf("address is neither IPv4 or IPv6")
		}
	}

	// Do the same IPv6 bracketing for origins to be consistent
	for i := range origins {
		addr, err := netip.ParseAddr(origins[i].Host)
		if err == nil {
			if addr.Unmap().Is6() {
				origins[i].Host = fmt.Sprintf("[%s]", addr.Unmap())
			}
		}
	}

	hci := haproxyConfInput{
		OrgID:          orgID,
		ServiceID:      serviceID,
		ServiceVersion: serviceVersion,
		OriginGroups:   referencedOriginGroups,
		Origins:        origins,
		AddressStrings: addressStrings,
		HTTPSEnabled:   haProxyHTTPS,
		HTTPEnabled:    haProxyHTTP,
	}

	var b strings.Builder

	err := tmpl.Execute(&b, hci)
	if err != nil {
		return "", fmt.Errorf("generateCompleteHaProxyConf: unable to execute template: %w", err)
	}

	return b.String(), nil
}

func selectNetworks(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, family int) ([]ipNetworkWithAllocated, error) {
	if !ad.Superuser {
		return nil, cdnerrors.ErrForbidden
	}

	var rows pgx.Rows
	var err error

	if family == 0 {
		rows, err = dbc.dbPool.Query(ctx, `
			SELECT n.id, n.network, COALESCE(a.cnt, 0) AS allocated
			FROM ip_networks n
			LEFT JOIN (SELECT network_id, COUNT(*) AS cnt FROM service_ip_addresses GROUP BY network_id) a ON a.network_id = n.id
			ORDER BY n.network`)
		if err != nil {
			return nil, fmt.Errorf("unable to query for all networks: %w", err)
		}
	} else {
		if _, ok := validNetworkFamilies[family]; !ok {
			return nil, errors.New("invalid network family")
		}
		rows, err = dbc.dbPool.Query(ctx, `
			SELECT n.id, n.network, COALESCE(a.cnt, 0) AS allocated
			FROM ip_networks n
			LEFT JOIN (SELECT network_id, COUNT(*) AS cnt FROM service_ip_addresses GROUP BY network_id) a ON a.network_id = n.id
			WHERE family(n.network) = $1
			ORDER BY n.network`, family)
		if err != nil {
			return nil, fmt.Errorf("unable to query for networks: %w", err)
		}
	}

	ipNetworks, err := pgx.CollectRows(rows, pgx.RowToStructByName[ipNetworkWithAllocated])
	if err != nil {
		return nil, fmt.Errorf("unable to CollectRows for networks: %w", err)
	}

	return ipNetworks, nil
}

func insertNetwork(ctx context.Context, dbc *dbConn, network netip.Prefix, ad cdntypes.AuthData) (ipNetwork, error) {
	var id pgtype.UUID
	if !ad.Superuser {
		return ipNetwork{}, cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err := dbc.dbPool.QueryRow(dbCtx, "INSERT INTO ip_networks (network) VALUES ($1) RETURNING id", network).Scan(&id)
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
			switch pgErr.Code {
			case pgUniqueViolation:
				return ipNetwork{}, cdnerrors.ErrAlreadyExists
			case pgCheckViolation:
				return ipNetwork{}, cdnerrors.ErrCheckViolation
			case pgExclusionViolation:
				return ipNetwork{}, cdnerrors.ErrExclutionViolation
			}
		}
		return ipNetwork{}, fmt.Errorf("unable to INSERT network '%s': %w", network, err)
	}

	return ipNetwork{
		ID:      id,
		Network: network,
	}, nil
}

// newIPNetworkIdentifierForUpdate takes an exclusive row lock and has no
// shared variant, for the same reason newOrgClientCredentialIdentifierForUpdate
// does not: its only caller deletes the row it resolved.
func newIPNetworkIdentifierForUpdate(ctx context.Context, tx pgx.Tx, input string) (ipNetworkIdentifier, error) {
	if input == "" {
		return ipNetworkIdentifier{}, errEmptyInputIdentifier
	}

	var id pgtype.UUID
	var network netip.Prefix

	inputID := new(pgtype.UUID)
	err := inputID.Scan(input)
	if err == nil {
		err = tx.QueryRow(ctx, "SELECT id, network FROM ip_networks WHERE id = $1 FOR UPDATE", *inputID).Scan(&id, &network)
		if err != nil {
			return ipNetworkIdentifier{}, identifierQueryErr(err)
		}
	} else {
		prefix, parseErr := netip.ParsePrefix(input)
		if parseErr != nil {
			return ipNetworkIdentifier{}, fmt.Errorf("%w: invalid network prefix: %w", errBadIdentifier, parseErr)
		}

		err = tx.QueryRow(ctx, "SELECT id, network FROM ip_networks WHERE network = $1 FOR UPDATE", prefix.Masked()).Scan(&id, &network)
		if err != nil {
			return ipNetworkIdentifier{}, identifierQueryErr(err)
		}
	}

	return ipNetworkIdentifier{
		id:      id,
		network: network,
	}, nil
}

func deleteNetwork(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, input string) (netip.Prefix, error) {
	if !ad.Superuser {
		return netip.Prefix{}, cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	var network netip.Prefix

	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		networkIdent, err := newIPNetworkIdentifierForUpdate(dbCtx, tx, input)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return cdnerrors.ErrNotFound
			}
			return fmt.Errorf("deleteNetwork: unable to resolve network identifier: %w", err)
		}

		network = networkIdent.network

		_, err = tx.Exec(dbCtx, "DELETE FROM ip_networks WHERE id = $1", networkIdent.id)
		if err != nil {
			return fmt.Errorf("deleteNetwork: DELETE network failed: %w", err)
		}

		return nil
	})
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("deleteNetwork: transaction failed: %w", err)
	}

	return network, nil
}

var sensitiveQueryParams = map[string]struct{}{
	"code":          {},
	"state":         {},
	"session_state": {},
}

// Remove some OIDC-related query params from logging, results in e.g.:
// "url":"/auth/oidc/keycloak/callback?code=REDACTED&iss=https%3A%2F%2Fkeycloak.sunet-cdn.localhost%3A8443%2Frealms%2Fsunet-cdn-manager&session_state=REDACTED&state=REDACTED"
func sanitizeURL(u *url.URL) *url.URL {
	if u.RawQuery == "" {
		return u
	}

	callbackPath := "/auth" + keycloakCallbackPath

	if u.Path != callbackPath && !strings.HasPrefix(u.Path, callbackPath+"/") {
		return u
	}

	q := u.Query()
	redacted := false
	for k := range q {
		if _, ok := sensitiveQueryParams[k]; ok {
			q.Set(k, "REDACTED")
			redacted = true
		}
	}
	if !redacted {
		return u
	}

	clone := *u
	clone.RawQuery = q.Encode()
	return &clone
}

// Local copy of https://pkg.go.dev/github.com/rs/zerolog/hlog#RefererHandler
// for being able to sanitize the logged URL.
func refererHandler(fieldKey string) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if ref := r.Header.Get("Referer"); ref != "" {
				u, err := url.Parse(ref)
				if err != nil {
					ref = "UNABLE-TO-SANITIZE-URL"
				} else {
					ref = sanitizeURL(u).String()
				}
				log := zerolog.Ctx(r.Context())
				log.UpdateContext(func(c zerolog.Context) zerolog.Context {
					return c.Str(fieldKey, ref)
				})
			}
			next.ServeHTTP(w, r)
		})
	}
}

// writeTimeoutResponseMargin is the part of server.write_timeout that
// requestDeadlineMiddleware keeps back from the request, so there is time
// left to send a response, usually an error, after the request deadline.
const writeTimeoutResponseMargin = 2 * time.Second

// shutdownGracePeriod is how long Shutdown() waits beyond
// server.write_timeout, the longest a request handler can run, for handlers
// to return after writing their response.
const shutdownGracePeriod = 5 * time.Second

// requestDeadlineMiddleware gives every request a deadline after budget. All
// work done for the request, including writes using detachedContext() or
// detachedRequestContext(), ends by then, so there is time left to send a
// response before the server WriteTimeout cuts the connection.
func requestDeadlineMiddleware(budget time.Duration) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ctx, cancel := context.WithTimeout(r.Context(), budget)
			defer cancel()

			next.ServeHTTP(w, r.WithContext(ctx))

			// Check the elapsed time rather than ctx.Err(): if the
			// client went away first ctx.Err() is context.Canceled, but
			// writes using detachedContext() or
			// detachedRequestContext() keep running until the deadline.
			if elapsed := time.Since(start); elapsed >= budget {
				hlog.FromRequest(r).Warn().
					Str("method", r.Method).
					Stringer("url", sanitizeURL(r.URL)).
					Dur("elapsed", elapsed).
					Dur("budget", budget).
					Msg("request exceeded time budget")
			}
		})
	}
}

func newChiRouter(conf config.Config, logger zerolog.Logger, dbc *dbConn, a2Slots *argon2Slots, loginLimiter *loginRateLimiter, loginCache *lru.Cache[string, struct{}], sessionStore *consolesession.Store, preLogin *preLoginCookies, provider *oidc.Provider, vclValidator *vclValidatorClient, confTemplates configTemplates, devMode bool, clientCredAEADs []cipher.AEAD, kccm *keycloakClientManager, tokenURL *url.URL, serverURL *url.URL) *chi.Mux {
	router := chi.NewMux()

	hlogChain := chi.Chain(
		hlog.NewHandler(logger),
		hlog.AccessHandler(func(r *http.Request, status, size int, duration time.Duration) {
			hlog.FromRequest(r).Info().
				Str("method", r.Method).
				Stringer("url", sanitizeURL(r.URL)).
				Int("status", status).
				Int("size", size).
				Dur("duration", duration).
				Msg("")
		}),
		hlog.RemoteAddrHandler("ip"),
		hlog.UserAgentHandler("user_agent"),
		refererHandler("referer"),
		hlog.RequestIDHandler("req_id", "Request-Id"),
	)
	router.Use(hlogChain...)
	router.Use(securityHeadersMiddleware)
	router.Use(requestDeadlineMiddleware(conf.Server.WriteTimeout - writeTimeoutResponseMargin))

	router.Get("/", rootHandler)
	router.Handle("/css/*", http.FileServerFS(components.CSSFS))
	router.Handle("/js/*", http.FileServerFS(components.JsFS))

	strictFetch := &strictFetchMetadataMiddleware{}
	antiCSRF := http.NewCrossOriginProtection()

	// We use the last configured encryption password for encrypting new values
	encryptionClientCredAEAD := clientCredAEADs[len(clientCredAEADs)-1]

	// Authenticated console releated routes
	router.Route(consolePath, func(r chi.Router) {
		r.Use(noStoreMiddleware)
		r.Use(strictFetch.Handler)
		r.Use(antiCSRF.Handler)
		r.Use(consoleSessionMiddleware(dbc, sessionStore, preLogin))
		r.Get("/", consoleDashboardHandler(dbc))
		r.Get("/org/{org}", consoleOrgDashboardHandler(dbc))
		r.Get("/org/{org}/domains", consoleDomainsHandler(dbc))
		r.Delete("/org/{org}/domains/{domain}", consoleDomainDeleteHandler(dbc))
		r.Post("/org/{org}/domains/{domain}/retire", consoleDomainRetireHandler(dbc))
		r.Get("/org/{org}/create/domain", consoleCreateDomainHandler(dbc))
		r.Post("/org/{org}/create/domain", consoleCreateDomainHandler(dbc))
		r.Get("/org/{org}/services", consoleServicesHandler(dbc))
		r.Get("/org/{org}/services/{service}", consoleServiceHandler(dbc))
		r.Get("/org/{org}/services/{service}/delete", consoleServiceDeleteHandler(dbc))
		r.Post("/org/{org}/services/{service}/delete", consoleServiceDeleteHandler(dbc))
		r.Get("/org/{org}/services/{service}/disable", consoleServiceDisableHandler(dbc))
		r.Post("/org/{org}/services/{service}/disable", consoleServiceDisableHandler(dbc))
		r.Post("/org/{org}/services/{service}/enable", consoleServiceEnableHandler(dbc))
		r.Post("/org/{org}/services/{service}/version-quota", consoleServiceVersionQuotaHandler(dbc))
		r.Get("/org/{org}/create/service", consoleCreateServiceHandler(dbc))
		r.Post("/org/{org}/create/service", consoleCreateServiceHandler(dbc))
		r.Get("/org/{org}/services/{service}/{version}", consoleServiceVersionHandler(dbc))
		r.Get("/org/{org}/create/service/version/{service}", consoleCreateServiceVersionHandler(dbc, vclValidator, confTemplates))
		r.Post("/org/{org}/create/service/version/{service}", consoleCreateServiceVersionHandler(dbc, vclValidator, confTemplates))
		r.Get("/org/{org}/services/{service}/{version}/activate", consoleActivateServiceVersionHandler(dbc))
		r.Post("/org/{org}/services/{service}/{version}/activate", consoleActivateServiceVersionHandler(dbc))
		r.Get("/org/{org}/api-tokens", consoleAPITokensHandler(dbc, tokenURL, serverURL))
		r.Delete("/org/{org}/api-tokens/{api-token}", consoleAPITokenDeleteHandler(dbc, clientCredAEADs, kccm, tokenURL, serverURL))
		r.Get("/org/{org}/create/api-token", consoleCreateAPITokenHandler(dbc, encryptionClientCredAEAD, kccm))
		r.Post("/org/{org}/create/api-token", consoleCreateAPITokenHandler(dbc, encryptionClientCredAEAD, kccm))
		// htmx helpers
		r.Get("/new-origin-fieldset", consoleNewOriginFieldsetHandler(dbc))
		r.Get("/new-origin-group-fieldset", consoleNewOriginGroupFieldsetHandler(dbc))
		r.Get("/org-switcher", consoleOrgSwitcherHandler(dbc))
		// Superuser console routes
		r.Get("/superuser/orgs", consoleOrgsHandler(dbc))
		r.Delete("/superuser/orgs/{org}", consoleOrgDeleteHandler(dbc))
		r.Get("/superuser/create/org", consoleCreateOrgHandler(dbc))
		r.Post("/superuser/create/org", consoleCreateOrgHandler(dbc))
		r.Get("/superuser/orgs/{org}/edit", consoleEditOrgHandler(dbc))
		r.Post("/superuser/orgs/{org}/edit", consoleEditOrgHandler(dbc))
		r.Get("/superuser/ip-networks", consoleIPNetworksHandler(dbc))
		r.Delete("/superuser/ip-networks/{networkID}", consoleIPNetworkDeleteHandler(dbc))
		r.Get("/superuser/create/ip-network", consoleCreateIPNetworkHandler(dbc))
		r.Post("/superuser/create/ip-network", consoleCreateIPNetworkHandler(dbc))
		r.Get("/superuser/cache-nodes", consoleCacheNodesHandler(dbc))
		r.Delete("/superuser/cache-nodes/{cachenode}", consoleCacheNodeDeleteHandler(dbc))
		r.Get("/superuser/create/cache-node", consoleCreateCacheNodeHandler(dbc))
		r.Post("/superuser/create/cache-node", consoleCreateCacheNodeHandler(dbc))
		r.Get("/superuser/cache-nodes/{cachenode}/edit", consoleEditCacheNodeHandler(dbc))
		r.Post("/superuser/cache-nodes/{cachenode}/edit", consoleEditCacheNodeHandler(dbc))
		r.Put("/superuser/cache-nodes/{cachenode}/maintenance", consoleCacheNodeMaintenanceHandler(dbc))
		r.Put("/superuser/cache-nodes/{cachenode}/node-group", consoleCacheNodeGroupHandler(dbc))
		r.Get("/superuser/l4lb-nodes", consoleL4LBNodesHandler(dbc))
		r.Delete("/superuser/l4lb-nodes/{l4lbnode}", consoleL4LBNodeDeleteHandler(dbc))
		r.Get("/superuser/create/l4lb-node", consoleCreateL4LBNodeHandler(dbc))
		r.Post("/superuser/create/l4lb-node", consoleCreateL4LBNodeHandler(dbc))
		r.Get("/superuser/l4lb-nodes/{l4lbnode}/edit", consoleEditL4LBNodeHandler(dbc))
		r.Post("/superuser/l4lb-nodes/{l4lbnode}/edit", consoleEditL4LBNodeHandler(dbc))
		r.Put("/superuser/l4lb-nodes/{l4lbnode}/maintenance", consoleL4LBNodeMaintenanceHandler(dbc))
		r.Put("/superuser/l4lb-nodes/{l4lbnode}/node-group", consoleL4LBNodeGroupHandler(dbc))
		r.Get("/superuser/node-groups", consoleNodeGroupsHandler(dbc))
		r.Delete("/superuser/node-groups/{nodegroup}", consoleNodeGroupDeleteHandler(dbc))
		r.Get("/superuser/create/node-group", consoleCreateNodeGroupHandler(dbc))
		r.Post("/superuser/create/node-group", consoleCreateNodeGroupHandler(dbc))
		r.Get("/superuser/node-groups/{nodegroup}/edit", consoleEditNodeGroupHandler(dbc))
		r.Post("/superuser/node-groups/{nodegroup}/edit", consoleEditNodeGroupHandler(dbc))
		r.Get("/superuser/users", consoleUsersHandler(dbc))
		r.Delete("/superuser/users/{userID}", consoleUserDeleteHandler(dbc))
		r.Get("/superuser/create/user", consoleCreateUserHandler(dbc, a2Slots))
		r.Post("/superuser/create/user", consoleCreateUserHandler(dbc, a2Slots))
		r.Get("/superuser/users/{userID}/edit", consoleEditUserHandler(dbc))
		r.Post("/superuser/users/{userID}/edit", consoleEditUserHandler(dbc))
		r.Post("/superuser/users/{userID}/reset-password", consoleUserResetPasswordHandler(dbc, a2Slots, loginLimiter, loginCache))
		r.Get("/superuser/users/{userID}/sessions", consoleUserSessionsHandler(dbc))
		r.Delete("/superuser/users/{userID}/sessions", consoleUserSessionsDeleteHandler(dbc))
		r.Delete("/superuser/users/{userID}/sessions/{sessionID}", consoleUserSessionDeleteHandler(dbc))
	})

	oauth2HTTPClient := &http.Client{
		Timeout: keycloakTimeout,
	}
	if devMode {
		logger.Info().Msg("disabling cert validation for oauth2 callback handler due to dev mode")
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- only enabled in --dev mode
		}
		oauth2HTTPClient.Transport = tr
	}

	// Console login related routes
	router.Route("/auth", func(r chi.Router) {
		r.Use(noStoreMiddleware)
		r.Use(strictFetch.Handler)
		r.Use(antiCSRF.Handler)
		r.Get("/login", loginHandler(dbc, a2Slots, loginLimiter, loginCache, sessionStore, preLogin))
		r.Post("/login", loginHandler(dbc, a2Slots, loginLimiter, loginCache, sessionStore, preLogin))
		r.Post("/logout", logoutHandler(dbc, sessionStore))
		if provider != nil {
			idTokenVerifier := provider.Verifier(&oidc.Config{ClientID: conf.OIDC.ClientID})

			// Configure an OpenID Connect aware OAuth2 client.
			oauth2Config := oauth2.Config{
				ClientID:     conf.OIDC.ClientID,
				ClientSecret: conf.OIDC.ClientSecret,
				RedirectURL:  conf.OIDC.RedirectURL,

				// Discovery returns the OAuth2 endpoints.
				Endpoint: provider.Endpoint(),

				// "openid" is a required scope for OpenID Connect flows.
				Scopes: []string{oidc.ScopeOpenID},
			}

			r.Get(keycloakPath, keycloakOIDCHandler(preLogin, oauth2Config))
			r.Get(keycloakCallbackPath, oauth2CallbackHandler(oauth2HTTPClient, preLogin, sessionStore, oauth2Config, idTokenVerifier, dbc))
		}
	})

	return router
}

// Unfortunately we dont have access to net/http request.BasicAuth() in the
// huma handler so include basic decode ourselves.
func decodeBasicAuth(token string) (username, password string, ok bool) {
	c, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		return "", "", false
	}
	cs := string(c)
	username, password, ok = strings.Cut(cs, ":")
	if !ok {
		return "", "", false
	}
	return username, password, true
}

// It is annoying that we need to create our own openidConfig struct when we
// already use oidc.NewProvider() and calling .Endpoint() on the returned
// provider for learning about keycloak oauth2 endpoints for the OIDC
// authorization code flow, but the oidc library does not expose JwksURI. Since
// we want to do validation of the Keycloak access token and this happens to be
// a JWT we just do our own lookup for the ".well-known/openid-configuration"
// even if this means we do a duplicate HTTP request this way.
type openidConfig struct {
	JwksURI               string `json:"jwks_uri"`
	IntrospectionEndpoint string `json:"introspection_endpoint"`
}

func validateKeycloakToken(ctx context.Context, c *jwk.Cache, issuer string, oiConf openidConfig, token string) (jwt.Token, error) {
	// https://www.keycloak.org/securing-apps/oidc-layers#_validating_access_tokens
	//
	// Even though access tokens in OAuth2 are generally treated as opaque values in
	// keycloak specifically they are defined as JWTs so lets inspect them as such.
	keySet, err := c.Lookup(ctx, oiConf.JwksURI)
	if err != nil {
		return jwt.New(), fmt.Errorf("validateKeycloakToken: failed to fetch JWKS: %w", err)
	}

	jwtToken, err := jwt.Parse([]byte(token), jwt.WithKeySet(keySet), jwt.WithValidate(true), jwt.WithIssuer(issuer), jwt.WithAudience(jwtAudience))
	if err != nil {
		return jwt.New(), fmt.Errorf("validateKeycloakToken: failed to parse payload: %w", err)
	}

	return jwtToken, nil
}

// https://huma.rocks/how-to/oauth2-jwt/#huma-auth-middleware
func newAPIAuthMiddleware(api huma.API, dbc *dbConn, a2Slots *argon2Slots, loginLimiter *loginRateLimiter, loginCache *lru.Cache[string, struct{}], jwkCache *jwk.Cache, jwtIssuer string, oiConf openidConfig) func(humaCtx huma.Context, next func(huma.Context)) {
	return func(humaCtx huma.Context, next func(huma.Context)) {
		ctx := humaCtx.Context()
		logger := zlog.Ctx(ctx)

		authorizationVal := humaCtx.Header("Authorization")
		if authorizationVal == "" {
			sendHumaUnauthorized(logger, api, humaCtx)
			return
		}

		// Split on first space only
		parts := strings.SplitN(authorizationVal, " ", 2)
		if len(parts) != 2 {
			sendHumaUnauthorized(logger, api, humaCtx)
			return
		}

		scheme := parts[0]
		token := parts[1]

		if token == "" {
			sendHumaUnauthorized(logger, api, humaCtx)
			return
		}

		var ad cdntypes.AuthData
		var err error

		// Only Basic auth (local passwords) needs the client IP key for
		// rate limiting, so Bearer requests never depend on it.
		var ipKey netip.Prefix

		switch {
		case strings.EqualFold(scheme, "Basic"):
			username, password, ok := decodeBasicAuth(token)
			if !ok {
				sendHumaUnauthorized(logger, api, humaCtx)
				return
			}

			ipKey, err = clientIPKey(humaCtx.RemoteAddr())
			if err != nil {
				logger.Err(err).Msg("API basic auth: unable to create client IP key")
				err = huma.WriteErr(api, humaCtx, http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
				if err != nil {
					logger.Err(err).Msg("failed writing error about client IP key")
				}
				return
			}

			ad, _, err = verifyLocalUserPassword(ctx, logger, dbc, a2Slots, loginLimiter, loginCache, ipKey, username, password)
			if err != nil {
				rateLimitedErr, isRateLimited := errors.AsType[*cdnerrors.LoginRateLimitedError](err)
				switch {
				case errors.Is(err, cdnerrors.ErrBadPassword):
					// The user does not exist, has no password set etc or the password was bad, try again
					logger.Err(err).Msg("API basic auth failed")
					sendHumaUnauthorized(logger, api, humaCtx)
				case isRateLimited:
					humaCtx.SetHeader(headerRetryAfter, retryAfterSeconds(rateLimitedErr.RetryAfter))
					err = huma.WriteErr(api, humaCtx, http.StatusTooManyRequests, "too many login attempts, try again later")
					if err != nil {
						logger.Err(err).Msg("failed writing rate limited basic auth response")
					}
				case errors.Is(err, cdnerrors.ErrLoginBusy):
					humaCtx.SetHeader(headerRetryAfter, retryAfterSeconds(a2Slots.waitTimeout))
					err = huma.WriteErr(api, humaCtx, http.StatusServiceUnavailable, "server busy, try again shortly")
					if err != nil {
						logger.Err(err).Msg("failed writing busy basic auth response")
					}
				default:
					logger.Err(err).Msg("handleBasicAuth verification failed")
					err = huma.WriteErr(api, humaCtx, http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
					if err != nil {
						logger.Err(err).Msg("failed writing error about user verification")
					}
				}
				return
			}
		case strings.EqualFold(scheme, "Bearer"):
			jwtToken, err := validateKeycloakToken(ctx, jwkCache, jwtIssuer, oiConf, token)
			if err != nil {
				logger.Err(err).Msg("unable to validate keycloak access token")
				sendHumaUnauthorized(logger, api, humaCtx)
				return
			}

			err = pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
				ad, err = jwtToAuthData(ctx, tx, jwtToken)
				return err
			})
			if err != nil {
				switch err {
				case pgx.ErrNoRows:
					// The client credential does not exist, try again
					logger.Err(err).Msg("API bearer auth failed")
					sendHumaUnauthorized(logger, api, humaCtx)
					return
				}
				logger.Err(err).Msg("handleBearerAuth transaction failed")
				err = huma.WriteErr(api, humaCtx, http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError))
				if err != nil {
					logger.Err(err).Msg("failed writing error about bearer transaction")
				}
				return
			}
		default:
			logger.Error().Msg("no supported type in Authorization header")
			sendHumaUnauthorized(logger, api, humaCtx)
			return
		}

		addUserToRequestLog(logger, ad)

		humaCtx = huma.WithValue(humaCtx, authDataKey{}, ad)
		if ipKey.IsValid() {
			humaCtx = huma.WithValue(humaCtx, clientIPKeyCtxKey{}, ipKey)
		}

		next(humaCtx)
	}
}

const (
	v1User                  = "/v1/users/{userID}"
	v1UserSessions          = "/v1/users/{userID}/sessions"
	v1UserSession           = "/v1/users/{userID}/sessions/{sessionID}"
	userNotFound            = "user not found"
	sessionNotFound         = "session not found"
	invalidUserIDFormat     = "invalid user ID format"
	invalidSessionIDFormat  = "invalid session ID format"
	notAllowedToAddResource = "not allowed to add resource"
)

type keycloakClientManager struct {
	realm string
	// Admin credentials used for creating client credentials, see
	// createClientCred()
	clientCreds clientcredentials.Config
	// Used for all requests to keycloak: the admin token requests,
	// registering clients with that admin token and deleting them with
	// their registration_access_token from the database. Each request
	// sets its own Authorization header.
	client  *http.Client
	baseURL *url.URL
	logger  zerolog.Logger
	// Cleanups of orphaned keycloak clients running in the background,
	// see goCleanup() and waitCleanups(). cleanupsMu makes every
	// cleanups.Go() either happen before cleanupsClosed is set, and so
	// before cleanups.Wait(), or not at all.
	cleanupsMu     sync.Mutex
	cleanupsClosed bool
	cleanups       sync.WaitGroup
}

// goCleanup runs f in the background. Once waitCleanups() has been called it
// returns false instead and f is not run.
func (kccm *keycloakClientManager) goCleanup(f func()) bool {
	kccm.cleanupsMu.Lock()
	defer kccm.cleanupsMu.Unlock()
	if kccm.cleanupsClosed {
		return false
	}
	kccm.cleanups.Go(f)
	return true
}

// waitCleanups stops goCleanup() from starting new cleanups and waits for the
// ones already running. Request handlers can still be running when Run()
// calls this: Shutdown() may have timed out, and over HTTP/2 it does not wait
// for handlers of streams the client has reset.
func (kccm *keycloakClientManager) waitCleanups() {
	kccm.cleanupsMu.Lock()
	kccm.cleanupsClosed = true
	kccm.cleanupsMu.Unlock()
	kccm.cleanups.Wait()
}

func setupHumaAPI(router chi.Router, dbc *dbConn, sessionStore *consolesession.Store, a2Slots *argon2Slots, loginLimiter *loginRateLimiter, loginCache *lru.Cache[string, struct{}], vclValidator *vclValidatorClient, confTemplates configTemplates, kcClientManager *keycloakClientManager, jwkCache *jwk.Cache, jwtIssuer string, oiConf openidConfig, clientCredAEADs []cipher.AEAD, serverURL *url.URL) error {
	apiURL := serverURL.JoinPath("api")

	// Use the last available encryption password for encrypting new values
	encryptionClientCredAEAD := clientCredAEADs[len(clientCredAEADs)-1]

	router.Route("/api", func(r chi.Router) {
		config := huma.DefaultConfig("SUNET CDN API", "0.0.1")
		config.Servers = []*huma.Server{
			{URL: apiURL.String()},
		}

		config.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
			"basicAuth": {
				Type:   "http",
				Scheme: "basic",
			},
			"bearerAuth": {
				Type:         "http",
				Scheme:       "bearer",
				BearerFormat: "JWT",
			},
		}

		config.Security = []map[string][]string{
			{
				"basicAuth": {""},
			},
			{
				"bearerAuth": {""},
			},
		}

		api := humachi.New(r, config)

		api.UseMiddleware(newAPIAuthMiddleware(api, dbc, a2Slots, loginLimiter, loginCache, jwkCache, jwtIssuer, oiConf))

		huma.Get(api, "/v1/users", func(ctx context.Context, _ *struct{},
		) (*usersOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				logger.Error().Msg("unable to read auth data from users handler")
				return nil, errors.New("unable to read auth data from users handler")
			}

			users, err := selectUsers(ctx, dbc.dbPool, logger, ad)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrForbidden) {
					return nil, huma.Error403Forbidden(api403String)
				}
				logger.Err(err).Msg("unable to query users")
				return nil, apiError(err)
			}

			resp := &usersOutput{
				Body: users,
			}
			return resp, nil
		})

		huma.Get(api, v1User, func(ctx context.Context, input *struct {
			UserID string `path:"userID" example:"00000006-0000-0000-0000-000000000001" doc:"User ID (UUID)"`
		},
		) (*userOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from user GET handler")
			}

			var userID pgtype.UUID
			err := userID.Scan(input.UserID)
			if err != nil {
				return nil, huma.Error422UnprocessableEntity(invalidUserIDFormat)
			}

			user, err := selectUser(ctx, dbc.dbPool, userID, ad)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrForbidden) {
					return nil, huma.Error403Forbidden(api403String)
				} else if errors.Is(err, cdnerrors.ErrNotFound) {
					return nil, huma.Error404NotFound(userNotFound)
				}
				logger.Err(err).Msg("unable to query users")
				return nil, apiError(err)
			}
			return &userOutput{Body: user}, nil
		})

		// We want to set a custom DefaultStatus, that is why we are not just using huma.Post().
		postUsersPath := "/v1/users"
		huma.Register(
			api,
			huma.Operation{
				OperationID:   huma.GenerateOperationID(http.MethodPost, postUsersPath, &userOutput{}),
				Summary:       huma.GenerateSummary(http.MethodPost, postUsersPath, &userOutput{}),
				Method:        http.MethodPost,
				Path:          postUsersPath,
				DefaultStatus: http.StatusCreated,
			},
			func(ctx context.Context, input *userPostInput) (*userOutput, error) {
				logger := zlog.Ctx(ctx)

				ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
				if !ok {
					return nil, errors.New("unable to read auth data from users POST handler")
				}

				user, err := createUser(ctx, dbc, input.Body.DisplayName, input.Body.Role, input.Body.Orgs, nil, ad)
				if err != nil {
					switch {
					case errors.Is(err, errUserOrgNotFound):
						return nil, huma.Error404NotFound(orgNotFound)
					case errors.Is(err, cdnerrors.ErrForbidden):
						return nil, huma.Error403Forbidden(notAllowedToAddResource)
					case errors.Is(err, cdnerrors.ErrAlreadyExists):
						return nil, huma.Error409Conflict("user already exists")
					case errors.Is(err, cdnerrors.ErrCheckViolation):
						return nil, huma.Error422UnprocessableEntity("invalid user data")
					case errors.Is(err, pgx.ErrNoRows):
						return nil, huma.Error422UnprocessableEntity("specified role not found")
					default:
						logger.Err(err).Msg("unable to add user")
						return nil, apiError(err)
					}
				}
				return &userOutput{
					Body: user,
				}, nil
			},
		)

		huma.Put(api, "/v1/users/{userID}/local-password", func(ctx context.Context, input *struct {
			UserID string `path:"userID" example:"00000006-0000-0000-0000-000000000001" doc:"User ID (UUID)"`
			Body   struct {
				OldPassword string `json:"old,omitempty" example:"verysecretpassword" doc:"The previous local password, not needed if superuser" minLength:"1" maxLength:"64"`
				NewPassword string `json:"new" example:"verysecretpassword" doc:"The new user password" minLength:"15" maxLength:"64"`
			}
		},
		) (*struct{}, error) {
			logger := zlog.Ctx(ctx)
			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from local-password PUT handler")
			}

			var userID pgtype.UUID
			err := userID.Scan(input.UserID)
			if err != nil {
				return nil, huma.Error422UnprocessableEntity(invalidUserIDFormat)
			}

			// Only Basic auth requests carry a client IP key. It is only
			// used to rate limit the old password verification of a
			// local non-superuser, and Bearer clients have no UserID so
			// setLocalPassword refuses them before that.
			ipKey, _ := ctx.Value(clientIPKeyCtxKey{}).(netip.Prefix)

			_, err = setLocalPassword(ctx, logger, ad, dbc, a2Slots, loginLimiter, loginCache, ipKey, userID, input.Body.OldPassword, input.Body.NewPassword)
			if err != nil {
				rateLimitedErr, isRateLimited := errors.AsType[*cdnerrors.LoginRateLimitedError](err)
				switch {
				case errors.Is(err, cdnerrors.ErrOldPasswordRequired):
					return nil, huma.Error400BadRequest("old password is required for non-superusers")
				case errors.Is(err, cdnerrors.ErrBadOldPassword):
					return nil, huma.Error400BadRequest("old password is not correct")
				case errors.Is(err, cdnerrors.ErrNotLocalUser):
					return nil, huma.Error422UnprocessableEntity("password management is only available for local users")
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(userNotFound)
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden(api403String)
				case isRateLimited:
					return nil, huma.ErrorWithHeaders(
						huma.Error429TooManyRequests("too many password attempts, try again later"),
						http.Header{headerRetryAfter: {retryAfterSeconds(rateLimitedErr.RetryAfter)}},
					)
				case errors.Is(err, cdnerrors.ErrLoginBusy):
					return nil, huma.ErrorWithHeaders(
						huma.Error503ServiceUnavailable("server busy, try again shortly"),
						http.Header{headerRetryAfter: {retryAfterSeconds(a2Slots.waitTimeout)}},
					)
				default:
					return nil, apiError(fmt.Errorf("unable to set password: %w", err))
				}
			}
			return nil, nil
		})

		huma.Put(api, v1User, func(ctx context.Context, input *userPutInput) (*userOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from user PUT handler")
			}

			var userID pgtype.UUID
			err := userID.Scan(input.UserID)
			if err != nil {
				return nil, huma.Error422UnprocessableEntity(invalidUserIDFormat)
			}

			user, _, err := updateUser(ctx, logger, dbc, ad, userID, input.Body.DisplayName, input.Body.Orgs, input.Body.Role)
			if err != nil {
				switch {
				case errors.Is(err, errUserOrgNotFound):
					// Checked before cdnerrors.ErrNotFound, which it
					// wraps, so the message does not claim the user is
					// missing.
					return nil, huma.Error404NotFound(orgNotFound)
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden(api403String)
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(userNotFound)
				case errors.Is(err, cdnerrors.ErrAlreadyExists):
					return nil, huma.Error409Conflict("user already exists")
				case errors.Is(err, cdnerrors.ErrCheckViolation):
					return nil, huma.Error422UnprocessableEntity("invalid user data")
				case errors.Is(err, cdnerrors.ErrNotLocalUser):
					return nil, huma.Error422UnprocessableEntity("renaming is only available for local users")
				case errors.Is(err, pgx.ErrNoRows):
					return nil, huma.Error422UnprocessableEntity("specified role not found")
				default:
					logger.Err(err).Msg("unable to update user")
					return nil, apiError(err)
				}
			}
			return &userOutput{Body: user}, nil
		})

		huma.Delete(api, v1User, func(ctx context.Context, input *struct {
			UserID string `path:"userID" example:"00000006-0000-0000-0000-000000000001" doc:"User ID (UUID)"`
		},
		) (*struct{}, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from user DELETE handler")
			}

			var userID pgtype.UUID
			err := userID.Scan(input.UserID)
			if err != nil {
				return nil, huma.Error422UnprocessableEntity(invalidUserIDFormat)
			}

			_, err = deleteUser(ctx, logger, dbc, ad, userID)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrSelfDelete):
					return nil, huma.Error403Forbidden("users cannot delete themselves")
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden(api403String)
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(userNotFound)
				default:
					logger.Err(err).Msg("unable to delete user")
					return nil, apiError(err)
				}
			}

			return nil, nil
		})

		type userSessionsOutput struct {
			Body []userSession
		}

		huma.Get(api, v1UserSessions, func(ctx context.Context, input *struct {
			UserID string `path:"userID" example:"00000006-0000-0000-0000-000000000001" doc:"User ID (UUID)"`
		},
		) (*userSessionsOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from user sessions GET handler")
			}

			var userID pgtype.UUID
			if err := userID.Scan(input.UserID); err != nil {
				return nil, huma.Error422UnprocessableEntity(invalidUserIDFormat)
			}

			sessions, err := selectUserSessions(ctx, dbc, sessionStore, ad, userID)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden(api403String)
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(userNotFound)
				default:
					logger.Err(err).Msg("unable to list user sessions")
					return nil, apiError(err)
				}
			}

			return &userSessionsOutput{Body: sessions}, nil
		})

		huma.Delete(api, v1UserSessions, func(ctx context.Context, input *struct {
			UserID string `path:"userID" example:"00000006-0000-0000-0000-000000000001" doc:"User ID (UUID)"`
		},
		) (*struct{}, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from user sessions DELETE handler")
			}

			var userID pgtype.UUID
			if err := userID.Scan(input.UserID); err != nil {
				return nil, huma.Error422UnprocessableEntity(invalidUserIDFormat)
			}

			// A user without sessions is answered like one with
			// sessions: either way none are left afterwards
			_, err := endUserSessions(ctx, logger, dbc, sessionStore, ad, userID)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden(api403String)
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(userNotFound)
				default:
					logger.Err(err).Msg("unable to end user sessions")
					return nil, apiError(err)
				}
			}

			return nil, nil
		})

		huma.Delete(api, v1UserSession, func(ctx context.Context, input *struct {
			UserID    string `path:"userID" example:"00000006-0000-0000-0000-000000000001" doc:"User ID (UUID)"`
			SessionID string `path:"sessionID" example:"62dc0fd9-843b-45d1-8b77-6d3f3d3363f2" doc:"Session ID (UUID)"`
		},
		) (*struct{}, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from user session DELETE handler")
			}

			var userID pgtype.UUID
			if err := userID.Scan(input.UserID); err != nil {
				return nil, huma.Error422UnprocessableEntity(invalidUserIDFormat)
			}
			var sessionID pgtype.UUID
			if err := sessionID.Scan(input.SessionID); err != nil {
				return nil, huma.Error422UnprocessableEntity(invalidSessionIDFormat)
			}

			err := endUserSession(ctx, logger, dbc, sessionStore, ad, userID, sessionID)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden(api403String)
				case errors.Is(err, cdnerrors.ErrNotFound):
					// The user or the session: telling which is
					// not needed to act on the answer
					return nil, huma.Error404NotFound(sessionNotFound)
				default:
					logger.Err(err).Msg("unable to end user session")
					return nil, apiError(err)
				}
			}

			return nil, nil
		})

		type rolesOutput struct {
			Body []cdntypes.Role
		}

		huma.Get(api, "/v1/roles", func(ctx context.Context, _ *struct{}) (*rolesOutput, error) {
			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from roles GET handler")
			}
			if !ad.Superuser {
				return nil, huma.Error403Forbidden(api403String)
			}
			roles, err := selectRoles(ctx, dbc)
			if err != nil {
				return nil, apiError(fmt.Errorf("unable to get roles: %w", err))
			}
			return &rolesOutput{Body: roles}, nil
		})

		huma.Get(api, "/v1/orgs", func(ctx context.Context, _ *struct{},
		) (*orgsOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from orgs GET handler")
			}

			orgs, err := selectOrgs(ctx, dbc, ad)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrForbidden) {
					return nil, huma.Error403Forbidden(api403String)
				}
				logger.Err(err).Msg("unable to query orgs")
				return nil, apiError(err)
			}

			resp := &orgsOutput{
				Body: orgs,
			}
			return resp, nil
		})

		huma.Get(api, apiV1OrgPath, func(ctx context.Context, input *struct {
			Org string `path:"org" example:"1" doc:"Organization ID or name" minLength:"1" maxLength:"63"`
		},
		) (*orgOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from organization GET handler")
			}

			org, err := selectOrg(ctx, dbc, input.Org, ad)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrNotFound) {
					return nil, huma.Error404NotFound(orgNotFound)
				}
				logger.Err(err).Msg("unable to query organization")
				return nil, apiError(err)
			}
			return &orgOutput{Body: org}, nil
		})

		huma.Get(api, "/v1/orgs/{org}/client-credentials", func(ctx context.Context, input *struct {
			Org string `path:"org" example:"1" doc:"Organization ID or name" minLength:"1" maxLength:"63"`
		},
		) (*orgClientCredentialsOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from organization client tokens GET handler")
			}

			safeOrgClientCredentials, err := selectSafeOrgClientCredentials(ctx, dbc, input.Org, ad)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrNotFound) {
					return nil, huma.Error404NotFound(orgClientCredentialsNotFound)
				}
				logger.Err(err).Msg("unable to query organization client credentials")
				return nil, apiError(err)
			}
			resp := &orgClientCredentialsOutput{}

			resp.Body = safeOrgClientCredentials
			return resp, nil
		})

		postOrgClientTokensPath := "/v1/orgs/{org}/client-credentials" // #nosec G101 -- Not a hardcoded credential
		huma.Register(
			api,
			huma.Operation{
				OperationID:   huma.GenerateOperationID(http.MethodPost, postOrgClientTokensPath, &newOrgClientCredentialOutput{}),
				Summary:       huma.GenerateSummary(http.MethodPost, postOrgClientTokensPath, &newOrgClientCredentialOutput{}),
				Method:        http.MethodPost,
				Path:          postOrgClientTokensPath,
				DefaultStatus: http.StatusCreated,
			},
			func(ctx context.Context, input *struct {
				Org  string `path:"org" example:"1" doc:"Organization ID or name" minLength:"1" maxLength:"63"`
				Body struct {
					Name        string `json:"name" example:"my-token" doc:"Name for the token, must be a valid DNS label" minLength:"1" maxLength:"63" pattern:"^[a-z]([-a-z0-9]*[a-z0-9])?$" patternDescription:"valid DNS label"`
					Description string `json:"description" example:"Some description" doc:"Description for the token" minLength:"1" maxLength:"100"`
				}
			},
			) (*newOrgClientCredentialOutput, error) {
				logger := zlog.Ctx(ctx)

				ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
				if !ok {
					return nil, errors.New("unable to read auth data from organization POST handler")
				}

				newOrgClientCred, err := insertOrgClientCredential(ctx, logger, dbc, input.Body.Name, input.Body.Description, input.Org, ad, kcClientManager, encryptionClientCredAEAD)
				if err != nil {
					switch {
					case errors.Is(err, cdnerrors.ErrNotFound):
						return nil, huma.Error404NotFound(orgClientCredentialsNotFound)
					case errors.Is(err, cdnerrors.ErrAlreadyExists):
						return nil, huma.Error409Conflict("client credential already exists")
					case errors.Is(err, cdnerrors.ErrCheckViolation):
						return nil, huma.Error422UnprocessableEntity("invalid client credential data")
					}
					logger.Err(err).Msg("unable to add client credential")
					return nil, apiError(err)
				}
				resp := &newOrgClientCredentialOutput{}
				resp.Body = newOrgClientCred
				return resp, nil
			},
		)

		postReEncryptOrgClientRegistrationTokens := "/v1/re-encrypt-org-client-registration-tokens" // #nosec G101 -- Not a hardcoded credential
		huma.Register(
			api,
			huma.Operation{
				OperationID:   huma.GenerateOperationID(http.MethodPost, postReEncryptOrgClientRegistrationTokens, &reEncryptOrgClientCredentialsOutput{}),
				Summary:       huma.GenerateSummary(http.MethodPost, postReEncryptOrgClientRegistrationTokens, &reEncryptOrgClientCredentialsOutput{}),
				Method:        http.MethodPost,
				Path:          postReEncryptOrgClientRegistrationTokens,
				DefaultStatus: http.StatusOK,
			},
			func(ctx context.Context, _ *struct{},
			) (*reEncryptOrgClientCredentialsOutput, error) {
				logger := zlog.Ctx(ctx)

				ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
				if !ok {
					return nil, errors.New("unable to read auth data for org client cred reg tokens re-encryption POST handler")
				}

				reEncryptRes, err := reEncryptOrgClientCredentials(ctx, logger, dbc, ad, clientCredAEADs)
				if err != nil {
					switch {
					case errors.Is(err, cdnerrors.ErrForbidden):
						return nil, huma.Error403Forbidden("only superusers can re-encrypt client registration tokens")
					case errors.Is(err, cdnerrors.ErrReEncryptionMissingPassword):
						return nil, huma.Error500InternalServerError("must have at least two encryption passwords in server config")
					case errors.Is(err, cdnerrors.ErrReEncryptionFailed):
						// In this specific error we
						// still get a filled in result
						// so we can display counters.
						logger.Error().Int64("total", reEncryptRes.TotalTokens).Int64("updated", reEncryptRes.UpdatedTokens).Int64("skipped", reEncryptRes.SkippedTokens).Int64("failed", reEncryptRes.FailedTokens).Msg("at least one re-encryption attempt failed")
						return nil, huma.Error500InternalServerError(
							fmt.Sprintf(
								"%s: total=%d, updated=%d, skipped=%d, failed=%d",
								cdnerrors.ErrReEncryptionFailed,
								reEncryptRes.TotalTokens,
								reEncryptRes.UpdatedTokens,
								reEncryptRes.SkippedTokens,
								reEncryptRes.FailedTokens,
							),
						)
					}
					logger.Err(err).Msg("unable to re-encrypt client credential registration tokens")
					return nil, apiError(err)
				}

				resp := &reEncryptOrgClientCredentialsOutput{}
				resp.Body = reEncryptRes
				return resp, nil
			},
		)

		huma.Delete(api, "/v1/orgs/{org}/client-credentials/{client-credential}", func(ctx context.Context, input *struct {
			Org              string `path:"org" example:"1" doc:"Organization ID or name" minLength:"1" maxLength:"63"`
			ClientCredential string `path:"client-credential" example:"1" doc:"Client credentials ID or name" minLength:"1" maxLength:"63"`
		},
		) (*struct{}, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from org client-credentials DELETE handler")
			}

			_, err := deleteOrgClientCredential(ctx, logger, dbc, clientCredAEADs, ad, kcClientManager, input.Org, input.ClientCredential)
			if err != nil {
				logger.Err(err).Msg("unable to delete client-credential")
				switch {
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(orgClientCredentialsNotFound)
				default:
					return nil, apiError(err)
				}
			}

			return nil, nil
		})

		huma.Get(api, "/v1/domains", func(ctx context.Context, input *struct {
			Org string `query:"org" example:"1" doc:"Organization ID or name" minLength:"1" maxLength:"63"`
		},
		) (*orgDomainsOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from domains GET handler")
			}

			domains, err := selectDomains(ctx, dbc, ad, input.Org)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrNotFound) {
					return nil, huma.Error404NotFound(orgNotFound)
				}
				logger.Err(err).Msg("unable to query organization")
				return nil, apiError(err)
			}
			resp := &orgDomainsOutput{}
			resp.Body = domains
			return resp, nil
		})

		huma.Delete(api, "/v1/domains/{domain}", func(ctx context.Context, input *struct {
			Domain string `path:"domain" example:"1" doc:"Domain ID or FQDN" minLength:"1" maxLength:"253"`
			Org    string `query:"org" example:"my-org" doc:"Organization ID or name, required if the FQDN is used in several organizations" minLength:"1" maxLength:"63"`
		},
		) (*struct{}, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from domain DELETE handler")
			}

			_, err := deleteDomain(ctx, logger, dbc, ad, input.Domain, input.Org)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrNotFound) {
					return nil, huma.Error404NotFound("domain not found")
				} else if errors.Is(err, cdnerrors.ErrForbidden) {
					return nil, huma.Error403Forbidden("access to this domain is not allowed")
				}
				logger.Err(err).Msg("unable to delete domain")
				return nil, apiError(err)
			}

			return nil, nil
		})

		huma.Post(api, "/v1/domains/{domain}/retire", func(ctx context.Context, input *struct {
			Domain string `path:"domain" example:"1" doc:"Domain ID or FQDN" minLength:"1" maxLength:"253"`
			Org    string `query:"org" example:"my-org" doc:"Organization ID or name, required if the FQDN is used in several organizations" minLength:"1" maxLength:"63"`
		},
		) (*struct{}, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from domain retire handler")
			}

			_, err := retireDomain(ctx, logger, dbc, ad, input.Domain, input.Org)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrNotFound) {
					return nil, huma.Error404NotFound("domain not found")
				} else if errors.Is(err, cdnerrors.ErrForbidden) {
					return nil, huma.Error403Forbidden("access to this domain is not allowed")
				}
				logger.Err(err).Msg("unable to retire domain")
				return nil, apiError(err)
			}

			return nil, nil
		})

		postDomainsPath := "/v1/domains"
		huma.Register(
			api,
			huma.Operation{
				OperationID:   huma.GenerateOperationID(http.MethodPost, postDomainsPath, &orgDomainOutput{}),
				Summary:       huma.GenerateSummary(http.MethodPost, postDomainsPath, &orgDomainOutput{}),
				Method:        http.MethodPost,
				Path:          postDomainsPath,
				DefaultStatus: http.StatusCreated,
			},
			func(ctx context.Context, input *struct {
				Org  string `query:"org" example:"1" doc:"Organization ID or name" minLength:"1" maxLength:"63"`
				Body struct {
					FQDN string `json:"fqdn" example:"example.com" doc:"Domain FQDN" minLength:"1" maxLength:"253"`
				}
			},
			) (*orgDomainOutput, error) {
				logger := zlog.Ctx(ctx)
				var err error

				input.Body.FQDN, err = canonicalizeDomain(input.Body.FQDN)
				if err != nil {
					return nil, huma.Error422UnprocessableEntity("the DNS name is not valid")
				}

				ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
				if !ok {
					return nil, errors.New("unable to read auth data from domains POST handler")
				}

				domain, err := insertDomain(ctx, logger, dbc, input.Body.FQDN, &input.Org, ad)
				if err != nil {
					switch {
					case errors.Is(err, cdnerrors.ErrNotFound):
						return nil, huma.Error404NotFound(orgNotFound)
					case errors.Is(err, cdnerrors.ErrAlreadyExists):
						return nil, huma.Error409Conflict("domain already exists")
					case errors.Is(err, cdnerrors.ErrUnprocessable):
						return nil, huma.Error422UnprocessableEntity("missing required params")
					}
					logger.Err(err).Msg("unable to add domain")
					return nil, apiError(err)
				}
				resp := &orgDomainOutput{}
				resp.Body = domain
				return resp, nil
			},
		)

		huma.Get(api, "/v1/services/{service}/ips", func(ctx context.Context, input *struct {
			Service string `path:"service" example:"1" doc:"Service ID or name" minLength:"1" maxLength:"63"`
			Org     string `query:"org" example:"1" doc:"Organization ID or name" minLength:"1" maxLength:"63"`
		},
		) (*orgIPsOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from services GET handler")
			}

			oAddrs, err := selectServiceIPs(ctx, dbc, input.Service, input.Org, ad)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrNotFound) {
					return nil, huma.Error404NotFound("service IPs not found")
				}
				logger.Err(err).Msg("unable to query organization ips")
				return nil, apiError(err)
			}
			resp := &orgIPsOutput{}
			resp.Body = oAddrs
			return resp, nil
		})

		// We want to set a custom DefaultStatus, that is why we are not just using huma.Post().
		postOrgsPath := "/v1/orgs"
		huma.Register(
			api,
			huma.Operation{
				OperationID:   huma.GenerateOperationID(http.MethodPost, postOrgsPath, &orgOutput{}),
				Summary:       huma.GenerateSummary(http.MethodPost, postOrgsPath, &orgOutput{}),
				Method:        http.MethodPost,
				Path:          postOrgsPath,
				DefaultStatus: http.StatusCreated,
			},
			func(ctx context.Context, input *struct {
				Body struct {
					Name             string `json:"name" example:"my-org" doc:"Organization name" minLength:"1" maxLength:"63" pattern:"^[a-z]([-a-z0-9]*[a-z0-9])?$" patternDescription:"valid DNS label"`
					ServiceQuota     *int64 `json:"service_quota,omitempty" example:"1" doc:"Service quota for the organization" minimum:"0"`
					DomainQuota      *int64 `json:"domain_quota,omitempty" example:"5" doc:"Domain quota for the organization" minimum:"0"`
					ClientTokenQuota *int64 `json:"client_token_quota,omitempty" example:"10" doc:"Client token quota for the organization" minimum:"0"`
				}
			},
			) (*orgOutput, error) {
				logger := zlog.Ctx(ctx)

				ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
				if !ok {
					return nil, errors.New("unable to read auth data from organization POST handler")
				}

				org, err := insertOrg(ctx, dbc, input.Body.Name, input.Body.ServiceQuota, input.Body.DomainQuota, input.Body.ClientTokenQuota, ad)
				if err != nil {
					switch {
					case errors.Is(err, cdnerrors.ErrForbidden):
						return nil, huma.Error403Forbidden(notAllowedToAddResource)
					case errors.Is(err, cdnerrors.ErrAlreadyExists):
						return nil, huma.Error409Conflict("organization already exists")
					case errors.Is(err, cdnerrors.ErrCheckViolation):
						return nil, huma.Error422UnprocessableEntity("invalid organization data")
					}
					logger.Err(err).Msg("unable to add organization")
					return nil, apiError(err)
				}
				return &orgOutput{Body: org}, nil
			},
		)

		huma.Put(api, apiV1OrgPath, func(ctx context.Context, input *struct {
			Org  string `path:"org" example:"my-org" doc:"Organization ID or name" minLength:"1" maxLength:"63"`
			Body struct {
				Name             string `json:"name" example:"my-org" doc:"Organization name" minLength:"1" maxLength:"63" pattern:"^[a-z]([-a-z0-9]*[a-z0-9])?$" patternDescription:"valid DNS label"`
				ServiceQuota     int64  `json:"service_quota" example:"1" doc:"Service quota for the organization" minimum:"0"`
				DomainQuota      int64  `json:"domain_quota" example:"5" doc:"Domain quota for the organization" minimum:"0"`
				ClientTokenQuota int64  `json:"client_token_quota" example:"10" doc:"Client token quota for the organization" minimum:"0"`
			}
		},
		) (*orgOutput, error) {
			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from organization PUT handler")
			}

			org, err := updateOrg(ctx, dbc, ad, input.Org, input.Body.Name, input.Body.ServiceQuota, input.Body.DomainQuota, input.Body.ClientTokenQuota)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden("not allowed to modify resource")
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(orgNotFound)
				case errors.Is(err, cdnerrors.ErrAlreadyExists):
					return nil, huma.Error409Conflict("organization already exists")
				case errors.Is(err, cdnerrors.ErrCheckViolation):
					return nil, huma.Error422UnprocessableEntity("invalid organization data")
				case errors.Is(err, cdnerrors.ErrServiceQuotaBelowUsage) || errors.Is(err, cdnerrors.ErrDomainQuotaBelowUsage) || errors.Is(err, cdnerrors.ErrClientTokenQuotaBelowUsage):
					// updateOrg joins every quota violation with
					// errors.Join, list each one in the response.
					var details []error
					if joined, ok := err.(interface{ Unwrap() []error }); ok {
						details = joined.Unwrap()
					}
					return nil, huma.Error422UnprocessableEntity("quota is below current usage", details...)
				default:
					return nil, apiError(fmt.Errorf("unable to update organization: %w", err))
				}
			}
			return &orgOutput{Body: org}, nil
		})

		huma.Delete(api, apiV1OrgPath, func(ctx context.Context, input *struct {
			Org string `path:"org" example:"my-org" doc:"Organization ID or name" minLength:"1" maxLength:"63"`
		},
		) (*struct{}, error) {
			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from organization DELETE handler")
			}

			err := deleteOrg(ctx, dbc, ad, input.Org)
			if err != nil {
				var depErr *cdnerrors.DependentsError
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden(api403DeleteString)
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(orgNotFound)
				case errors.As(err, &depErr):
					return nil, huma.Error409Conflict(depErr.Error())
				default:
					return nil, apiError(fmt.Errorf("unable to delete organization: %w", err))
				}
			}
			return nil, nil
		})

		huma.Get(api, "/v1/services", func(ctx context.Context, input *struct {
			Org string `query:"org" example:"my-org" doc:"Organization ID or name" minLength:"1" maxLength:"63"`
		},
		) (*servicesOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from services GET handler")
			}

			services, err := selectServices(ctx, dbc, ad, input.Org)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrNotFound) {
					return nil, huma.Error404NotFound(orgNotFound)
				}
				logger.Err(err).Msg("unable to query services")
				return nil, apiError(err)
			}

			resp := &servicesOutput{
				Body: services,
			}
			return resp, nil
		})

		huma.Get(api, "/v1/services/{service}", func(ctx context.Context, input *struct {
			Service string `path:"service" example:"1" doc:"Service ID or name" minLength:"1" maxLength:"63"`
			Org     string `query:"org" example:"my-org" doc:"Organization ID or name, required if service is supplied by name" minLength:"1" maxLength:"63"`
		},
		) (*serviceOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from service GET handler")
			}

			services, err := selectService(ctx, dbc, input.Org, input.Service, ad)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrNotFound) {
					return nil, huma.Error404NotFound(serviceNotFound)
				}
				logger.Err(err).Msg("unable to query service by ID")
				return nil, apiError(err)
			}

			resp := &serviceOutput{
				Body: services,
			}
			return resp, nil
		})

		huma.Delete(api, "/v1/services/{service}", func(ctx context.Context, input *struct {
			Service string `path:"service" example:"my-service" doc:"Service ID or name" minLength:"1" maxLength:"63"`
			Org     string `query:"org" example:"my-org" doc:"Organization ID or name, required if service is supplied by name" minLength:"1" maxLength:"63"`
			Confirm string `query:"confirm" example:"my-service" doc:"Must equal the service name; deletion is refused otherwise" minLength:"1" maxLength:"63"`
		},
		) (*struct{}, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from service DELETE handler")
			}

			_, err := deleteService(ctx, logger, dbc, input.Org, input.Service, input.Confirm, ad)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden("service deletion requires an operator; disable the service instead")
				case errors.Is(err, cdnerrors.ErrServiceNotDisabled):
					return nil, huma.Error409Conflict("service must be disabled before it can be deleted")
				case errors.Is(err, cdnerrors.ErrConfirmNameMismatch):
					return nil, huma.Error422UnprocessableEntity("confirm must equal the service name")
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(serviceNotFound)
				}
				logger.Err(err).Msg("unable to delete service")
				return nil, apiError(err)
			}

			return nil, nil
		})

		huma.Put(api, "/v1/services/{service}/disabled", func(ctx context.Context, input *struct {
			Service string `path:"service" example:"my-service" doc:"Service ID or name" minLength:"1" maxLength:"63"`
			Org     string `query:"org" example:"my-org" doc:"Organization ID or name, required if service is supplied by name" minLength:"1" maxLength:"63"`
			Body    struct {
				Disabled bool `json:"disabled" example:"true" doc:"Disable the service, removing it from all node configs while keeping its configuration, IP addresses and quota slot"`
			}
		},
		) (*struct{}, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from service disabled PUT handler")
			}

			err := setServiceDisabled(ctx, ad, dbc, input.Org, input.Service, input.Body.Disabled)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(serviceNotFound)
				}
				logger.Err(err).Msg("unable to set service disabled state")
				return nil, apiError(err)
			}

			return nil, nil
		})

		huma.Put(api, "/v1/services/{service}/version-quota", func(ctx context.Context, input *struct {
			Service string `path:"service" example:"my-service" doc:"Service ID or name" minLength:"1" maxLength:"63"`
			Org     string `query:"org" example:"my-org" doc:"Organization ID or name, required if service is supplied by name" minLength:"1" maxLength:"63"`
			Body    struct {
				VersionQuota int64 `json:"version_quota" example:"1000" minimum:"0" doc:"Maximum number of versions allowed for the service"`
			}
		},
		) (*struct{}, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from service version quota PUT handler")
			}

			err := setServiceVersionQuota(ctx, ad, dbc, input.Org, input.Service, input.Body.VersionQuota)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden(api403String)
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(serviceNotFound)
				case errors.Is(err, cdnerrors.ErrServiceVersionQuotaBelowUsage):
					// A client mistake, not a server failure: report the
					// counts wrapped around the sentinel and do not log it
					// as an error.
					return nil, huma.Error422UnprocessableEntity(err.Error())
				}
				logger.Err(err).Msg("unable to set service version quota")
				return nil, apiError(err)
			}

			return nil, nil
		})

		postServicesPath := "/v1/services"
		huma.Register(
			api,
			huma.Operation{
				OperationID:   huma.GenerateOperationID(http.MethodPost, postServicesPath, &serviceOutput{}),
				Summary:       huma.GenerateSummary(http.MethodPost, postServicesPath, &serviceOutput{}),
				Method:        http.MethodPost,
				Path:          postServicesPath,
				DefaultStatus: http.StatusCreated,
			},
			func(ctx context.Context, input *struct {
				Body struct {
					Name string `json:"name" example:"my-service" doc:"Service name" minLength:"1" maxLength:"63" pattern:"^[a-z]([-a-z0-9]*[a-z0-9])?$" patternDescription:"valid DNS label"`
					Org  string `json:"org" example:"my-org" doc:"Name or ID of organization" minLength:"1" maxLength:"63"`
				}
			},
			) (*serviceOutput, error) {
				logger := zlog.Ctx(ctx)

				ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
				if !ok {
					return nil, errors.New("unable to read auth data from service POST handler")
				}

				service, err := insertService(ctx, logger, dbc, input.Body.Name, &input.Body.Org, ad)
				if err != nil {
					var ipAllocErr *cdnerrors.IPAllocationError
					switch {
					case errors.Is(err, cdnerrors.ErrUnprocessable):
						return nil, huma.Error422UnprocessableEntity("unable to parse request to add service")
					case errors.Is(err, cdnerrors.ErrAlreadyExists):
						return nil, huma.Error409Conflict("service already exists")
					case errors.Is(err, cdnerrors.ErrServiceQuotaHit):
						// Expected error, so not logged as a failure
						return nil, apiError(err)
					case errors.Is(err, cdnerrors.ErrCheckViolation):
						return nil, huma.Error422UnprocessableEntity("invalid service data")
					case errors.As(err, &ipAllocErr):
						return nil, huma.Error422UnprocessableEntity(ipAllocErr.Error())
					}
					logger.Err(err).Msg("unable to add service")
					return nil, apiError(err)
				}
				resp := &serviceOutput{}
				resp.Body = service
				return resp, nil
			},
		)

		huma.Get(api, "/v1/services/{service}/service-versions", func(ctx context.Context, input *struct {
			Service string `path:"service" doc:"Service name or ID" minLength:"1" maxLength:"63"`
			Org     string `query:"org" example:"org1" doc:"Name or ID of organization, required if service is supplied by name" minLength:"1" maxLength:"63"`
		},
		) (*serviceVersionsOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from service-versions GET handler")
			}

			serviceVersions, _, _, err := selectServiceVersions(ctx, dbc, ad, input.Service, input.Org)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrNotFound) {
					return nil, huma.Error404NotFound(serviceNotFound)
				}
				logger.Err(err).Msg("unable to query service-versions")
				return nil, apiError(err)
			}

			resp := &serviceVersionsOutput{
				Body: serviceVersions,
			}
			return resp, nil
		})

		postServiceVersionsPath := "/v1/services/{service}/service-versions"
		huma.Register(
			api,
			huma.Operation{
				OperationID:   huma.GenerateOperationID(http.MethodPost, postServiceVersionsPath, &serviceVersionCreateOutput{}),
				Summary:       huma.GenerateSummary(http.MethodPost, postServiceVersionsPath, &serviceVersionCreateOutput{}),
				Description:   "Creates a service version (201). If the submitted content is identical to an existing version of the service, no version is created and that version is returned instead (200), activated first if active is set. The description is not part of the content and is not changed on the existing version.",
				Method:        http.MethodPost,
				Path:          postServiceVersionsPath,
				DefaultStatus: http.StatusCreated,
				Responses: map[string]*huma.Response{
					strconv.Itoa(http.StatusOK): {
						Description: "Identical to an existing version, which is returned",
						Content: map[string]*huma.MediaType{
							"application/json": {Schema: api.OpenAPI().Components.Schemas.Schema(reflect.TypeFor[cdntypes.ServiceVersion](), true, "")},
						},
					},
				},
			},
			func(ctx context.Context, input *struct {
				Service string `path:"service" doc:"Service name or ID" minLength:"1" maxLength:"63"`
				Body    struct {
					VCLTemplate             string                                 `json:"vcl_template" doc:"Complete VCL template with macro injection points" minLength:"1" maxLength:"1048576"`
					Org                     string                                 `json:"org" example:"org1" doc:"Name or ID of organization" minLength:"1" maxLength:"63"`
					Domains                 []cdntypes.DomainString                `json:"domains" doc:"List of domains handled by the service" minItems:"1" maxItems:"10"`
					ConditionalOriginGroups []cdntypes.InputConditionalOriginGroup `json:"conditional_origin_groups,omitempty" doc:"Ordered conditional origin groups; list order is selection priority" maxItems:"10"`
					DefaultOriginGroup      cdntypes.InputDefaultOriginGroup       `json:"default_origin_group" doc:"Fallback origin group used when no condition matches"`
					Active                  bool                                   `json:"active,omitempty" doc:"If the submitted config should be activated or not"`
					Description             string                                 `json:"description,omitempty" doc:"Description of the service version" maxLength:"512"`
				}
			},
			) (*serviceVersionCreateOutput, error) {
				logger := zlog.Ctx(ctx)

				ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
				if !ok {
					return nil, errors.New("unable to read auth data from service version POST handler")
				}

				serviceVersionInsertRes, err := insertServiceVersion(ctx, logger, confTemplates, ad, dbc, vclValidator, input.Body.Org, input.Service, input.Body.Domains, input.Body.ConditionalOriginGroups, input.Body.DefaultOriginGroup, input.Body.Active, input.Body.VCLTemplate, input.Body.Description)
				if err != nil {
					switch {
					case errors.Is(err, cdnerrors.ErrUnprocessable):
						return nil, huma.Error422UnprocessableEntity("unable to parse request to add service version")
					case errors.Is(err, cdnerrors.ErrAlreadyExists):
						if doe, ok := errors.AsType[*cdnerrors.DuplicateOriginError](err); ok {
							return nil, huma.Error422UnprocessableEntity(doe.Error())
						}
						return nil, huma.Error409Conflict("service version already exists")
					case errors.Is(err, cdnerrors.ErrCheckViolation):
						return nil, huma.Error422UnprocessableEntity("invalid origin group or origin data")
					case errors.Is(err, cdnerrors.ErrNotFound):
						return nil, huma.Error404NotFound(serviceNotFound)
					case errors.Is(err, cdnerrors.ErrUnknownDomain):
						if ude, ok := errors.AsType[*cdnerrors.UnknownDomainError](err); ok {
							return nil, huma.Error422UnprocessableEntity(ude.UserMessage())
						}
						return nil, huma.Error422UnprocessableEntity("domain name(s) unknown or unverified")
					case errors.Is(err, cdnerrors.ErrInvalidVCL):
						if ve, ok := errors.AsType[*cdnerrors.VCLValidationError](err); ok {
							return nil, huma.Error422UnprocessableEntity(ve.Details)
						}
						return nil, huma.Error422UnprocessableEntity("VCL validation failed without details")
					case errors.Is(err, cdnerrors.ErrServiceVersionQuotaHit):
						// Expected error, so not logged as a failure
						return nil, apiError(err)
					}
					logger.Err(err).Msg("unable to add service version")
					return nil, apiError(err)
				}
				resp := &serviceVersionCreateOutput{Status: http.StatusCreated}
				if serviceVersionInsertRes.existing {
					resp.Status = http.StatusOK
				}
				resp.Body.ID = serviceVersionInsertRes.versionID
				resp.Body.Version = serviceVersionInsertRes.version
				resp.Body.Active = serviceVersionInsertRes.active
				resp.Body.Description = serviceVersionInsertRes.description
				return resp, nil
			},
		)

		huma.Put(api, "/v1/services/{service}/service-versions/{version}/active", func(ctx context.Context, input *struct {
			Service string `path:"service" example:"my-service" doc:"Service ID or name" minLength:"1" maxLength:"63"`
			Org     string `query:"org" example:"my-org" doc:"Organization ID or name" minLength:"1" maxLength:"63"`
			Version int64  `path:"version" example:"1" doc:"The service version to activate"`
			Body    struct {
				Active bool `json:"active" example:"true" doc:"If the version should be active (must be true)"`
			}
		},
		) (*struct{}, error) {
			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from service version active PUT handler")
			}

			if !input.Body.Active {
				return nil, huma.Error422UnprocessableEntity("active must be true")
			}

			err := activateServiceVersion(ctx, ad, dbc, input.Org, input.Service, input.Version)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(serviceVersionNotFound)
				}
				return nil, apiError(fmt.Errorf("unable to update active version: %w", err))
			}
			return nil, nil
		})

		huma.Get(api, "/v1/services/{service}/service-versions/{version}/vcl", func(ctx context.Context, input *struct {
			Service string `path:"service" doc:"Service name or ID" minLength:"1" maxLength:"63"`
			Org     string `query:"org" example:"org1" doc:"Name or ID of organization, required if service is supplied by name" minLength:"1" maxLength:"63"`
			Version int64  `path:"version" example:"1" doc:"The service version to get VCL for"`
		},
		) (*serviceVersionVCLOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from service-versions GET handler")
			}

			svc, err := getServiceVersionConfig(ctx, dbc, ad, input.Org, input.Service, input.Version)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(serviceVersionNotFound)
				}
				logger.Err(err).Msg("unable to query service-versions/{version}/vcl")
				return nil, apiError(err)
			}

			vcl, err := generateCompleteVcl(confTemplates, svc.OriginGroups, svc.Origins, svc.VCLTemplate)
			if err != nil {
				logger.Err(err).Msg("unable to convert service version config to VCL")
				return nil, apiError(err)
			}

			rBody := cdntypes.ServiceVersionVCL{
				ServiceVersion: svc.ServiceVersion,
				VCL:            vcl,
			}

			resp := &serviceVersionVCLOutput{
				Body: rBody,
			}
			return resp, nil
		})

		huma.Get(api, "/v1/cache-node-configs/{node}", func(ctx context.Context, input *struct {
			CacheNode string `path:"node" doc:"Node name or ID" minLength:"1" maxLength:"63"`
		},
		) (*cacheNodeConfigOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from cache-node-configs GET handler")
			}

			cnc, err := selectCacheNodeConfig(ctx, dbc, ad, confTemplates, input.CacheNode)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden(api403String)
				case errors.Is(err, cdnerrors.ErrUnableToParseNameOrID):
					return nil, huma.Error400BadRequest("invalid node name or id")
				}
				logger.Err(err).Msg("unable to query cache-node-configs")
				return nil, apiError(err)
			}

			resp := &cacheNodeConfigOutput{
				Body: cnc,
			}

			return resp, nil
		})

		huma.Get(api, "/v1/l4lb-node-configs/{node}", func(ctx context.Context, input *struct {
			L4LBNode string `path:"node" doc:"Node name or ID" minLength:"1" maxLength:"63"`
		},
		) (*l4lbNodeConfigOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from l4lb-node-configs GET handler")
			}

			lnc, err := selectL4LBNodeConfig(ctx, dbc, ad, input.L4LBNode)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden(api403String)
				case errors.Is(err, cdnerrors.ErrUnableToParseNameOrID):
					return nil, huma.Error400BadRequest("invalid node name or id")
				}
				logger.Err(err).Msg("unable to query l4lb-version-configs")
				return nil, apiError(err)
			}

			resp := &l4lbNodeConfigOutput{
				Body: lnc,
			}

			return resp, nil
		})

		huma.Get(api, "/v1/ip-networks", func(ctx context.Context, input *struct {
			Family string `query:"family" example:"4" doc:"Network IP family to limit query to" enum:"4,6"` // is string instead of int to make enum work
		},
		) (*ipNetworksOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from networks GET handler")
			}

			family := 0

			if input.Family != "" {
				var err error
				family, err = strconv.Atoi(input.Family)
				if err != nil {
					return nil, huma.Error422UnprocessableEntity("unable to parse family string to int")
				}
			}

			networks, err := selectNetworks(ctx, dbc, ad, family)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrForbidden) {
					return nil, huma.Error403Forbidden(api403String)
				}
				logger.Err(err).Msg("unable to query IP networks")
				return nil, apiError(err)
			}

			resp := &ipNetworksOutput{
				Body: networks,
			}
			return resp, nil
		})

		postNetworksPath := "/v1/ip-networks"
		huma.Register(
			api,
			huma.Operation{
				OperationID:   huma.GenerateOperationID(http.MethodPost, postNetworksPath, &ipNetworkOutput{}),
				Summary:       huma.GenerateSummary(http.MethodPost, postNetworksPath, &ipNetworkOutput{}),
				Method:        http.MethodPost,
				Path:          postNetworksPath,
				DefaultStatus: http.StatusCreated,
			},
			func(ctx context.Context, input *struct {
				Body struct {
					Network netip.Prefix `json:"network" doc:"A IPv4 or IPv6 network prefix"`
				}
			},
			) (*ipNetworkOutput, error) {
				logger := zlog.Ctx(ctx)

				ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
				if !ok {
					return nil, errors.New("unable to read auth data from networks POST handler")
				}

				ipNet, err := insertNetwork(ctx, dbc, input.Body.Network.Masked(), ad)
				if err != nil {
					switch {
					case errors.Is(err, cdnerrors.ErrAlreadyExists):
						return nil, huma.Error409Conflict("IP network already exists")
					case errors.Is(err, cdnerrors.ErrForbidden):
						return nil, huma.Error403Forbidden("not allowed to create IP network")
					case errors.Is(err, cdnerrors.ErrCheckViolation):
						return nil, huma.Error400BadRequest("content of request is not valid for IP network")
					case errors.Is(err, cdnerrors.ErrExclutionViolation):
						return nil, huma.Error409Conflict("IP network is already covered by existing networks")
					}
					logger.Err(err).Msg("unable to add IP network")
					return nil, apiError(err)
				}
				resp := &ipNetworkOutput{Body: ipNet}
				return resp, nil
			},
		)

		huma.Delete(api, "/v1/ip-networks/{networkID}", func(ctx context.Context, input *struct {
			NetworkID string `path:"networkID" example:"00000011-0000-0000-0000-000000000001" doc:"IP network ID (UUID)" minLength:"1"`
		},
		) (*struct{}, error) {
			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from ip-network DELETE handler")
			}

			var networkID pgtype.UUID
			if err := networkID.Scan(input.NetworkID); err != nil {
				return nil, huma.Error422UnprocessableEntity("invalid IP network ID format")
			}

			_, err := deleteNetwork(ctx, dbc, ad, networkID.String())
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden(api403DeleteString)
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(ipNetworkNotFound)
				default:
					var pgErr *pgconn.PgError
					if errors.As(err, &pgErr) && pgErr.Code == pgForeignKeyViolation {
						return nil, huma.Error409Conflict("cannot delete IP network: addresses are allocated from it")
					}
					return nil, apiError(fmt.Errorf("unable to delete ip network: %w", err))
				}
			}

			return nil, nil
		})

		huma.Get(api, "/v1/cache-nodes", func(ctx context.Context, _ *struct{}) (*cacheNodesOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from cache-nodes GET handler")
			}

			cacheNodes, err := selectCacheNodes(ctx, dbc, ad)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrForbidden) {
					return nil, huma.Error403Forbidden(api403String)
				}
				logger.Err(err).Msg("unable to query for cache nodes")
				return nil, apiError(err)
			}

			resp := &cacheNodesOutput{
				Body: cacheNodes,
			}
			return resp, nil
		})

		postCacheNodesPath := "/v1/cache-nodes"
		huma.Register(
			api,
			huma.Operation{
				OperationID:   huma.GenerateOperationID(http.MethodPost, postCacheNodesPath, &cacheNodeOutput{}),
				Summary:       huma.GenerateSummary(http.MethodPost, postCacheNodesPath, &cacheNodeOutput{}),
				Method:        http.MethodPost,
				Path:          postCacheNodesPath,
				DefaultStatus: http.StatusCreated,
			},
			func(ctx context.Context, input *cacheNodePostInput) (*cacheNodeOutput, error) {
				logger := zlog.Ctx(ctx)

				ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
				if !ok {
					return nil, errors.New("unable to read auth data from cache-node POST handler")
				}

				var maintenance bool
				if input.Body.Maintenance == nil {
					maintenance = true
				} else {
					maintenance = *input.Body.Maintenance
				}

				// Convert our Huma workaround address type to real netip.Addr
				addresses := []netip.Addr{}
				for _, address := range input.Body.Addresses {
					addresses = append(addresses, netip.Addr(address))
				}
				slices.SortFunc(addresses, netip.Addr.Compare)
				addresses = slices.Compact(addresses)

				cacheNode, err := createCacheNode(ctx, dbc, ad, input.Body.Name, input.Body.Description, addresses, maintenance)
				if err != nil {
					var addrErr *cdnerrors.AddressConflictError
					switch {
					case errors.Is(err, cdnerrors.ErrForbidden):
						return nil, huma.Error403Forbidden(notAllowedToAddResource)
					case errors.As(err, &addrErr):
						return nil, huma.Error409Conflict(addrErr.Error())
					case errors.Is(err, cdnerrors.ErrAlreadyExists):
						return nil, huma.Error409Conflict("cache node already exists")
					case errors.Is(err, cdnerrors.ErrCheckViolation):
						return nil, huma.Error422UnprocessableEntity("invalid cache node data")
					default:
						logger.Err(err).Msg("unable to add cache node")
						return nil, apiError(err)
					}
				}
				return &cacheNodeOutput{
					Body: cacheNode,
				}, nil
			},
		)

		huma.Put(api, "/v1/cache-nodes/{cachenode}/maintenance", func(ctx context.Context, input *struct {
			CacheNode string `path:"cachenode" example:"cache-node1" doc:"Cache node ID or name" minLength:"1" maxLength:"63"`
			Body      struct {
				Maintenance bool `json:"maintenance" example:"true" doc:"Put the given cache node into maintenance mode"`
			}
		},
		) (*struct{}, error) {
			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from cache-nodes maintenance PUT handler")
			}

			err := setCacheNodeMaintenance(ctx, ad, dbc, input.CacheNode, input.Body.Maintenance)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrForbidden) {
					return nil, huma.Error403Forbidden("not allowed to modify resource")
				}
				return nil, apiError(fmt.Errorf("unable to set cache maintenance: %w", err))
			}
			return nil, nil
		})

		huma.Put(api, "/v1/cache-nodes/{cachenode}/node-group", func(ctx context.Context, input *struct {
			CacheNode string `path:"cachenode" example:"cache-node1" doc:"Cache node ID or name" minLength:"1" maxLength:"63"`
			Body      struct {
				NodeGroup string `json:"node-group" example:"some-node-group" doc:"Put the cache node in the given node group by name or ID"`
			}
		},
		) (*struct{}, error) {
			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from cache-nodes node group PUT handler")
			}

			err := setCacheNodeGroup(ctx, ad, dbc, input.CacheNode, input.Body.NodeGroup)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden("not allowed to modify resource")
				case errors.Is(err, pgx.ErrNoRows):
					return nil, huma.Error422UnprocessableEntity("unable to find resources")
				}
				return nil, apiError(fmt.Errorf("unable to set cache node group: %w", err))
			}
			return nil, nil
		})

		huma.Get(api, "/v1/l4lb-nodes", func(ctx context.Context, _ *struct{}) (*l4lbNodesOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from l4lb-nodes GET handler")
			}

			l4lbNodes, err := selectL4LBNodes(ctx, dbc, ad)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrForbidden) {
					return nil, huma.Error403Forbidden(api403String)
				}
				logger.Err(err).Msg("unable to query for l4lb nodes")
				return nil, apiError(err)
			}

			resp := &l4lbNodesOutput{
				Body: l4lbNodes,
			}
			return resp, nil
		})

		postL4LBNodesPath := "/v1/l4lb-nodes"
		huma.Register(
			api,
			huma.Operation{
				OperationID:   huma.GenerateOperationID(http.MethodPost, postL4LBNodesPath, &l4lbNodeOutput{}),
				Summary:       huma.GenerateSummary(http.MethodPost, postL4LBNodesPath, &l4lbNodeOutput{}),
				Method:        http.MethodPost,
				Path:          postL4LBNodesPath,
				DefaultStatus: http.StatusCreated,
			},
			func(ctx context.Context, input *l4lbNodePostInput) (*l4lbNodeOutput, error) {
				logger := zlog.Ctx(ctx)

				ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
				if !ok {
					return nil, errors.New("unable to read auth data from l4lb-node POST handler")
				}

				var maintenance bool
				if input.Body.Maintenance == nil {
					maintenance = true
				} else {
					maintenance = *input.Body.Maintenance
				}

				// Convert our Huma workaround address type to real netip.Addr
				addresses := []netip.Addr{}
				for _, address := range input.Body.Addresses {
					addresses = append(addresses, netip.Addr(address))
				}
				slices.SortFunc(addresses, netip.Addr.Compare)
				addresses = slices.Compact(addresses)

				l4lbNode, err := createL4LBNode(ctx, dbc, ad, input.Body.Name, input.Body.Description, addresses, maintenance)
				if err != nil {
					var addrErr *cdnerrors.AddressConflictError
					switch {
					case errors.Is(err, cdnerrors.ErrForbidden):
						return nil, huma.Error403Forbidden(notAllowedToAddResource)
					case errors.As(err, &addrErr):
						return nil, huma.Error409Conflict(addrErr.Error())
					case errors.Is(err, cdnerrors.ErrAlreadyExists):
						return nil, huma.Error409Conflict("l4lb node already exists")
					case errors.Is(err, cdnerrors.ErrCheckViolation):
						return nil, huma.Error422UnprocessableEntity("invalid l4lb node data")
					default:
						logger.Err(err).Msg("unable to add l4lb node")
						return nil, apiError(err)
					}
				}
				return &l4lbNodeOutput{
					Body: l4lbNode,
				}, nil
			},
		)

		huma.Put(api, "/v1/l4lb-nodes/{l4lbnode}/maintenance", func(ctx context.Context, input *struct {
			L4LBNode string `path:"l4lbnode" example:"l4lb-node1" doc:"L4LB node ID or name" minLength:"1" maxLength:"63"`
			Body     struct {
				Maintenance bool `json:"maintenance" example:"true" doc:"Put the given l4lb node into maintenance mode"`
			}
		},
		) (*struct{}, error) {
			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from l4lb-nodes maintenance PUT handler")
			}

			err := setL4LBNodeMaintenance(ctx, ad, dbc, input.L4LBNode, input.Body.Maintenance)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrForbidden) {
					return nil, huma.Error403Forbidden("not allowed to modify resource")
				}
				return nil, apiError(fmt.Errorf("unable to set l4lb maintenance: %w", err))
			}
			return nil, nil
		})

		huma.Put(api, "/v1/l4lb-nodes/{l4lbnode}/node-group", func(ctx context.Context, input *struct {
			L4LBNode string `path:"l4lbnode" example:"l4lb-node1" doc:"L4LB node ID or name" minLength:"1" maxLength:"63"`
			Body     struct {
				NodeGroup string `json:"node-group" example:"some-node-group" doc:"Put the given l4lb node in the given node group by name or ID"`
			}
		},
		) (*struct{}, error) {
			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from l4lb-nodes node group PUT handler")
			}

			err := setL4LBNodeGroup(ctx, ad, dbc, input.L4LBNode, input.Body.NodeGroup)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden("not allowed to modify resource")
				case errors.Is(err, pgx.ErrNoRows):
					return nil, huma.Error422UnprocessableEntity("unable to find resources")
				}
				return nil, apiError(fmt.Errorf("unable to set l4lb node group: %w", err))
			}
			return nil, nil
		})

		huma.Get(api, "/v1/node-groups", func(ctx context.Context, _ *struct{},
		) (*nodeGroupsOutput, error) {
			logger := zlog.Ctx(ctx)

			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from node-groups GET handler")
			}

			nodeGroups, err := selectNodeGroups(ctx, dbc, ad)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden(api403String)
				}
				logger.Err(err).Msg("unable to query node-groups")
				return nil, apiError(err)
			}

			resp := &nodeGroupsOutput{
				Body: nodeGroups,
			}
			return resp, nil
		})

		postNodeGroupsPath := "/v1/node-groups"
		huma.Register(
			api,
			huma.Operation{
				OperationID:   huma.GenerateOperationID(http.MethodPost, postNodeGroupsPath, &nodeGroupOutput{}),
				Summary:       huma.GenerateSummary(http.MethodPost, postNodeGroupsPath, &nodeGroupOutput{}),
				Method:        http.MethodPost,
				Path:          postNodeGroupsPath,
				DefaultStatus: http.StatusCreated,
			},
			func(ctx context.Context, input *struct {
				Body struct {
					Name        string `json:"name" example:"my-node-group" doc:"name of node group" minLength:"1" maxLength:"63" pattern:"^[a-z]([-a-z0-9]*[a-z0-9])?$" patternDescription:"valid DNS label"`
					Description string `json:"description" doc:"some identifying info for the node group" minLength:"1" maxLength:"100" `
				}
			},
			) (*nodeGroupOutput, error) {
				logger := zlog.Ctx(ctx)

				ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
				if !ok {
					return nil, errors.New("unable to read auth data from node group POST handler")
				}

				nodeGroup, err := insertNodeGroup(ctx, logger, ad, dbc, input.Body.Name, input.Body.Description)
				if err != nil {
					switch {
					case errors.Is(err, cdnerrors.ErrUnprocessable):
						return nil, huma.Error422UnprocessableEntity("unable to parse request to add node group")
					case errors.Is(err, cdnerrors.ErrAlreadyExists):
						return nil, huma.Error409Conflict("node group already exists")
					case errors.Is(err, cdnerrors.ErrForbidden):
						return nil, huma.Error403Forbidden("not allowed to create this node group")
					case errors.Is(err, cdnerrors.ErrCheckViolation):
						return nil, huma.Error422UnprocessableEntity("invalid node group data")
					}
					logger.Err(err).Msg("unable to add node group")
					return nil, apiError(err)
				}
				resp := &nodeGroupOutput{}
				resp.Body = nodeGroup
				return resp, nil
			},
		)

		// PUT /v1/cache-nodes/{cachenode}
		huma.Put(api, "/v1/cache-nodes/{cachenode}", func(ctx context.Context, input *struct {
			CacheNode string `path:"cachenode" example:"cache-node1" doc:"Cache node ID or name" minLength:"1" maxLength:"63"`
			Body      nodeUpdateBody
		},
		) (*cacheNodeOutput, error) {
			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from cache-node PUT handler")
			}

			addresses := []netip.Addr{}
			for _, address := range input.Body.Addresses {
				addresses = append(addresses, netip.Addr(address))
			}
			slices.SortFunc(addresses, netip.Addr.Compare)
			addresses = slices.Compact(addresses)

			cacheNode, err := updateCacheNode(ctx, dbc, ad, input.CacheNode, input.Body.Name, input.Body.Description, addresses)
			if err != nil {
				var addrErr *cdnerrors.AddressConflictError
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden("not allowed to modify resource")
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(cacheNodeNotFound)
				case errors.As(err, &addrErr):
					return nil, huma.Error409Conflict(addrErr.Error())
				case errors.Is(err, cdnerrors.ErrAlreadyExists):
					return nil, huma.Error409Conflict("cache node already exists")
				case errors.Is(err, cdnerrors.ErrCheckViolation):
					return nil, huma.Error422UnprocessableEntity("invalid cache node data")
				default:
					return nil, apiError(fmt.Errorf("unable to update cache node: %w", err))
				}
			}
			return &cacheNodeOutput{Body: cacheNode}, nil
		})

		// DELETE /v1/cache-nodes/{cachenode}
		huma.Delete(api, "/v1/cache-nodes/{cachenode}", func(ctx context.Context, input *struct {
			CacheNode string `path:"cachenode" example:"cache-node1" doc:"Cache node ID or name" minLength:"1" maxLength:"63"`
		},
		) (*struct{}, error) {
			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from cache-node DELETE handler")
			}

			err := deleteCacheNode(ctx, dbc, ad, input.CacheNode)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden(api403DeleteString)
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(cacheNodeNotFound)
				default:
					return nil, apiError(fmt.Errorf("unable to delete cache node: %w", err))
				}
			}
			return nil, nil
		})

		// PUT /v1/l4lb-nodes/{l4lbnode}
		huma.Put(api, "/v1/l4lb-nodes/{l4lbnode}", func(ctx context.Context, input *struct {
			L4LBNode string `path:"l4lbnode" example:"l4lb-node1" doc:"L4LB node ID or name" minLength:"1" maxLength:"63"`
			Body     nodeUpdateBody
		},
		) (*l4lbNodeOutput, error) {
			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from l4lb-node PUT handler")
			}

			addresses := []netip.Addr{}
			for _, address := range input.Body.Addresses {
				addresses = append(addresses, netip.Addr(address))
			}
			slices.SortFunc(addresses, netip.Addr.Compare)
			addresses = slices.Compact(addresses)

			l4lbNode, err := updateL4LBNode(ctx, dbc, ad, input.L4LBNode, input.Body.Name, input.Body.Description, addresses)
			if err != nil {
				var addrErr *cdnerrors.AddressConflictError
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden("not allowed to modify resource")
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(l4lbNodeNotFound)
				case errors.As(err, &addrErr):
					return nil, huma.Error409Conflict(addrErr.Error())
				case errors.Is(err, cdnerrors.ErrAlreadyExists):
					return nil, huma.Error409Conflict("l4lb node already exists")
				case errors.Is(err, cdnerrors.ErrCheckViolation):
					return nil, huma.Error422UnprocessableEntity("invalid l4lb node data")
				default:
					return nil, apiError(fmt.Errorf("unable to update l4lb node: %w", err))
				}
			}
			return &l4lbNodeOutput{Body: l4lbNode}, nil
		})

		// DELETE /v1/l4lb-nodes/{l4lbnode}
		huma.Delete(api, "/v1/l4lb-nodes/{l4lbnode}", func(ctx context.Context, input *struct {
			L4LBNode string `path:"l4lbnode" example:"l4lb-node1" doc:"L4LB node ID or name" minLength:"1" maxLength:"63"`
		},
		) (*struct{}, error) {
			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from l4lb-node DELETE handler")
			}

			err := deleteL4LBNode(ctx, dbc, ad, input.L4LBNode)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden(api403DeleteString)
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(l4lbNodeNotFound)
				default:
					return nil, apiError(fmt.Errorf("unable to delete l4lb node: %w", err))
				}
			}
			return nil, nil
		})

		// PUT /v1/node-groups/{nodegroup}
		huma.Put(api, "/v1/node-groups/{nodegroup}", func(ctx context.Context, input *struct {
			NodeGroup string `path:"nodegroup" example:"node-group1" doc:"Node group ID or name" minLength:"1" maxLength:"63"`
			Body      struct {
				Name        string `json:"name" example:"node-group1" doc:"name of node group" minLength:"1" maxLength:"63" pattern:"^[a-z]([-a-z0-9]*[a-z0-9])?$" patternDescription:"valid DNS label"`
				Description string `json:"description" doc:"some identifying info for the node group" minLength:"1" maxLength:"100"`
			}
		},
		) (*nodeGroupOutput, error) {
			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from node-group PUT handler")
			}

			nodeGroup, err := updateNodeGroup(ctx, dbc, ad, input.NodeGroup, input.Body.Name, input.Body.Description)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden("not allowed to modify resource")
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(nodeGroupNotFound)
				case errors.Is(err, cdnerrors.ErrAlreadyExists):
					return nil, huma.Error409Conflict("node group already exists")
				case errors.Is(err, cdnerrors.ErrCheckViolation):
					return nil, huma.Error422UnprocessableEntity("invalid node group data")
				default:
					return nil, apiError(fmt.Errorf("unable to update node group: %w", err))
				}
			}
			return &nodeGroupOutput{Body: nodeGroup}, nil
		})

		// DELETE /v1/node-groups/{nodegroup}
		huma.Delete(api, "/v1/node-groups/{nodegroup}", func(ctx context.Context, input *struct {
			NodeGroup string `path:"nodegroup" example:"node-group1" doc:"Node group ID or name" minLength:"1" maxLength:"63"`
		},
		) (*struct{}, error) {
			ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
			if !ok {
				return nil, errors.New("unable to read auth data from node-group DELETE handler")
			}

			err := deleteNodeGroup(ctx, dbc, ad, input.NodeGroup)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					return nil, huma.Error403Forbidden(api403DeleteString)
				case errors.Is(err, cdnerrors.ErrNotFound):
					return nil, huma.Error404NotFound(nodeGroupNotFound)
				default:
					var pgErr *pgconn.PgError
					if errors.As(err, &pgErr) && pgErr.Code == pgForeignKeyViolation {
						return nil, huma.Error409Conflict("cannot delete node group: nodes are still assigned to it")
					}
					return nil, apiError(fmt.Errorf("unable to delete node group: %w", err))
				}
			}
			return nil, nil
		})
	})
	return nil
}

// user is the API response type for user entities. Unlike other entities
// (orgs, services, domains, nodes) where Name is an app-controlled DNS-label
// identifier, user display names are free-form attributes from external
// identity providers (e.g. "user@example.com" from OIDC/Keycloak) and are
// not used for identification — users are always identified by UUID.
type user struct {
	ID          pgtype.UUID   `json:"id" doc:"ID of user"`
	DisplayName string        `json:"display_name" example:"you@example.com" doc:"display name of user"`
	RoleID      pgtype.UUID   `json:"role_id" doc:"ID of role, UUIDv4"`
	OrgIDs      []pgtype.UUID `json:"org_ids" doc:"IDs of the organizations the user is a member of, ordered by organization name, empty if none"`
}

type userBodyInput struct {
	DisplayName string `json:"display_name" example:"you@example.com" doc:"Display name of the user" minLength:"1" maxLength:"63"`
	Role        string `json:"role" example:"customer" doc:"Role ID or name" minLength:"1" maxLength:"63"`
	// maxItems bounds the locked org lookups done per request, far above
	// realistic membership counts. Keep it equal to the max on
	// components.UserFormFields.Orgs, the console's limit.
	Orgs []string `json:"orgs,omitempty" example:"my-org" doc:"IDs or names of the organizations the user is a member of, replacing any previous set. Omitted or empty means no organization." minLength:"1" maxLength:"63" maxItems:"100"`
}

type userPostInput struct {
	Body userBodyInput
}

type userPutInput struct {
	UserID string `path:"userID" example:"00000006-0000-0000-0000-000000000001" doc:"User ID (UUID)"`
	Body   userBodyInput
}

type userOutput struct {
	Body user
}

// IPAddress is used to override huma IP address handling, it seems a
// []netip.Addr is automatically taken to mean it contains all IPv4 addresses,
// even if setting "format: "ipv6" (and even if the "ipv6" format worked we
// support mixing both ipv4 and ipv6 in the lists of addresses.
// Possibly related work: https://github.com/danielgtaylor/huma/pull/792
type IPAddress netip.Addr

func (IPAddress) Schema(_ huma.Registry) *huma.Schema {
	return &huma.Schema{
		Type:        huma.TypeString,
		Description: "IPv4 or IPv6 address",
		AnyOf: []*huma.Schema{
			{Type: huma.TypeString, Format: "ipv4"},
			{Type: huma.TypeString, Format: "ipv6"},
		},
		Examples: []any{
			"192.0.2.1",
			"2001:db8::1",
		},
	}
}

// parse strings into netip.Addr
func (ip *IPAddress) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return err
	}
	*ip = IPAddress(addr)
	return nil
}

type NodeInput struct {
	Name        string      `json:"name" example:"my-node" doc:"Node name" minLength:"1" maxLength:"63" pattern:"^[a-z]([-a-z0-9]*[a-z0-9])?$" patternDescription:"valid DNS label"`
	Description string      `json:"description" doc:"some identifying info for the node" minLength:"1" maxLength:"100" `
	Addresses   []IPAddress `json:"addresses,omitempty" doc:"The IPv4 and IPv6 addresses of the node"`
	Maintenance *bool       `json:"maintenance,omitempty" doc:"If the node should start in maintenance mode or not, defaults to maintenance mode"`
}

type cacheNodeInput struct {
	NodeInput
}

type cacheNodePostInput struct {
	Body cacheNodeInput
}

type l4lbNodeInput struct {
	NodeInput
}

type l4lbNodePostInput struct {
	Body l4lbNodeInput
}

type nodeUpdateBody struct {
	Name        string      `json:"name" doc:"Node name" minLength:"1" maxLength:"63" pattern:"^[a-z]([-a-z0-9]*[a-z0-9])?$" patternDescription:"valid DNS label"`
	Description string      `json:"description" doc:"some identifying info for the node" minLength:"1" maxLength:"100"`
	Addresses   []IPAddress `json:"addresses" doc:"The IPv4 and IPv6 addresses of the node"`
}

type cacheNodeOutput struct {
	Body cdntypes.CacheNode
}

type cacheNodesOutput struct {
	Body []cdntypes.CacheNode
}

type l4lbNodeOutput struct {
	Body cdntypes.L4LBNode
}

type l4lbNodesOutput struct {
	Body []cdntypes.L4LBNode
}

type usersOutput struct {
	Body []user
}

type serviceAddresses struct {
	ServiceID          pgtype.UUID      `json:"service_id" doc:"ID of service, UUIDv4"`
	AllocatedAddresses []serviceAddress `json:"allocated_addresses" doc:"list of addresses allocated to the org"`
}

type serviceAddress struct {
	Address netip.Addr `json:"address" doc:"IP address (IPv4 or IPv6)"`
}

type orgOutput struct {
	Body cdntypes.Org
}

type orgsOutput struct {
	Body []cdntypes.Org
}

type newOrgClientCredentialOutput struct {
	Body cdntypes.NewOrgClientCredential
}

type reEncryptOrgClientCredentialsOutput struct {
	Body cdntypes.OrgClientRegistrationTokenReEncryptResult
}

type orgClientCredentialsOutput struct {
	Body []cdntypes.OrgClientCredentialSafe
}

type orgIPsOutput struct {
	Body serviceAddresses
}

type orgDomainOutput struct {
	Body cdntypes.Domain
}

type orgDomainsOutput struct {
	Body []cdntypes.Domain
}

type serviceOutput struct {
	Body cdntypes.Service
}

type servicesOutput struct {
	Body []cdntypes.Service
}

// serviceVersionCreateOutput is the result of creating a service version,
// with the status chosen per request: 201 for a new version, 200 when the
// submitted content matched an existing version, which is returned instead.
type serviceVersionCreateOutput struct {
	Status int
	Body   cdntypes.ServiceVersion
}

type serviceVersionVCLOutput struct {
	Body cdntypes.ServiceVersionVCL
}

type l4lbNodeConfigOutput struct {
	Body cdntypes.L4LBNodeConfig
}

type cacheNodeConfigOutput struct {
	Body cdntypes.CacheNodeConfig
}

type serviceVersionsOutput struct {
	Body []cdntypes.ServiceVersionListItem
}

type nodeGroupsOutput struct {
	Body []cdntypes.NodeGroup
}

type nodeGroupOutput struct {
	Body cdntypes.NodeGroup
}

type ipNetwork struct {
	ID      pgtype.UUID  `json:"id" doc:"ID of IPv4 or IPv6 network, UUIDv4"`
	Network netip.Prefix `json:"network" example:"198.51.100.0/24" doc:"a IPv4 or IPv6 network"`
}

type ipNetworkWithAllocated struct {
	ipNetwork
	Allocated int64 `json:"allocated" doc:"Number of service IP addresses allocated from this network"`
}

type ipNetworksOutput struct {
	Body []ipNetworkWithAllocated
}

type ipNetworkOutput struct {
	Body ipNetwork
}

type ipNetworkIdentifier struct {
	id      pgtype.UUID
	network netip.Prefix
}

// Generate a random password containing A-Z, a-z and 0-9
func generatePassword(length int) (string, error) {
	minLength := 15

	if length < minLength {
		return "", fmt.Errorf("the password must be at least %d characters", minLength)
	}

	var chars []rune
	// 0-9
	for c := '0'; c <= '9'; c++ {
		chars = append(chars, c)
	}

	// A-Z
	for c := 'A'; c <= 'Z'; c++ {
		chars = append(chars, c)
	}

	// a-z
	for c := 'a'; c <= 'z'; c++ {
		chars = append(chars, c)
	}

	maxBigInt := big.NewInt(int64(len(chars)))

	var b strings.Builder
	for range length {
		bigI, err := rand.Int(rand.Reader, maxBigInt)
		if err != nil {
			return "", fmt.Errorf("rand.Int failed: %w", err)
		}

		if !bigI.IsInt64() {
			return "", errors.New("rand.Int cannot be represented as int64")
		}

		b.WriteRune(chars[int(bigI.Int64())])
	}
	return b.String(), nil
}

type InitUser struct {
	name         string
	role         string
	authProvider string
}

func (iu InitUser) Name() string {
	return iu.name
}

func Init(logger zerolog.Logger, pgConfig *pgxpool.Config, encryptedSessionKey bool, password string) (InitUser, error) {
	// Make some basic requirements of the password
	minPasswordLen := 15
	if len(password) < minPasswordLen {
		return InitUser{}, fmt.Errorf("password too short, must be at least %d characters", minPasswordLen)
	}

	initCtx, initCancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer initCancel()

	err := migrations.Up(initCtx, logger, pgConfig)
	if err != nil {
		return InitUser{}, fmt.Errorf("unable to run migrations: %w", err)
	}

	dbPool, err := pgxpool.NewWithConfig(initCtx, pgConfig)
	if err != nil {
		return InitUser{}, fmt.Errorf("unable to create database pool: %w", err)
	}
	defer dbPool.Close()

	// We get away with local argon2 slots here because Init() is only
	// called when first initializing the database, so there is no
	// possibility of concurrent calls to argon2 calculations.
	initArgon2Slots := newArgon2Slots(1, time.Minute)

	a2Data, err := passwordToArgon2(initCtx, initArgon2Slots, password)
	if err != nil {
		return InitUser{}, fmt.Errorf("unable to create password data for initial user: %w", err)
	}

	authProviderNames := []string{cdntypes.LocalAuthProvider, cdntypes.KeycloakAuthProvider}

	u := InitUser{
		name:         "admin",
		role:         "admin",
		authProvider: cdntypes.LocalAuthProvider,
	}

	var gorillaSessionEncKey []byte

	gorillaSessionAuthKey, err := generateRandomKey(32)
	if err != nil {
		return InitUser{}, fmt.Errorf("unable to create random gorilla session auth key: %w", err)
	}

	if encryptedSessionKey {
		gorillaSessionEncKey, err = generateRandomKey(32)
		if err != nil {
			return InitUser{}, fmt.Errorf("unable to create random gorilla session encryption key: %w", err)
		}
	}

	err = pgx.BeginFunc(initCtx, dbPool, func(tx pgx.Tx) error {
		// Verify there are no roles present
		var rolesExists bool
		err := tx.QueryRow(initCtx, "SELECT EXISTS(SELECT 1 FROM roles)").Scan(&rolesExists)
		if err != nil {
			return fmt.Errorf("checking if there are any roles failed: %w", err)
		}

		if rolesExists {
			return cdnerrors.ErrDatabaseInitialized
		}

		// Because of the NOT NULL role_id required for users, if there are no
		// roles there are no users either. So now we can create an initial
		// admin role and user.
		var adminRoleID pgtype.UUID
		err = tx.QueryRow(initCtx, "INSERT INTO roles (name, superuser) VALUES ($1, TRUE) RETURNING id", u.role).Scan(&adminRoleID)
		if err != nil {
			return fmt.Errorf("unable to INSERT initial superuser role '%s': %w", u.role, err)
		}

		// Add role used by ordinary users
		_, err = tx.Exec(initCtx, "INSERT INTO roles (name) VALUES ($1)", userRole)
		if err != nil {
			return fmt.Errorf("unable to INSERT initial user role '%s': %w", userRole, err)
		}

		// Add role used by cache and l4lb nodes to fetch config
		_, err = tx.Exec(initCtx, "INSERT INTO roles (name) VALUES ($1)", nodeRole)
		if err != nil {
			return fmt.Errorf("unable to INSERT initial node role '%s': %w", nodeRole, err)
		}

		var localAuthProviderID pgtype.UUID
		for _, authProviderName := range authProviderNames {
			var authProviderID pgtype.UUID
			err = tx.QueryRow(initCtx, "INSERT INTO auth_providers (name) VALUES ($1) RETURNING id", authProviderName).Scan(&authProviderID)
			if err != nil {
				return fmt.Errorf("unable to INSERT auth provider '%s': %w", authProviderName, err)
			}
			if authProviderName == u.authProvider {
				localAuthProviderID = authProviderID
			}
		}

		userID, err := insertUserTx(initCtx, tx, u.name, adminRoleID, localAuthProviderID)
		if err != nil {
			return fmt.Errorf("unable to INSERT initial user: %w", err)
		}

		_, err = upsertArgon2Tx(initCtx, tx, userID, a2Data)
		if err != nil {
			return fmt.Errorf("unable to INSERT initial user password: %w", err)
		}

		_, err = insertGorillaSessionKey(initCtx, tx, gorillaSessionAuthKey, gorillaSessionEncKey)
		if err != nil {
			return fmt.Errorf("unable to INSERT initial user session key: %w", err)
		}

		return nil
	})
	if err != nil {
		return InitUser{}, fmt.Errorf("initial user transaction failed: %w", err)
	}

	return u, nil
}

func generateRandomKey(length int) ([]byte, error) {
	b := make([]byte, length)

	_, err := rand.Read(b)
	if err != nil {
		return nil, fmt.Errorf("failed to read random bytes: %w", err)
	}

	return b, nil
}

func insertGorillaSessionKey(ctx context.Context, tx pgx.Tx, authKey []byte, encKey []byte) (pgtype.UUID, error) {
	var sessionKeyID pgtype.UUID

	// key_order is either the current max key_order value + 1 or 0 if no rows exist
	err := tx.QueryRow(
		ctx,
		"INSERT INTO gorilla_session_keys (auth_key, enc_key, key_order) SELECT $1, $2, COALESCE(MAX(key_order)+1,0) FROM gorilla_session_keys RETURNING id",
		authKey,
		encKey,
	).Scan(&sessionKeyID)
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("unable to INSERT gorilla session key: %w", err)
	}

	return sessionKeyID, nil
}

type sessionKey struct {
	TimeCreated time.Time `db:"time_created"`
	AuthKey     []byte    `db:"auth_key"` // #nosec G117 -- Used for carrying the key to the pre-login cookie codecs, never used for serialized output
	EncKey      []byte    `db:"enc_key"`
}

func getSessionKeys(ctx context.Context, dbPool *pgxpool.Pool) ([]sessionKey, error) {
	rows, err := dbPool.Query(ctx, "SELECT time_created, auth_key, enc_key FROM gorilla_session_keys ORDER BY key_order DESC")
	if err != nil {
		return nil, fmt.Errorf("unable to query for session key: %w", err)
	}

	sessionKeys, err := pgx.CollectRows(rows, pgx.RowToStructByName[sessionKey])
	if err != nil {
		return nil, fmt.Errorf("unable to get rows for session secrets: %w", err)
	}

	if len(sessionKeys) == 0 {
		return nil, errors.New("no session keys available")
	}

	return sessionKeys, nil
}

func verifyDomain(ctx context.Context, dbPool *pgxpool.Pool, logger zerolog.Logger, resolverAddress string, domainData cdntypes.DomainVerifyData, udpClient *dns.Client, tcpClient *dns.Client) error {
	challengeRecord := domainData.ChallengeRecordFQDN()
	logger.Info().Str("fqdn", domainData.FQDN).Str("challenge_record", challengeRecord).Msg("found unverified domain")
	m := new(dns.Msg)
	m.SetQuestion(challengeRecord, dns.TypeTXT)
	m.SetEdns0(4096, false)
	in, rtt, err := udpClient.Exchange(m, resolverAddress)
	if err != nil {
		logger.Err(err).Dur("rtt", rtt).Str("challenge_record", challengeRecord).Msg("error looking up unverified domain challenge record via UDP")
		return err
	}

	if in.Truncated {
		logger.Error().Dur("rtt", rtt).Msg("udp query was truncated, retrying over TCP")
		in, rtt, err = tcpClient.Exchange(m, resolverAddress)
		if err != nil {
			logger.Err(err).Dur("rtt", rtt).Str("challenge_record", challengeRecord).Msg("error looking up unverified domain via TCP")
			return err
		}
	}

	if in.Rcode != dns.RcodeSuccess {
		logger.Error().Str("challenge_record", challengeRecord).Str("rcode", dns.RcodeToString[in.Rcode]).Msg("unsuccessful query rcode")
		return fmt.Errorf("unsuccessful query code")
	}

	for _, answer := range in.Answer {
		t, ok := answer.(*dns.TXT)
		if !ok {
			rrType := "unknown"
			if val, ok := dns.TypeToString[answer.Header().Rrtype]; ok {
				rrType = val
			}
			logger.Error().Str("challenge_record", challengeRecord).Str("rr_type", rrType).Msg("unable to parse entry in TXT answer section as TXT record")
			// Keep looking at any additional answers since our record might still be in there
			continue
		}

		// Handling of TXT record which contain multiple strings, e.g.:
		// record.example.com. 3600 IN TXT "a" "text" "record"
		//
		// Follow the SPF way of handling it as specified in
		// https://www.rfc-editor.org/rfc/rfc7208#section-3.3:
		// ===
		// If a published record contains multiple
		// character-strings, then the record MUST be treated
		// as if those strings are concatenated together
		// without adding spaces.
		// ===
		var b strings.Builder
		for _, s := range t.Txt {
			b.WriteString(s)
		}

		if strings.HasPrefix(b.String(), sunetTxtPrefix) {
			logger.Info().Str("txt_tag", sunetTxtTag).Msg("found token tag")
			parts := strings.SplitN(b.String(), sunetTxtSeparator, 2)
			if len(parts) != 2 {
				logger.Error().Int("num_parts", len(parts)).Msg("unexpected number of parts after splitting TXT tag")
				continue
			}

			if parts[1] == domainData.VerificationToken {
				updated, err := markDomainVerified(ctx, dbPool, domainData)
				if err != nil {
					logger.Err(err).Str("id", domainData.ID.String()).Str("fqdn", domainData.FQDN).Msg("unable to update verified status for domain")
					return fmt.Errorf("unable to update database: %w", err)
				}
				if !updated {
					logger.Info().Str("id", domainData.ID.String()).Str("fqdn", domainData.FQDN).Msg("domain was retired or given a new verification token during the check, not marking it verified")
					return errors.New("domain changed during verification")
				}
				logger.Info().Str("id", domainData.ID.String()).Str("fqdn", domainData.FQDN).Msg("successfully verified domain")
				// We are done
				return nil
			}
		}
	}

	return errors.New("validation failed")
}

// markDomainVerified marks the domain verified only if it is still the live
// row with the token that was found in DNS, and reports whether it did. A
// retire, or a retire followed by adding the name again with a new token, can
// happen between domainVerifier selecting the row and this update, and must
// not be overwritten by a check made against the old state.
func markDomainVerified(ctx context.Context, dbPool *pgxpool.Pool, d cdntypes.DomainVerifyData) (bool, error) {
	tag, err := dbPool.Exec(ctx, "UPDATE domains SET verified = true WHERE id = $1 AND verification_token = $2 AND time_retired IS NULL", d.ID, d.VerificationToken)
	if err != nil {
		return false, fmt.Errorf("unable to UPDATE domain as verified: %w", err)
	}

	return tag.RowsAffected() == 1, nil
}

func domainVerifier(ctx context.Context, logger zerolog.Logger, dbPool *pgxpool.Pool, resolverAddr string, verifyInterval time.Duration) {
	udpClient := &dns.Client{}
	tcpClient := &dns.Client{Net: "tcp"}

	for {
		select {
		case <-time.After(verifyInterval):
			rows, err := dbPool.Query(ctx, "SELECT id, fqdn, verification_token FROM domains WHERE verified=false AND time_retired IS NULL")
			if err != nil {
				logger.Err(err).Msg("lookup of unverified domains failed")
				continue
			}

			domainsToVerify, err := pgx.CollectRows(rows, pgx.RowToStructByName[cdntypes.DomainVerifyData])
			if err != nil {
				logger.Err(err).Msg("CollectRows of unverified domains failed")
				continue
			}

			for _, domainToVerify := range domainsToVerify {
				err = verifyDomain(ctx, dbPool, logger, resolverAddr, domainToVerify, udpClient, tcpClient)
				if err != nil {
					// We already do logging etc in
					// verifyDomain(), no need to repeat
					// messages here.
					continue
				}
			}

		case <-ctx.Done():
			logger.Info().Msg("domainVerifier: shutting down")
			return
		}
	}
}

type configTemplates struct {
	vclPreamble          *template.Template
	vclMacroRecv         *template.Template
	vclMacroDeliver      *template.Template
	vclMacroBackendFetch *template.Template
	vclMacroBackendResp  *template.Template
	vclMacroBackendError *template.Template
	haproxy              *template.Template
}

func newConfigTemplates() (configTemplates, error) {
	confTemplates := configTemplates{}
	var err error

	confTemplates.vclPreamble, err = template.ParseFS(templateFS, "templates/vcl-preamble.vcl")
	if err != nil {
		return configTemplates{}, fmt.Errorf("unable to create VCL preamble template: %w", err)
	}

	confTemplates.vclMacroRecv, err = template.ParseFS(templateFS, "templates/vcl-macro-vcl_recv.vcl")
	if err != nil {
		return configTemplates{}, fmt.Errorf("unable to create VCL macro vcl_recv template: %w", err)
	}

	confTemplates.vclMacroDeliver, err = template.ParseFS(templateFS, "templates/vcl-macro-vcl_deliver.vcl")
	if err != nil {
		return configTemplates{}, fmt.Errorf("unable to create VCL macro vcl_deliver template: %w", err)
	}

	confTemplates.vclMacroBackendFetch, err = template.ParseFS(templateFS, "templates/vcl-macro-vcl_backend_fetch.vcl")
	if err != nil {
		return configTemplates{}, fmt.Errorf("unable to create VCL macro vcl_backend_fetch template: %w", err)
	}

	confTemplates.vclMacroBackendResp, err = template.ParseFS(templateFS, "templates/vcl-macro-vcl_backend_response.vcl")
	if err != nil {
		return configTemplates{}, fmt.Errorf("unable to create VCL macro vcl_backend_response template: %w", err)
	}

	confTemplates.vclMacroBackendError, err = template.ParseFS(templateFS, "templates/vcl-macro-vcl_backend_error.vcl")
	if err != nil {
		return configTemplates{}, fmt.Errorf("unable to create VCL macro vcl_backend_error template: %w", err)
	}

	confTemplates.haproxy, err = template.ParseFS(templateFS, "templates/haproxy.cfg")
	if err != nil {
		return configTemplates{}, fmt.Errorf("unable to create haproxy template: %w", err)
	}
	return confTemplates, nil
}

func setupJwkCache(ctx context.Context, logger zerolog.Logger, client *http.Client, oiConf openidConfig) (*jwk.Cache, error) {
	options := []httprc.NewClientOption{}
	options = append(
		options,
		httprc.WithErrorSink(
			errsink.NewFunc(
				func(_ context.Context, err error) {
					logger.Err(err).Msg("httprc errsink")
				},
			),
		),
	)

	// First, set up the `jwk.Cache` object. You need to pass it a
	// `context.Context` object to control the lifecycle of the background fetching goroutine.
	jwkCache, err := jwk.NewCache(ctx, httprc.NewClient(options...))
	if err != nil {
		return nil, fmt.Errorf("unable to create JWK cache: %w", err)
	}

	if err := jwkCache.Register(ctx, oiConf.JwksURI, jwk.WithHTTPClient(jwk.WrapHTTPClientDefaults(client))); err != nil {
		return nil, fmt.Errorf("failed to register keycloak JWKS: %w", err)
	}

	return jwkCache, nil
}

func fetchKeyCloakOpenIDConfig(ctx context.Context, client *http.Client, issuer string) (oiConf openidConfig, err error) {
	openidConfigURL, err := url.JoinPath(issuer, ".well-known/openid-configuration")
	if err != nil {
		return openidConfig{}, fmt.Errorf("unable to parse keycloak openid-configuration URL: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, openidConfigURL, nil)
	if err != nil {
		return openidConfig{}, fmt.Errorf("unable to create GET req for OpenID config: %w", err)
	}

	confResp, err := client.Do(req) // #nosec G704 -- The URL comes from server config, not user input, so not susceptible to SSRF
	if err != nil {
		return openidConfig{}, fmt.Errorf("unable to GET OpenID config: %w", err)
	}
	defer func() {
		err = errors.Join(err, confResp.Body.Close())
	}()

	if confResp.StatusCode != http.StatusOK {
		return openidConfig{}, fmt.Errorf("unexpected status code: %d", confResp.StatusCode)
	}

	confData, err := io.ReadAll(confResp.Body)
	if err != nil {
		return openidConfig{}, fmt.Errorf("unable to read response body: %w", err)
	}

	err = json.Unmarshal(confData, &oiConf)
	if err != nil {
		return openidConfig{}, fmt.Errorf("unable to unmarshal openid-configuration JSON: %w", err)
	}

	return oiConf, nil
}

func newKeycloakClientManager(logger zerolog.Logger, baseURL *url.URL, realm string, clientCreds clientcredentials.Config, client *http.Client) *keycloakClientManager {
	return &keycloakClientManager{
		realm:       realm,
		clientCreds: clientCreds,
		client:      client,
		baseURL:     baseURL,
		logger:      logger,
	}
}

type dbConn struct {
	dbPool       *pgxpool.Pool
	queryTimeout time.Duration
}

func newDBConn(dbPool *pgxpool.Pool, queryTimeout time.Duration) (*dbConn, error) {
	if dbPool == nil {
		return nil, errors.New("dbPool must not be nil")
	}

	return &dbConn{
		dbPool:       dbPool,
		queryTimeout: queryTimeout,
	}, nil
}

// detachedContext is used in functions that want to modify the database. We
// give such functions a chance to complete the database requests instead of
// instantly getting cancelled in case the server is told to shut down or the
// client goes away. The deadline of parent, set by requestDeadlineMiddleware
// for HTTP requests, is kept: a write that can not finish within the request
// budget is rolled back instead of committing after the client got an error.
func (dbc *dbConn) detachedContext(parent context.Context) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(dbc.queryTimeout)
	if parentDeadline, ok := parent.Deadline(); ok && parentDeadline.Before(deadline) {
		deadline = parentDeadline
	}
	return context.WithDeadline(context.WithoutCancel(parent), deadline) // #nosec G118 -- caller is responsible for cancelling the context
}

// detachedRequestContext is like detachedContext but without the
// db.query_timeout limit, for a write that is legitimately one long
// transaction. It is only bounded by the deadline of parent, which for HTTP
// requests comes from server.write_timeout.
func detachedRequestContext(parent context.Context) (context.Context, context.CancelFunc) {
	parentDeadline, ok := parent.Deadline()
	if !ok {
		return context.WithCancel(context.WithoutCancel(parent)) // #nosec G118 -- caller is responsible for cancelling the context
	}
	return context.WithDeadline(context.WithoutCancel(parent), parentDeadline) // #nosec G118 -- caller is responsible for cancelling the context
}

func Run(debug bool, localViper *viper.Viper, logger zerolog.Logger, devMode bool, shutdownDelay time.Duration, disableDomainVerification bool, disableAcme bool, tlsCertFile string, tlsKeyFile string) error {
	if debug {
		logger = logger.Level(zerolog.DebugLevel)
	}

	// runCtx is the main context relating to the running of the server
	// process. It will be cancelled when told to stop via signals.
	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()

	// Exit gracefully on SIGINT or SIGTERM
	go func(logger zerolog.Logger, cancel context.CancelFunc) {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		s := <-sigCh
		logger.Info().Str("signal", s.String()).Msg("received signal")
		cancel()
	}(logger, runCancel)

	conf, err := config.GetConfig(localViper)
	if err != nil {
		return fmt.Errorf("unable to get config: %w", err)
	}

	pgConfig, err := conf.PGConfig()
	if err != nil {
		return fmt.Errorf("unable to parse PostgreSQL config string: %w", err)
	}

	dbPool, err := pgxpool.NewWithConfig(runCtx, pgConfig)
	if err != nil {
		return fmt.Errorf("unable to create database pool: %w", err)
	}
	defer dbPool.Close()

	logger.Info().Msg("checking DB connection")
	err = managerutils.RetryWithBackoff(
		runCtx,
		logger,
		time.Second*1,
		time.Second*30,
		10,
		"ping DB",
		dbPool.Ping,
	)
	if err != nil {
		return fmt.Errorf("pinging database connection failed: %w", err)
	}

	// Verify that the database appears initialized by 'init' command
	var rolesExists bool
	err = dbPool.QueryRow(runCtx, "SELECT EXISTS(SELECT 1 FROM roles)").Scan(&rolesExists)
	if err != nil {
		return fmt.Errorf("unable to check for roles in the database, is it initialized? (see init command): %w", err)
	}
	if !rolesExists {
		return errors.New("we expect there to exist at least one role in the database, make sure the database is initialized via the 'init' command")
	}

	sessionStore, preLogin, err := newConsoleSessions(runCtx, logger, dbPool, conf.Server.ConsoleSessionMaxAge, conf.Server.ConsoleSessionCapAge, preLoginMaxAge)
	if err != nil {
		return fmt.Errorf("unable to set up console sessions: %w", err)
	}

	client := &http.Client{
		Timeout: keycloakTimeout,
	}
	if devMode {
		logger.Info().Msg("disabling cert validation for OIDC discovery due to dev mode")
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- only enabled in --dev mode
		}
		client.Transport = tr
	}

	providerCtx := oidc.ClientContext(runCtx, client)
	logger.Info().Msg("setting up OIDC provider")
	var provider *oidc.Provider
	err = managerutils.RetryWithBackoff(
		providerCtx,
		logger,
		time.Second*1,
		time.Second*30,
		10,
		"reach OIDC provider",
		func(ctx context.Context) error {
			provider, err = oidc.NewProvider(ctx, conf.OIDC.Issuer)
			return err
		},
	)
	if err != nil {
		return fmt.Errorf("setting up OIDC provider failed: %w", err)
	}

	cc := clientcredentials.Config{
		ClientID:     conf.KeycloakClientAdmin.ClientID,
		ClientSecret: conf.KeycloakClientAdmin.ClientSecret,
		TokenURL:     provider.Endpoint().TokenURL,
	}

	kcClientBaseURL, err := url.Parse(conf.KeycloakClientAdmin.BaseURL)
	if err != nil {
		return fmt.Errorf("parsing Keycloak base URL failed: %w", err)
	}

	// Used for creating and deleting client credentials in keycloak
	kcClientManager := newKeycloakClientManager(logger, kcClientBaseURL, conf.KeycloakClientAdmin.Realm, cc, client)

	vclValidationURL, err := url.Parse(conf.Server.VCLValidationURL)
	if err != nil {
		return fmt.Errorf("parsing VCL validation URL failed: %w", err)
	}

	vclValidator := newVclValidator(vclValidationURL)

	confTemplates, err := newConfigTemplates()
	if err != nil {
		return err
	}

	a2Slots := newArgon2Slots(conf.Login.Argon2MaxConcurrent, conf.Login.Argon2WaitTimeout)

	loginLimiter, err := newLoginRateLimiter(conf.Login.IPRateInterval, conf.Login.IPRateBurst)
	if err != nil {
		return err
	}

	loginCache, err := lru.New[string, struct{}](128)
	if err != nil {
		return fmt.Errorf("unable to create LRU login cache: %w", err)
	}

	dbc, err := newDBConn(dbPool, conf.DB.QueryTimeout)
	if err != nil {
		return fmt.Errorf("unable to create db conn struct: %w", err)
	}

	// Fetch openid-configuration from keycloak manually (even if already
	// done by oidc.NewProvider() above) because the struct returned by
	// provider.Endpoint() does not give access to the JwksURI that we need
	// for fetching JWT keysets. This does result in a duplicate HTTP
	// request on startup but it is good enough for now.
	oiConf, err := fetchKeyCloakOpenIDConfig(runCtx, client, conf.OIDC.Issuer)
	if err != nil {
		return fmt.Errorf("unable to fetch openid-configuration: %w", err)
	}

	jwkCache, err := setupJwkCache(runCtx, logger, client, oiConf)
	if err != nil {
		return fmt.Errorf("unable to setup JWK cache: %w", err)
	}

	jwkCacheReadyCtx, jwkCacheReadyCancel := context.WithTimeout(runCtx, time.Second*60)
	defer jwkCacheReadyCancel()

	logger.Info().Msg("waiting for JWK cache to be ready")
	ready := jwkCache.Ready(jwkCacheReadyCtx, oiConf.JwksURI)
	if !ready {
		return fmt.Errorf("JWK cache is not ready")
	}

	clientCredKeys, err := getClientCredEncryptionKeys(conf)
	if err != nil {
		return fmt.Errorf("unable to get client cred encryption key: %w", err)
	}

	clientCredAEADs := []cipher.AEAD{}
	clientCredNonceSize := 0
	for i, clientCredKey := range clientCredKeys {
		clientCredAEAD, err := chacha20poly1305.NewX(clientCredKey)
		if err != nil {
			return fmt.Errorf("unable to create client cred AEAD for encryption password with offset %d: %w", i, err)
		}
		// As the code that manages client cred re-encryption expects
		// the nonce size to be the same for all AEADs in the slice,
		// verify this here in case that ever changes.
		if i == 0 {
			clientCredNonceSize = clientCredAEAD.NonceSize()
		} else {
			if clientCredAEAD.NonceSize() != clientCredNonceSize {
				return fmt.Errorf("the code expects all clientCred nonce sizes to be the same: prev: %d, cur: %d", clientCredNonceSize, clientCredAEAD.NonceSize())
			}
		}
		clientCredAEADs = append(clientCredAEADs, clientCredAEAD)
	}

	parsedTokenURL, err := url.Parse(provider.Endpoint().TokenURL)
	if err != nil {
		return fmt.Errorf("unable to parse token URL: %w", err)
	}

	serverURL, err := url.Parse(conf.Server.URL)
	if err != nil {
		return fmt.Errorf("unable to parse server URL '%s': %w", conf.Server.URL, err)
	}

	router := newChiRouter(conf, logger, dbc, a2Slots, loginLimiter, loginCache, sessionStore, preLogin, provider, vclValidator, confTemplates, devMode, clientCredAEADs, kcClientManager, parsedTokenURL, serverURL)

	err = setupHumaAPI(router, dbc, sessionStore, a2Slots, loginLimiter, loginCache, vclValidator, confTemplates, kcClientManager, jwkCache, conf.OIDC.Issuer, oiConf, clientCredAEADs, serverURL)
	if err != nil {
		return fmt.Errorf("unable to setup Huma API: %w", err)
	}

	var wg sync.WaitGroup
	if disableDomainVerification {
		logger.Info().Msg("domain verification is disabled")
	} else {
		logger.Info().Msg("domain verification is enabled")
		wg.Go(func() {
			domainVerifier(runCtx, logger, dbPool, conf.Domains.ResolverAddr, conf.Domains.VerifyInterval)
		})
	}

	wg.Go(func() {
		consoleSessionSweeper(runCtx, logger, sessionStore, consoleSessionSweepInterval)
	})

	var tlsConfig *tls.Config

	if disableAcme {
		logger.Info().Str("cert_file", tlsCertFile).Str("key_file", tlsKeyFile).Msg("ACME is disabled, using files for TLS")
		cert, err := tls.LoadX509KeyPair(tlsCertFile, tlsKeyFile)
		if err != nil {
			return fmt.Errorf("failed to load key pair: %w", err)
		}
		tlsConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
	} else {
		logger.Info().Msg("using ACME for TLS cert")
		tlsConfig = setupACME(logger, conf)
	}

	// server.write_timeout (see config.GetConfig()) is the time a request
	// has for both its work and writing the response.
	// requestDeadlineMiddleware gives the work all but
	// writeTimeoutResponseMargin of it, and writes using
	// detachedContext() or detachedRequestContext() stop at that
	// deadline too. A write that can not finish in time is rolled back
	// and the client still gets an error, instead of the connection being
	// cut after the write committed.
	srv := &http.Server{
		TLSConfig:    tlsConfig,
		Addr:         conf.Server.Addr,
		Handler:      router,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: conf.Server.WriteTimeout,
		ErrorLog:     log.New(&zerologErrorWriter{&logger}, "", 0),
	}

	// Handle graceful shutdown of HTTP server when receiving signal
	idleConnsClosed := make(chan struct{})

	go func(ctx context.Context, logger zerolog.Logger, shutdownDelay time.Duration, shutdownTimeout time.Duration) {
		<-ctx.Done()

		logger.Info().Msgf("sleeping for %s then calling Shutdown()", shutdownDelay)
		time.Sleep(shutdownDelay)

		// Do not wait indefinitely for shutdown. Shutdown() stops
		// accepting new requests first, and a request already running
		// is done within server.write_timeout, so waiting longer than
		// that only helps a handler stuck beyond its deadline.
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer shutdownCancel()

		if err := srv.Shutdown(shutdownCtx); err != nil {
			// Error from closing listeners, or context timeout:
			logger.Err(err).Msg("HTTP server Shutdown() failure, requests still running and their keycloak cleanups may be cut off")
		}
		close(idleConnsClosed)
	}(runCtx, logger, shutdownDelay, conf.Server.WriteTimeout+shutdownGracePeriod)

	logger.Info().Str("addr", conf.Server.Addr).Msg("starting HTTPS listener")

	if err := srv.ListenAndServeTLS("", ""); err != http.ErrServerClosed {
		return fmt.Errorf("HTTPS server ListenAndServe failed: %w", err)
	}

	<-idleConnsClosed

	// Wait for workers to complete
	wg.Wait()

	// Wait for keycloak cleanups started by requests. A request still
	// running can not start new ones after this, it logs the orphaned
	// client instead.
	kcClientManager.waitCleanups()

	return nil
}

// resolveConsoleOrg resolves the org named in a console URL, limited to the
// orgs the caller may see. See resolveOrg for the returned errors.
//
// The lookup runs in its own transaction, so pass orgIdent.id, not the name,
// to the data lookups that follow. Org names can change, and a superuser
// renaming the org and reusing its old name for another org in between would
// otherwise make those lookups land on a different org than the one resolved
// here. The name is only for display and redirect URLs.
func resolveConsoleOrg(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, orgParam string) (orgIdentifier, error) {
	var orgIdent orgIdentifier
	err := pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		var err error
		orgIdent, err = resolveOrg(ctx, tx, ad, orgParam, lockShare)
		return err
	})
	if err != nil {
		return orgIdentifier{}, err
	}
	return orgIdent, nil
}

// renderConsoleOrgUnavailable renders the page for a failed resolveConsoleOrg
// and logs renderErrMsg if rendering fails.
//
// An org that does not exist and an org the caller may not see must give a
// byte-identical page, so nothing on it may depend on the requested org: the
// sidebar org comes from consoleSidebarOrg, never from the URL.
func renderConsoleOrgUnavailable(ctx context.Context, logger *zerolog.Logger, dbc *dbConn, w http.ResponseWriter, r *http.Request, ad cdntypes.AuthData, title string, err error, renderErrMsg string) {
	sh, _ := ctx.Value(sessionHandleKey{}).(*sessionHandle)
	sidebarOrg := consoleSidebarOrg(ad, sh)

	var msg string
	switch {
	case errors.Is(err, cdnerrors.ErrForbidden):
		// The caller belongs to no org at all.
		msg = consoleNeedOrgMembershipMsg
	case errors.Is(err, cdnerrors.ErrNotFound), errors.Is(err, cdnerrors.ErrUnableToParseNameOrID):
		// The API answers a malformed name with 400 so a script author
		// can see the mistake. Console URLs come from the console's own
		// links, so a malformed one was typed by hand and simply gets the
		// not found page.
		msg = consoleOrgNotFound
	default:
		logger.Err(err).Msg("console: looking up organization failed")
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	logger.Err(err).Msg("console: organization not available to caller")
	renderErr := renderConsolePage(ctx, dbc, w, r, ad, title, sidebarOrg, components.ConsoleErrorContent(msg))
	if renderErr != nil {
		logger.Err(renderErr).Msg(renderErrMsg)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
	}
}

// resolveConsoleService resolves the org and service named in a console URL,
// limited to what the caller may see. See resolveService for the returned
// errors; an org the caller may not see gives the same error as a missing one.
//
// As with resolveConsoleOrg, pass the returned ids, not the names, to what
// follows. Unlike an org, a service can move to another org, and the lock
// taken here is released when this lookup's transaction commits. So the ids
// do not show that the caller may still see the service later: a follow-up
// transaction that reads or writes the service must resolve it again with
// resolveService and these ids.
func resolveConsoleService(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, orgParam string, serviceParam string) (orgIdentifier, serviceIdentifier, error) {
	var orgIdent orgIdentifier
	var serviceIdent serviceIdentifier
	err := pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		var err error
		orgIdent, err = resolveOrg(ctx, tx, ad, orgParam, lockShare)
		if err != nil {
			return err
		}
		// The UUID is passed rather than the name so the service is looked
		// up in the org just resolved, whatever the name looks like.
		serviceIdent, err = resolveService(ctx, tx, ad, serviceParam, orgIdent.id.String(), lockShare)
		return err
	})
	if err != nil {
		return orgIdentifier{}, serviceIdentifier{}, err
	}
	return orgIdent, serviceIdent, nil
}

// renderConsoleServiceUnavailable renders the page for a failed
// resolveConsoleService, or for a failed function that resolves the service
// itself (such as selectServiceVersions), and logs renderErrMsg if rendering
// fails. notFoundMsg is the page content for an
// org, service or service version that is missing or not visible to the
// caller.
//
// Like renderConsoleOrgUnavailable, the page must be byte-identical whether
// the org or service does not exist or the caller may not see it, so nothing
// on it may depend on the URL: the sidebar org comes from consoleSidebarOrg,
// and the breadcrumbs are rendered for a fixed path instead of the requested
// one, because the breadcrumb for a service or version URL echoes the service
// segment of the path.
func renderConsoleServiceUnavailable(ctx context.Context, logger *zerolog.Logger, dbc *dbConn, w http.ResponseWriter, r *http.Request, ad cdntypes.AuthData, title string, notFoundMsg string, err error, renderErrMsg string) {
	sh, _ := ctx.Value(sessionHandleKey{}).(*sessionHandle)
	sidebarOrg := consoleSidebarOrg(ad, sh)

	var msg string
	switch {
	case errors.Is(err, cdnerrors.ErrForbidden):
		// The caller belongs to no org at all.
		msg = consoleNeedOrgMembershipMsg
	case errors.Is(err, cdnerrors.ErrNotFound), errors.Is(err, cdnerrors.ErrUnableToParseNameOrID):
		// A malformed name gets the not found page, as in
		// renderConsoleOrgUnavailable.
		msg = notFoundMsg
	default:
		logger.Err(err).Msg("console: loading service data failed")
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	logger.Err(err).Msg("console: service or service version not available to caller")
	fixed := r.Clone(ctx)
	fixed.URL.Path = "/console/org/" + url.PathEscape(sidebarOrg) + "/services"
	fixed.URL.RawPath = ""
	fixed.URL.RawQuery = ""
	renderErr := renderConsolePage(ctx, dbc, w, fixed, ad, title, sidebarOrg, components.ConsoleErrorContent(msg))
	if renderErr != nil {
		logger.Err(renderErr).Msg(renderErrMsg)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
	}
}

// consoleSuperuserCheck validates that the session user is a superuser.
// Returns the AuthData, the session and true if ok, or writes a 403 if not superuser or a 500 if auth data is missing, and returns false.
func consoleSuperuserCheck(w http.ResponseWriter, r *http.Request) (cdntypes.AuthData, *sessionHandle, bool) {
	logger := hlog.FromRequest(r)
	ctx := r.Context()

	ad, ok := ctx.Value(authDataKey{}).(cdntypes.AuthData)
	if !ok {
		logger.Error().Msg("consoleSuperuserCheck: unable to read auth data from context")
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return cdntypes.AuthData{}, nil, false
	}

	sh, ok := ctx.Value(sessionHandleKey{}).(*sessionHandle)
	if !ok {
		logger.Error().Msg("consoleSuperuserCheck: unable to read session data from context")
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return cdntypes.AuthData{}, nil, false
	}

	if !ad.Superuser {
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return cdntypes.AuthData{}, nil, false
	}

	return ad, sh, true
}

func consoleOrgsHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		orgs, err := selectOrgListItems(ctx, dbc, ad)
		if err != nil {
			logger.Err(err).Msg("orgs console: database lookup failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		flashMessageStrings, err := sh.popFlashes(ctx, flashMessageKeys.orgs, nil)
		if err != nil {
			logger.Err(err).Msg("orgs console: reading flash messages failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		err = renderConsolePage(ctx, dbc, w, r, ad, "Organizations", sh.selectedOrgName, components.OrgsContent(orgs, flashMessageStrings, ""))
		if err != nil {
			logger.Err(err).Msg("unable to render organizations page")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}
}

func consoleOrgDeleteHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		err := deleteOrg(ctx, dbc, ad, orgName)
		if err != nil {
			var errorMessage string
			var depErr *cdnerrors.DependentsError
			switch {
			case errors.Is(err, cdnerrors.ErrForbidden):
				logger.Err(err).Msg("orgs console: not authorized to delete organization")
				errorMessage = "Not allowed to delete organization"
			case errors.Is(err, cdnerrors.ErrNotFound):
				logger.Err(err).Msg("orgs console: organization not found")
				errorMessage = consoleOrgNotFound
			case errors.As(err, &depErr):
				logger.Err(err).Msg("orgs console: organization has dependents")
				errorMessage = depErr.Error()
			default:
				logger.Err(err).Msg("orgs console: deletion failed")
				errorMessage = "Organization deletion failed"
			}
			orgs, listErr := selectOrgListItems(ctx, dbc, ad)
			if listErr != nil {
				logger.Err(listErr).Msg("orgs console: unable to fetch org list for re-render")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, "Organizations", sh.selectedOrgName, components.OrgsContent(orgs, nil, errorMessage))
			if renderErr != nil {
				logger.Err(renderErr).Msg("unable to render organizations page with delete error")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		err = sh.addFlash(ctx, flashMessageKeys.orgs, nil, fmt.Sprintf("Organization '%s' deleted!", orgName))
		if err != nil {
			logger.Err(err).Msg(unableToSetFlashMessage)
			http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
			return
		}

		validatedRedirect(consoleSuperuserOrgs, w, r, http.StatusSeeOther)
	}
}

func consoleCreateOrgHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()
		title := "Add organization"

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		switch r.Method {
		case http.MethodGet:
			err := renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateOrgContent(components.OrgFormData{}))
			if err != nil {
				logger.Err(err).Msg("unable to render org creation page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse create-org POST form")
				return
			}

			formData := createOrgForm{}
			err := schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST create-org form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			orgFormData := components.OrgFormData{
				Name:             formData.Name,
				ServiceQuota:     fmt.Sprintf("%d", formData.ServiceQuota),
				DomainQuota:      fmt.Sprintf("%d", formData.DomainQuota),
				ClientTokenQuota: fmt.Sprintf("%d", formData.ClientTokenQuota),
			}

			err = validate.Struct(formData)
			if err != nil {
				validationErrors := err.(validator.ValidationErrors)
				for _, fieldError := range validationErrors {
					switch fieldError.StructField() {
					case "Name":
						if fieldError.Tag() == "dns_rfc1035_label" {
							orgFormData.Errors.Name = validationNotDNSLabel
						} else {
							orgFormData.Errors.Name = fieldError.Error()
						}
					case "ServiceQuota":
						if fieldError.Tag() == "min" {
							orgFormData.Errors.ServiceQuota = validationMinZero
						} else {
							orgFormData.Errors.ServiceQuota = fieldError.Error()
						}
					case "DomainQuota":
						if fieldError.Tag() == "min" {
							orgFormData.Errors.DomainQuota = validationMinZero
						} else {
							orgFormData.Errors.DomainQuota = fieldError.Error()
						}
					case "ClientTokenQuota":
						if fieldError.Tag() == "min" {
							orgFormData.Errors.ClientTokenQuota = validationMinZero
						} else {
							orgFormData.Errors.ClientTokenQuota = fieldError.Error()
						}
					}
				}
			}
			// Call markEmptyOrgQuotas before checking err: after it,
			// || would skip the call when validation already failed
			// and leave empty quotas unmarked.
			if markEmptyOrgQuotas(r.PostForm, &orgFormData) || err != nil {
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateOrgContent(orgFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render org creation page on validation error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			sq := formData.ServiceQuota
			dq := formData.DomainQuota
			ctq := formData.ClientTokenQuota
			_, err = insertOrg(ctx, dbc, formData.Name, &sq, &dq, &ctq, ad)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrAlreadyExists) {
					orgFormData.Errors.Name = consoleAlreadyExists
				} else {
					orgFormData.Errors.ServerError = "Organization creation failed"
				}
				logger.Err(err).Msg("org creation failed")
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateOrgContent(orgFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render org creation page on error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			err = sh.addFlash(ctx, flashMessageKeys.orgs, nil, fmt.Sprintf("Organization '%s' created!", formData.Name))
			if err != nil {
				logger.Err(err).Msg(unableToSetFlashMessage)
				http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
				return
			}

			validatedRedirect(consoleSuperuserOrgs, w, r, http.StatusSeeOther)
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for create-org handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
	}
}

func consoleEditOrgHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		orgName := chi.URLParam(r, "org")
		if orgName == "" {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		// The title is fixed: orgName comes from the URL and has not been
		// resolved yet, so echoing it on error pages would reflect input
		// for orgs that may not exist. Only the success render below uses
		// the database-resolved name.
		title := "Edit organization"

		switch r.Method {
		case http.MethodGet:
			org, err := selectOrg(ctx, dbc, orgName, ad)
			if err != nil {
				logger.Err(err).Msg("edit org: unable to fetch organization")
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					err := renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.ConsoleErrorContent(consoleNeedOrgMembershipMsg))
					if err != nil {
						logger.Err(err).Msg("unable to render edit org error page")
						http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					}
				case errors.Is(err, cdnerrors.ErrNotFound), errors.Is(err, cdnerrors.ErrUnableToParseNameOrID):
					err := renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.ConsoleErrorContent(consoleOrgNotFound))
					if err != nil {
						logger.Err(err).Msg("unable to render edit org error page")
						http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					}
				default:
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			formData := components.OrgFormData{
				Name:             org.Name,
				ServiceQuota:     fmt.Sprintf("%d", org.ServiceQuota),
				DomainQuota:      fmt.Sprintf("%d", org.DomainQuota),
				ClientTokenQuota: fmt.Sprintf("%d", org.ClientTokenQuota),
			}

			err = renderConsolePage(ctx, dbc, w, r, ad, fmt.Sprintf("Edit organization: %s", org.Name), sh.selectedOrgName, components.EditOrgContent(orgName, formData))
			if err != nil {
				logger.Err(err).Msg("unable to render edit org page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse edit-org POST form")
				return
			}

			formData := createOrgForm{}
			err := schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST edit-org form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			orgFormData := components.OrgFormData{
				Name:             formData.Name,
				ServiceQuota:     fmt.Sprintf("%d", formData.ServiceQuota),
				DomainQuota:      fmt.Sprintf("%d", formData.DomainQuota),
				ClientTokenQuota: fmt.Sprintf("%d", formData.ClientTokenQuota),
			}

			err = validate.Struct(formData)
			if err != nil {
				validationErrors := err.(validator.ValidationErrors)
				for _, fieldError := range validationErrors {
					switch fieldError.StructField() {
					case "Name":
						if fieldError.Tag() == "dns_rfc1035_label" {
							orgFormData.Errors.Name = validationNotDNSLabel
						} else {
							orgFormData.Errors.Name = fieldError.Error()
						}
					case "ServiceQuota":
						if fieldError.Tag() == "min" {
							orgFormData.Errors.ServiceQuota = validationMinZero
						} else {
							orgFormData.Errors.ServiceQuota = fieldError.Error()
						}
					case "DomainQuota":
						if fieldError.Tag() == "min" {
							orgFormData.Errors.DomainQuota = validationMinZero
						} else {
							orgFormData.Errors.DomainQuota = fieldError.Error()
						}
					case "ClientTokenQuota":
						if fieldError.Tag() == "min" {
							orgFormData.Errors.ClientTokenQuota = validationMinZero
						} else {
							orgFormData.Errors.ClientTokenQuota = fieldError.Error()
						}
					}
				}
			}
			// Call markEmptyOrgQuotas before checking err: after it,
			// || would skip the call when validation already failed
			// and leave empty quotas unmarked.
			if markEmptyOrgQuotas(r.PostForm, &orgFormData) || err != nil {
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.EditOrgContent(orgName, orgFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render edit org page on validation error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			_, err = updateOrg(ctx, dbc, ad, orgName, formData.Name, formData.ServiceQuota, formData.DomainQuota, formData.ClientTokenQuota)
			if err != nil {
				logger.Err(err).Msg("org update failed")
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					orgFormData.Errors.ServerError = "Not allowed to modify organization"
				case errors.Is(err, cdnerrors.ErrNotFound):
					orgFormData.Errors.ServerError = consoleOrgNotFound
				case errors.Is(err, cdnerrors.ErrAlreadyExists):
					orgFormData.Errors.Name = consoleAlreadyExists
				case errors.Is(err, cdnerrors.ErrCheckViolation):
					orgFormData.Errors.ServerError = "Invalid organization data"
				case errors.Is(err, cdnerrors.ErrServiceQuotaBelowUsage) || errors.Is(err, cdnerrors.ErrDomainQuotaBelowUsage) || errors.Is(err, cdnerrors.ErrClientTokenQuotaBelowUsage):
					// More than one quota can be below usage at the
					// same time, mark every field that is.
					if errors.Is(err, cdnerrors.ErrServiceQuotaBelowUsage) {
						orgFormData.Errors.ServiceQuota = consoleServiceQuotaBelowUsage
					}
					if errors.Is(err, cdnerrors.ErrDomainQuotaBelowUsage) {
						orgFormData.Errors.DomainQuota = consoleDomainQuotaBelowUsage
					}
					if errors.Is(err, cdnerrors.ErrClientTokenQuotaBelowUsage) {
						orgFormData.Errors.ClientTokenQuota = consoleTokenQuotaBelowUsage
					}
				default:
					orgFormData.Errors.ServerError = "Organization update failed"
				}
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.EditOrgContent(orgName, orgFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render edit org page on error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			err = sh.addFlash(ctx, flashMessageKeys.orgs, nil, fmt.Sprintf("Organization '%s' updated!", formData.Name))
			if err != nil {
				logger.Err(err).Msg(unableToSetFlashMessage)
				http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
				return
			}

			validatedRedirect(consoleSuperuserOrgs, w, r, http.StatusSeeOther)
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for edit-org handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
	}
}

func consoleCacheNodesHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		cacheNodes, err := selectCacheNodeListItems(ctx, dbc, ad)
		if err != nil {
			logger.Err(err).Msg("cache nodes console: database lookup failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		nodeGroups, err := selectNodeGroups(ctx, dbc, ad)
		if err != nil {
			logger.Err(err).Msg("cache nodes console: unable to fetch node groups")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		flashMessageStrings, err := sh.popFlashes(ctx, flashMessageKeys.cacheNodes, nil)
		if err != nil {
			logger.Err(err).Msg("cache nodes console: reading flash messages failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		err = renderConsolePage(ctx, dbc, w, r, ad, consoleCacheNodesTitle, sh.selectedOrgName, components.CacheNodesContent(cacheNodes, nodeGroups, flashMessageStrings, ""))
		if err != nil {
			logger.Err(err).Msg("unable to render cache nodes page")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}
}

func consoleCacheNodeDeleteHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		cacheNodeNameOrID := chi.URLParam(r, "cachenode")
		if cacheNodeNameOrID == "" {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		err := deleteCacheNode(ctx, dbc, ad, cacheNodeNameOrID)
		if err != nil {
			var errorMessage string
			switch {
			case errors.Is(err, cdnerrors.ErrForbidden):
				logger.Err(err).Msg("cache nodes console: not authorized to delete cache node")
				errorMessage = "Not allowed to delete cache node"
			case errors.Is(err, cdnerrors.ErrNotFound):
				logger.Err(err).Msg("cache nodes console: cache node not found")
				errorMessage = consoleCacheNodeNotFound
			default:
				logger.Err(err).Msg("cache nodes console: deletion failed")
				errorMessage = "Cache node deletion failed"
			}
			nodes, listErr := selectCacheNodeListItems(ctx, dbc, ad)
			if listErr != nil {
				logger.Err(listErr).Msg(consoleCacheNodeListReRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			nodeGroups, listErr := selectNodeGroups(ctx, dbc, ad)
			if listErr != nil {
				logger.Err(listErr).Msg(consoleNodeGroupsReRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, consoleCacheNodesTitle, sh.selectedOrgName, components.CacheNodesContent(nodes, nodeGroups, nil, errorMessage))
			if renderErr != nil {
				logger.Err(renderErr).Msg("unable to render cache nodes page with delete error")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		err = sh.addFlash(ctx, flashMessageKeys.cacheNodes, nil, fmt.Sprintf("Cache node '%s' deleted!", cacheNodeNameOrID))
		if err != nil {
			logger.Err(err).Msg(unableToSetFlashMessage)
			http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
			return
		}

		validatedRedirect(consoleSuperuserCacheNodes, w, r, http.StatusSeeOther)
	}
}

func consoleCreateCacheNodeHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()
		title := "Add cache node"

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		switch r.Method {
		case http.MethodGet:
			err := renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateCacheNodeContent(components.CacheNodeFormData{}))
			if err != nil {
				logger.Err(err).Msg("unable to render cache node creation page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse create-cache-node POST form")
				return
			}

			formData := createNodeForm{}
			err := schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST create-cache-node form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			nodeFormData := components.CacheNodeFormData{
				Name:        formData.Name,
				Description: formData.Description,
				Addresses:   formData.Addresses,
			}

			err = validate.Struct(formData)
			if err != nil {
				validationErrors := err.(validator.ValidationErrors)
				for _, fieldError := range validationErrors {
					switch fieldError.StructField() {
					case "Name":
						nodeFormData.Errors.Name = fieldError.Error()
					case "Description":
						nodeFormData.Errors.Description = fieldError.Error()
					}
				}
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateCacheNodeContent(nodeFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render cache node creation page on validation error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			addresses, err := parseAddressesFromText(formData.Addresses)
			if err != nil {
				nodeFormData.Errors.Addresses = err.Error()
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateCacheNodeContent(nodeFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render cache node creation page on address error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			_, err = createCacheNode(ctx, dbc, ad, formData.Name, formData.Description, addresses, true)
			if err != nil {
				var addrErr *cdnerrors.AddressConflictError
				switch {
				case errors.As(err, &addrErr):
					nodeFormData.Errors.Addresses = addrErr.Error()
				case errors.Is(err, cdnerrors.ErrAlreadyExists):
					nodeFormData.Errors.Name = consoleAlreadyExists
				default:
					nodeFormData.Errors.ServerError = "Cache node creation failed"
				}
				logger.Err(err).Msg("cache node creation failed")
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateCacheNodeContent(nodeFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render cache node creation page on error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			err = sh.addFlash(ctx, flashMessageKeys.cacheNodes, nil, fmt.Sprintf("Cache node '%s' created!", formData.Name))
			if err != nil {
				logger.Err(err).Msg(unableToSetFlashMessage)
				http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
				return
			}

			validatedRedirect(consoleSuperuserCacheNodes, w, r, http.StatusSeeOther)
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for create-cache-node handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
	}
}

func consoleEditCacheNodeHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		cacheNodeNameOrID := chi.URLParam(r, "cachenode")
		if cacheNodeNameOrID == "" {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		title := fmt.Sprintf("Edit cache node: %s", cacheNodeNameOrID)

		switch r.Method {
		case http.MethodGet:
			cacheNode, err := selectCacheNode(ctx, dbc, ad, cacheNodeNameOrID)
			if err != nil {
				logger.Err(err).Msg("edit cache node: unable to fetch cache node")
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					err := renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.ConsoleErrorContent(consoleNotAllowedModifyCacheNode))
					if err != nil {
						logger.Err(err).Msg("unable to render edit cache node error page")
						http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					}
				case errors.Is(err, pgx.ErrNoRows):
					err := renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.ConsoleErrorContent(consoleCacheNodeNotFound))
					if err != nil {
						logger.Err(err).Msg("unable to render edit cache node error page")
						http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					}
				default:
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			formData := components.CacheNodeFormData{
				Name:        cacheNode.Name,
				Description: cacheNode.Description,
				Addresses:   components.AddressesString(cacheNode.Node),
			}

			err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.EditCacheNodeContent(cacheNodeNameOrID, formData))
			if err != nil {
				logger.Err(err).Msg("unable to render edit cache node page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse edit-cache-node POST form")
				return
			}

			formData := createNodeForm{}
			err := schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST edit-cache-node form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			nodeFormData := components.CacheNodeFormData{
				Name:        formData.Name,
				Description: formData.Description,
				Addresses:   formData.Addresses,
			}

			err = validate.Struct(formData)
			if err != nil {
				validationErrors := err.(validator.ValidationErrors)
				for _, fieldError := range validationErrors {
					switch fieldError.StructField() {
					case "Name":
						nodeFormData.Errors.Name = fieldError.Error()
					case "Description":
						nodeFormData.Errors.Description = fieldError.Error()
					}
				}
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.EditCacheNodeContent(cacheNodeNameOrID, nodeFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render edit cache node page on validation error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			addresses, err := parseAddressesFromText(formData.Addresses)
			if err != nil {
				nodeFormData.Errors.Addresses = err.Error()
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.EditCacheNodeContent(cacheNodeNameOrID, nodeFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render edit cache node page on address error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			_, err = updateCacheNode(ctx, dbc, ad, cacheNodeNameOrID, formData.Name, formData.Description, addresses)
			if err != nil {
				logger.Err(err).Msg("cache node update failed")
				var addrErr *cdnerrors.AddressConflictError
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					nodeFormData.Errors.ServerError = consoleNotAllowedModifyCacheNode
				case errors.Is(err, pgx.ErrNoRows):
					nodeFormData.Errors.ServerError = consoleCacheNodeNotFound
				case errors.As(err, &addrErr):
					nodeFormData.Errors.Addresses = addrErr.Error()
				case errors.Is(err, cdnerrors.ErrAlreadyExists):
					nodeFormData.Errors.Name = consoleAlreadyExists
				default:
					nodeFormData.Errors.ServerError = "Cache node update failed"
				}
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.EditCacheNodeContent(cacheNodeNameOrID, nodeFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render edit cache node page on error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			err = sh.addFlash(ctx, flashMessageKeys.cacheNodes, nil, fmt.Sprintf("Cache node '%s' updated!", formData.Name))
			if err != nil {
				logger.Err(err).Msg(unableToSetFlashMessage)
				http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
				return
			}

			validatedRedirect(consoleSuperuserCacheNodes, w, r, http.StatusSeeOther)
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for edit-cache-node handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
	}
}

func consoleCacheNodeMaintenanceHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		cacheNodeNameOrID := chi.URLParam(r, "cachenode")
		if cacheNodeNameOrID == "" {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		if err := parseLimitedForm(w, r, formMaxSize); err != nil {
			logger.Err(err).Msg("unable to parse cache node maintenance form")
			return
		}

		// Checkbox sends "maintenance=on" when checked, absent when unchecked
		maintenance := r.Form.Get("maintenance") == "on"

		err := setCacheNodeMaintenance(ctx, ad, dbc, cacheNodeNameOrID, maintenance)
		if err != nil {
			var errorMessage string
			switch {
			case errors.Is(err, cdnerrors.ErrForbidden):
				logger.Err(err).Msg("cache node maintenance: not authorized")
				errorMessage = consoleNotAllowedModifyCacheNode
			case errors.Is(err, pgx.ErrNoRows):
				logger.Err(err).Msg("cache node maintenance: not found")
				errorMessage = consoleCacheNodeNotFound
			default:
				logger.Err(err).Msg("cache node maintenance: set failed")
				errorMessage = "Failed to update maintenance mode"
			}
			nodes, listErr := selectCacheNodeListItems(ctx, dbc, ad)
			if listErr != nil {
				logger.Err(listErr).Msg(consoleCacheNodeListReRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			nodeGroups, listErr := selectNodeGroups(ctx, dbc, ad)
			if listErr != nil {
				logger.Err(listErr).Msg(consoleNodeGroupsReRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, consoleCacheNodesTitle, sh.selectedOrgName, components.CacheNodesContent(nodes, nodeGroups, nil, errorMessage))
			if renderErr != nil {
				logger.Err(renderErr).Msg("unable to render cache nodes page with maintenance error")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		state := "disabled"
		if maintenance {
			state = "enabled"
		}
		err = sh.addFlash(ctx, flashMessageKeys.cacheNodes, nil, fmt.Sprintf("Maintenance mode %s for '%s'", state, cacheNodeNameOrID))
		if err != nil {
			logger.Err(err).Msg(unableToSetFlashMessage)
			http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
			return
		}

		validatedRedirect(consoleSuperuserCacheNodes, w, r, http.StatusSeeOther)
	}
}

func consoleCacheNodeGroupHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		cacheNodeNameOrID := chi.URLParam(r, "cachenode")
		if cacheNodeNameOrID == "" {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		if err := parseLimitedForm(w, r, formMaxSize); err != nil {
			logger.Err(err).Msg("unable to parse cache node group form")
			return
		}

		formData := nodeGroupAssignForm{}
		if err := schemaDecoder.Decode(&formData, r.PostForm); err != nil {
			logger.Err(err).Msg("unable to decode cache node group form data")
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		if err := validate.Struct(formData); err != nil {
			logger.Err(err).Msg("unable to validate cache node group form data")
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		var groupErr error
		var flashMsg string
		if formData.NodeGroup == "" {
			groupErr = unsetCacheNodeGroup(ctx, ad, dbc, cacheNodeNameOrID)
			flashMsg = fmt.Sprintf("Node group removed from '%s'", cacheNodeNameOrID)
		} else {
			groupErr = setCacheNodeGroup(ctx, ad, dbc, cacheNodeNameOrID, formData.NodeGroup)
			flashMsg = fmt.Sprintf("Node group '%s' assigned to '%s'", formData.NodeGroup, cacheNodeNameOrID)
		}
		if groupErr != nil {
			var errorMessage string
			switch {
			case errors.Is(groupErr, cdnerrors.ErrForbidden):
				logger.Err(groupErr).Msg("cache node group: not authorized")
				errorMessage = consoleNotAllowedModifyCacheNode
			case errors.Is(groupErr, pgx.ErrNoRows):
				logger.Err(groupErr).Msg("cache node group: not found")
				errorMessage = "Cache node or node group not found"
			default:
				logger.Err(groupErr).Msg("cache node group: update failed")
				errorMessage = "Failed to update node group"
			}
			nodes, listErr := selectCacheNodeListItems(ctx, dbc, ad)
			if listErr != nil {
				logger.Err(listErr).Msg(consoleCacheNodeListReRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			nodeGroups, listErr := selectNodeGroups(ctx, dbc, ad)
			if listErr != nil {
				logger.Err(listErr).Msg(consoleNodeGroupsReRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, consoleCacheNodesTitle, sh.selectedOrgName, components.CacheNodesContent(nodes, nodeGroups, nil, errorMessage))
			if renderErr != nil {
				logger.Err(renderErr).Msg("unable to render cache nodes page with group error")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		err := sh.addFlash(ctx, flashMessageKeys.cacheNodes, nil, flashMsg)
		if err != nil {
			logger.Err(err).Msg(unableToSetFlashMessage)
			http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
			return
		}

		validatedRedirect(consoleSuperuserCacheNodes, w, r, http.StatusSeeOther)
	}
}

func consoleL4LBNodesHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		l4lbNodes, err := selectL4LBNodeListItems(ctx, dbc, ad)
		if err != nil {
			logger.Err(err).Msg("l4lb nodes console: database lookup failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		nodeGroups, err := selectNodeGroups(ctx, dbc, ad)
		if err != nil {
			logger.Err(err).Msg("l4lb nodes console: unable to fetch node groups")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		flashMessageStrings, err := sh.popFlashes(ctx, flashMessageKeys.l4lbNodes, nil)
		if err != nil {
			logger.Err(err).Msg("l4lb nodes console: reading flash messages failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		err = renderConsolePage(ctx, dbc, w, r, ad, consoleL4LBNodesTitle, sh.selectedOrgName, components.L4LBNodesContent(l4lbNodes, nodeGroups, flashMessageStrings, ""))
		if err != nil {
			logger.Err(err).Msg("unable to render l4lb nodes page")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}
}

func consoleL4LBNodeDeleteHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		l4lbNodeNameOrID := chi.URLParam(r, "l4lbnode")
		if l4lbNodeNameOrID == "" {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		err := deleteL4LBNode(ctx, dbc, ad, l4lbNodeNameOrID)
		if err != nil {
			var errorMessage string
			switch {
			case errors.Is(err, cdnerrors.ErrForbidden):
				logger.Err(err).Msg("l4lb nodes console: not authorized to delete L4LB node")
				errorMessage = "Not allowed to delete L4LB node"
			case errors.Is(err, cdnerrors.ErrNotFound):
				logger.Err(err).Msg("l4lb nodes console: L4LB node not found")
				errorMessage = consoleL4LBNodeNotFound
			default:
				logger.Err(err).Msg("l4lb nodes console: deletion failed")
				errorMessage = "L4LB node deletion failed"
			}
			nodes, listErr := selectL4LBNodeListItems(ctx, dbc, ad)
			if listErr != nil {
				logger.Err(listErr).Msg(consoleL4LBNodeListReRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			nodeGroups, listErr := selectNodeGroups(ctx, dbc, ad)
			if listErr != nil {
				logger.Err(listErr).Msg(consoleL4LBNodeGroupsReRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, consoleL4LBNodesTitle, sh.selectedOrgName, components.L4LBNodesContent(nodes, nodeGroups, nil, errorMessage))
			if renderErr != nil {
				logger.Err(renderErr).Msg("unable to render L4LB nodes page with delete error")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		err = sh.addFlash(ctx, flashMessageKeys.l4lbNodes, nil, fmt.Sprintf("L4LB node '%s' deleted!", l4lbNodeNameOrID))
		if err != nil {
			logger.Err(err).Msg(unableToSetFlashMessage)
			http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
			return
		}

		validatedRedirect(consoleSuperuserL4LBNodes, w, r, http.StatusSeeOther)
	}
}

func consoleCreateL4LBNodeHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()
		title := "Add L4LB node"

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		switch r.Method {
		case http.MethodGet:
			err := renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateL4LBNodeContent(components.L4LBNodeFormData{}))
			if err != nil {
				logger.Err(err).Msg("unable to render l4lb node creation page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse create-l4lb-node POST form")
				return
			}

			formData := createNodeForm{}
			err := schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST create-l4lb-node form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			nodeFormData := components.L4LBNodeFormData{
				Name:        formData.Name,
				Description: formData.Description,
				Addresses:   formData.Addresses,
			}

			err = validate.Struct(formData)
			if err != nil {
				validationErrors := err.(validator.ValidationErrors)
				for _, fieldError := range validationErrors {
					switch fieldError.StructField() {
					case "Name":
						nodeFormData.Errors.Name = fieldError.Error()
					case "Description":
						nodeFormData.Errors.Description = fieldError.Error()
					}
				}
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateL4LBNodeContent(nodeFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render l4lb node creation page on validation error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			addresses, err := parseAddressesFromText(formData.Addresses)
			if err != nil {
				nodeFormData.Errors.Addresses = err.Error()
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateL4LBNodeContent(nodeFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render l4lb node creation page on address error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			_, err = createL4LBNode(ctx, dbc, ad, formData.Name, formData.Description, addresses, true)
			if err != nil {
				var addrErr *cdnerrors.AddressConflictError
				switch {
				case errors.As(err, &addrErr):
					nodeFormData.Errors.Addresses = addrErr.Error()
				case errors.Is(err, cdnerrors.ErrAlreadyExists):
					nodeFormData.Errors.Name = consoleAlreadyExists
				default:
					nodeFormData.Errors.ServerError = "L4LB node creation failed"
				}
				logger.Err(err).Msg("l4lb node creation failed")
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateL4LBNodeContent(nodeFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render l4lb node creation page on error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			err = sh.addFlash(ctx, flashMessageKeys.l4lbNodes, nil, fmt.Sprintf("L4LB node '%s' created!", formData.Name))
			if err != nil {
				logger.Err(err).Msg(unableToSetFlashMessage)
				http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
				return
			}

			validatedRedirect(consoleSuperuserL4LBNodes, w, r, http.StatusSeeOther)
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for create-l4lb-node handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
	}
}

func consoleEditL4LBNodeHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		l4lbNodeNameOrID := chi.URLParam(r, "l4lbnode")
		if l4lbNodeNameOrID == "" {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		title := fmt.Sprintf("Edit L4LB node: %s", l4lbNodeNameOrID)

		switch r.Method {
		case http.MethodGet:
			l4lbNode, err := selectL4LBNode(ctx, dbc, ad, l4lbNodeNameOrID)
			if err != nil {
				logger.Err(err).Msg("edit l4lb node: unable to fetch l4lb node")
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					err := renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.ConsoleErrorContent(consoleNotAllowedModifyL4LBNode))
					if err != nil {
						logger.Err(err).Msg("unable to render edit l4lb node error page")
						http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					}
				case errors.Is(err, pgx.ErrNoRows):
					err := renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.ConsoleErrorContent(consoleL4LBNodeNotFound))
					if err != nil {
						logger.Err(err).Msg("unable to render edit l4lb node error page")
						http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					}
				default:
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			formData := components.L4LBNodeFormData{
				Name:        l4lbNode.Name,
				Description: l4lbNode.Description,
				Addresses:   components.AddressesString(l4lbNode.Node),
			}

			err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.EditL4LBNodeContent(l4lbNodeNameOrID, formData))
			if err != nil {
				logger.Err(err).Msg("unable to render edit l4lb node page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse edit-l4lb-node POST form")
				return
			}

			formData := createNodeForm{}
			err := schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST edit-l4lb-node form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			nodeFormData := components.L4LBNodeFormData{
				Name:        formData.Name,
				Description: formData.Description,
				Addresses:   formData.Addresses,
			}

			err = validate.Struct(formData)
			if err != nil {
				validationErrors := err.(validator.ValidationErrors)
				for _, fieldError := range validationErrors {
					switch fieldError.StructField() {
					case "Name":
						nodeFormData.Errors.Name = fieldError.Error()
					case "Description":
						nodeFormData.Errors.Description = fieldError.Error()
					}
				}
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.EditL4LBNodeContent(l4lbNodeNameOrID, nodeFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render edit l4lb node page on validation error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			addresses, err := parseAddressesFromText(formData.Addresses)
			if err != nil {
				nodeFormData.Errors.Addresses = err.Error()
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.EditL4LBNodeContent(l4lbNodeNameOrID, nodeFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render edit l4lb node page on address error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			_, err = updateL4LBNode(ctx, dbc, ad, l4lbNodeNameOrID, formData.Name, formData.Description, addresses)
			if err != nil {
				logger.Err(err).Msg("l4lb node update failed")
				var addrErr *cdnerrors.AddressConflictError
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					nodeFormData.Errors.ServerError = consoleNotAllowedModifyL4LBNode
				case errors.Is(err, pgx.ErrNoRows):
					nodeFormData.Errors.ServerError = consoleL4LBNodeNotFound
				case errors.As(err, &addrErr):
					nodeFormData.Errors.Addresses = addrErr.Error()
				case errors.Is(err, cdnerrors.ErrAlreadyExists):
					nodeFormData.Errors.Name = consoleAlreadyExists
				default:
					nodeFormData.Errors.ServerError = "L4LB node update failed"
				}
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.EditL4LBNodeContent(l4lbNodeNameOrID, nodeFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render edit l4lb node page on error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			err = sh.addFlash(ctx, flashMessageKeys.l4lbNodes, nil, fmt.Sprintf("L4LB node '%s' updated!", formData.Name))
			if err != nil {
				logger.Err(err).Msg(unableToSetFlashMessage)
				http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
				return
			}

			validatedRedirect(consoleSuperuserL4LBNodes, w, r, http.StatusSeeOther)
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for edit-l4lb-node handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
	}
}

func consoleL4LBNodeMaintenanceHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		l4lbNodeNameOrID := chi.URLParam(r, "l4lbnode")
		if l4lbNodeNameOrID == "" {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		if err := parseLimitedForm(w, r, formMaxSize); err != nil {
			logger.Err(err).Msg("unable to parse l4lb node maintenance form")
			return
		}

		// Checkbox sends "maintenance=on" when checked, absent when unchecked
		maintenance := r.Form.Get("maintenance") == "on"

		err := setL4LBNodeMaintenance(ctx, ad, dbc, l4lbNodeNameOrID, maintenance)
		if err != nil {
			var errorMessage string
			switch {
			case errors.Is(err, cdnerrors.ErrForbidden):
				logger.Err(err).Msg("l4lb node maintenance: not authorized")
				errorMessage = consoleNotAllowedModifyL4LBNode
			case errors.Is(err, pgx.ErrNoRows):
				logger.Err(err).Msg("l4lb node maintenance: not found")
				errorMessage = consoleL4LBNodeNotFound
			default:
				logger.Err(err).Msg("l4lb node maintenance: set failed")
				errorMessage = "Failed to update maintenance mode"
			}
			nodes, listErr := selectL4LBNodeListItems(ctx, dbc, ad)
			if listErr != nil {
				logger.Err(listErr).Msg(consoleL4LBNodeListReRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			nodeGroups, listErr := selectNodeGroups(ctx, dbc, ad)
			if listErr != nil {
				logger.Err(listErr).Msg(consoleL4LBNodeGroupsReRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, consoleL4LBNodesTitle, sh.selectedOrgName, components.L4LBNodesContent(nodes, nodeGroups, nil, errorMessage))
			if renderErr != nil {
				logger.Err(renderErr).Msg("unable to render L4LB nodes page with maintenance error")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		state := "disabled"
		if maintenance {
			state = "enabled"
		}
		err = sh.addFlash(ctx, flashMessageKeys.l4lbNodes, nil, fmt.Sprintf("Maintenance mode %s for '%s'", state, l4lbNodeNameOrID))
		if err != nil {
			logger.Err(err).Msg(unableToSetFlashMessage)
			http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
			return
		}

		validatedRedirect(consoleSuperuserL4LBNodes, w, r, http.StatusSeeOther)
	}
}

func consoleL4LBNodeGroupHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		l4lbNodeNameOrID := chi.URLParam(r, "l4lbnode")
		if l4lbNodeNameOrID == "" {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		if err := parseLimitedForm(w, r, formMaxSize); err != nil {
			logger.Err(err).Msg("unable to parse l4lb node group form")
			return
		}

		formData := nodeGroupAssignForm{}
		if err := schemaDecoder.Decode(&formData, r.PostForm); err != nil {
			logger.Err(err).Msg("unable to decode l4lb node group form data")
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		if err := validate.Struct(formData); err != nil {
			logger.Err(err).Msg("unable to validate l4lb node group form data")
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		var groupErr error
		var flashMsg string
		if formData.NodeGroup == "" {
			groupErr = unsetL4LBNodeGroup(ctx, ad, dbc, l4lbNodeNameOrID)
			flashMsg = fmt.Sprintf("Node group removed from '%s'", l4lbNodeNameOrID)
		} else {
			groupErr = setL4LBNodeGroup(ctx, ad, dbc, l4lbNodeNameOrID, formData.NodeGroup)
			flashMsg = fmt.Sprintf("Node group '%s' assigned to '%s'", formData.NodeGroup, l4lbNodeNameOrID)
		}
		if groupErr != nil {
			var errorMessage string
			switch {
			case errors.Is(groupErr, cdnerrors.ErrForbidden):
				logger.Err(groupErr).Msg("l4lb node group: not authorized")
				errorMessage = consoleNotAllowedModifyL4LBNode
			case errors.Is(groupErr, pgx.ErrNoRows):
				logger.Err(groupErr).Msg("l4lb node group: not found")
				errorMessage = "L4LB node or node group not found"
			default:
				logger.Err(groupErr).Msg("l4lb node group: update failed")
				errorMessage = "Failed to update node group"
			}
			nodes, listErr := selectL4LBNodeListItems(ctx, dbc, ad)
			if listErr != nil {
				logger.Err(listErr).Msg(consoleL4LBNodeListReRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			nodeGroups, listErr := selectNodeGroups(ctx, dbc, ad)
			if listErr != nil {
				logger.Err(listErr).Msg(consoleL4LBNodeGroupsReRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, consoleL4LBNodesTitle, sh.selectedOrgName, components.L4LBNodesContent(nodes, nodeGroups, nil, errorMessage))
			if renderErr != nil {
				logger.Err(renderErr).Msg("unable to render L4LB nodes page with group error")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		err := sh.addFlash(ctx, flashMessageKeys.l4lbNodes, nil, flashMsg)
		if err != nil {
			logger.Err(err).Msg(unableToSetFlashMessage)
			http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
			return
		}

		validatedRedirect(consoleSuperuserL4LBNodes, w, r, http.StatusSeeOther)
	}
}

func consoleNodeGroupsHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		nodeGroups, err := selectNodeGroups(ctx, dbc, ad)
		if err != nil {
			logger.Err(err).Msg("node groups console: database lookup failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		flashMessageStrings, err := sh.popFlashes(ctx, flashMessageKeys.nodeGroups, nil)
		if err != nil {
			logger.Err(err).Msg("node groups console: reading flash messages failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		err = renderConsolePage(ctx, dbc, w, r, ad, "Node groups", sh.selectedOrgName, components.NodeGroupsContent(nodeGroups, flashMessageStrings, ""))
		if err != nil {
			logger.Err(err).Msg("unable to render node groups page")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}
}

func consoleNodeGroupDeleteHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		nodeGroupNameOrID := chi.URLParam(r, "nodegroup")
		if nodeGroupNameOrID == "" {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		err := deleteNodeGroup(ctx, dbc, ad, nodeGroupNameOrID)
		if err != nil {
			var errorMessage string
			switch {
			case errors.Is(err, cdnerrors.ErrForbidden):
				logger.Err(err).Msg("node groups console: not authorized to delete node group")
				errorMessage = "Not allowed to delete node group"
			case errors.Is(err, cdnerrors.ErrNotFound):
				logger.Err(err).Msg("node groups console: node group not found")
				errorMessage = consoleNodeGroupNotFound
			default:
				var pgErr *pgconn.PgError
				if errors.As(err, &pgErr) && pgErr.Code == pgForeignKeyViolation {
					logger.Err(err).Msg("node group deletion failed: nodes may still be assigned")
					errorMessage = "Cannot delete node group: nodes are still assigned to it"
				} else {
					logger.Err(err).Msg("node groups console: deletion failed")
					errorMessage = "Node group deletion failed"
				}
			}
			nodeGroups, listErr := selectNodeGroups(ctx, dbc, ad)
			if listErr != nil {
				logger.Err(listErr).Msg("node groups console: unable to fetch node group list for re-render")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, "Node groups", sh.selectedOrgName, components.NodeGroupsContent(nodeGroups, nil, errorMessage))
			if renderErr != nil {
				logger.Err(renderErr).Msg("unable to render node groups page with delete error")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		err = sh.addFlash(ctx, flashMessageKeys.nodeGroups, nil, fmt.Sprintf("Node group '%s' deleted!", nodeGroupNameOrID))
		if err != nil {
			logger.Err(err).Msg(unableToSetFlashMessage)
			http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
			return
		}

		validatedRedirect(consoleSuperuserNodeGroups, w, r, http.StatusSeeOther)
	}
}

func consoleCreateNodeGroupHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()
		title := "Add node group"

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		switch r.Method {
		case http.MethodGet:
			err := renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateNodeGroupContent(components.NodeGroupFormData{}))
			if err != nil {
				logger.Err(err).Msg("unable to render node group creation page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse create-node-group POST form")
				return
			}

			formData := createNodeGroupForm{}
			err := schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST create-node-group form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			groupFormData := components.NodeGroupFormData{
				Name:        formData.Name,
				Description: formData.Description,
			}

			err = validate.Struct(formData)
			if err != nil {
				validationErrors := err.(validator.ValidationErrors)
				for _, fieldError := range validationErrors {
					switch fieldError.StructField() {
					case "Name":
						groupFormData.Errors.Name = fieldError.Error()
					case "Description":
						groupFormData.Errors.Description = fieldError.Error()
					}
				}
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateNodeGroupContent(groupFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render node group creation page on validation error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			_, err = insertNodeGroup(ctx, logger, ad, dbc, formData.Name, formData.Description)
			if err != nil {
				if errors.Is(err, cdnerrors.ErrAlreadyExists) {
					groupFormData.Errors.Name = consoleAlreadyExists
				} else {
					groupFormData.Errors.ServerError = "Node group creation failed"
				}
				logger.Err(err).Msg("node group creation failed")
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateNodeGroupContent(groupFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render node group creation page on error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			err = sh.addFlash(ctx, flashMessageKeys.nodeGroups, nil, fmt.Sprintf("Node group '%s' created!", formData.Name))
			if err != nil {
				logger.Err(err).Msg(unableToSetFlashMessage)
				http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
				return
			}

			validatedRedirect(consoleSuperuserNodeGroups, w, r, http.StatusSeeOther)
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for create-node-group handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
	}
}

func consoleEditNodeGroupHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		nodeGroupNameOrID := chi.URLParam(r, "nodegroup")
		if nodeGroupNameOrID == "" {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		title := fmt.Sprintf("Edit node group: %s", nodeGroupNameOrID)

		switch r.Method {
		case http.MethodGet:
			nodeGroup, err := selectNodeGroup(ctx, dbc, ad, nodeGroupNameOrID)
			if err != nil {
				logger.Err(err).Msg("edit node group: unable to fetch node group")
				err := renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.ConsoleErrorContent(consoleNodeGroupNotFound))
				if err != nil {
					logger.Err(err).Msg("unable to render edit node group error page")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			formData := components.NodeGroupFormData{
				Name:        nodeGroup.Name,
				Description: nodeGroup.Description,
			}

			err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.EditNodeGroupContent(nodeGroupNameOrID, formData))
			if err != nil {
				logger.Err(err).Msg("unable to render edit node group page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse edit-node-group POST form")
				return
			}

			formData := createNodeGroupForm{}
			err := schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST edit-node-group form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			groupFormData := components.NodeGroupFormData{
				Name:        formData.Name,
				Description: formData.Description,
			}

			err = validate.Struct(formData)
			if err != nil {
				validationErrors := err.(validator.ValidationErrors)
				for _, fieldError := range validationErrors {
					switch fieldError.StructField() {
					case "Name":
						groupFormData.Errors.Name = fieldError.Error()
					case "Description":
						groupFormData.Errors.Description = fieldError.Error()
					}
				}
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.EditNodeGroupContent(nodeGroupNameOrID, groupFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render edit node group page on validation error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			_, err = updateNodeGroup(ctx, dbc, ad, nodeGroupNameOrID, formData.Name, formData.Description)
			if err != nil {
				logger.Err(err).Msg("node group update failed")
				switch {
				case errors.Is(err, cdnerrors.ErrForbidden):
					groupFormData.Errors.ServerError = "Not allowed to modify node group"
				case errors.Is(err, cdnerrors.ErrNotFound):
					groupFormData.Errors.ServerError = consoleNodeGroupNotFound
				case errors.Is(err, cdnerrors.ErrAlreadyExists):
					groupFormData.Errors.Name = consoleAlreadyExists
				default:
					groupFormData.Errors.ServerError = "Node group update failed"
				}
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.EditNodeGroupContent(nodeGroupNameOrID, groupFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render edit node group page on error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			err = sh.addFlash(ctx, flashMessageKeys.nodeGroups, nil, fmt.Sprintf("Node group '%s' updated!", formData.Name))
			if err != nil {
				logger.Err(err).Msg(unableToSetFlashMessage)
				http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
				return
			}

			validatedRedirect(consoleSuperuserNodeGroups, w, r, http.StatusSeeOther)
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for edit-node-group handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
	}
}

func consoleIPNetworksHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		networks, err := selectNetworks(ctx, dbc, ad, 0)
		if err != nil {
			logger.Err(err).Msg("ip networks console: database lookup failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		flashMessageStrings, err := sh.popFlashes(ctx, flashMessageKeys.ipNetworks, nil)
		if err != nil {
			logger.Err(err).Msg("ip networks console: reading flash messages failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		listItems := ipNetworksToListItems(networks)

		err = renderConsolePage(ctx, dbc, w, r, ad, consoleIPNetworksTitle, sh.selectedOrgName, components.IPNetworksContent(listItems, flashMessageStrings, ""))
		if err != nil {
			logger.Err(err).Msg("unable to render ip networks page")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}
}

func ipNetworksToListItems(networks []ipNetworkWithAllocated) []cdntypes.IPNetworkListItem {
	items := make([]cdntypes.IPNetworkListItem, len(networks))
	for i, n := range networks {
		items[i] = cdntypes.IPNetworkListItem{
			ID:        n.ID,
			Network:   n.Network,
			Allocated: n.Allocated,
		}
	}
	return items
}

func parseUUIDParam(w http.ResponseWriter, r *http.Request, param string) (pgtype.UUID, bool) {
	idStr := chi.URLParam(r, param)
	if idStr == "" {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return pgtype.UUID{}, false
	}
	var id pgtype.UUID
	if err := id.Scan(idStr); err != nil {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return pgtype.UUID{}, false
	}
	return id, true
}

func consoleIPNetworkDeleteHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		networkID, ok := parseUUIDParam(w, r, "networkID")
		if !ok {
			return
		}

		deletedNetwork, err := deleteNetwork(ctx, dbc, ad, networkID.String())
		if err != nil {
			var errorMessage string
			switch {
			case errors.Is(err, cdnerrors.ErrForbidden):
				logger.Err(err).Msg("ip networks console: not authorized to delete network")
				errorMessage = "Not allowed to delete IP network"
			case errors.Is(err, cdnerrors.ErrNotFound):
				logger.Err(err).Msg("ip networks console: network not found")
				errorMessage = consoleIPNetworkNotFound
			default:
				var pgErr *pgconn.PgError
				if errors.As(err, &pgErr) && pgErr.Code == pgForeignKeyViolation {
					logger.Err(err).Msg("ip network deletion failed: addresses are still allocated")
					errorMessage = "Cannot delete IP network: addresses are allocated from it"
				} else {
					logger.Err(err).Msg("ip networks console: deletion failed")
					errorMessage = "IP network deletion failed"
				}
			}
			networks, listErr := selectNetworks(ctx, dbc, ad, 0)
			if listErr != nil {
				logger.Err(listErr).Msg("ip networks console: unable to fetch network list for re-render")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			listItems := ipNetworksToListItems(networks)
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, consoleIPNetworksTitle, sh.selectedOrgName, components.IPNetworksContent(listItems, nil, errorMessage))
			if renderErr != nil {
				logger.Err(renderErr).Msg("unable to render ip networks page with delete error")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		err = sh.addFlash(ctx, flashMessageKeys.ipNetworks, nil, fmt.Sprintf("IP network '%s' deleted!", deletedNetwork.String()))
		if err != nil {
			logger.Err(err).Msg(unableToSetFlashMessage)
			http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
			return
		}

		validatedRedirect(consoleSuperuserIPNetworks, w, r, http.StatusSeeOther)
	}
}

func consoleCreateIPNetworkHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()
		title := "Add IP network"

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		switch r.Method {
		case http.MethodGet:
			err := renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateIPNetworkContent(components.IPNetworkFormData{}))
			if err != nil {
				logger.Err(err).Msg("unable to render ip network creation page")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse create-ip-network POST form")
				return
			}

			formData := createIPNetworkForm{}
			err := schemaDecoder.Decode(&formData, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST create-ip-network form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			ipFormData := components.IPNetworkFormData{
				Network: formData.Network,
			}

			err = validate.Struct(formData)
			if err != nil {
				validationErrors := err.(validator.ValidationErrors)
				for _, fieldError := range validationErrors {
					switch fieldError.StructField() {
					case "Network":
						ipFormData.Errors.Network = "network prefix is required"
					}
				}
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateIPNetworkContent(ipFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render ip network creation page on validation error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			parsedPrefix, parseErr := netip.ParsePrefix(formData.Network)
			if parseErr != nil {
				ipFormData.Errors.Network = "not a valid network prefix (e.g. 198.51.100.0/24)"
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateIPNetworkContent(ipFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render ip network creation page on validation error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			prefix := parsedPrefix.Masked()

			_, err = insertNetwork(ctx, dbc, prefix, ad)
			if err != nil {
				switch {
				case errors.Is(err, cdnerrors.ErrAlreadyExists):
					ipFormData.Errors.Network = consoleAlreadyExists
				case errors.Is(err, cdnerrors.ErrExclutionViolation):
					ipFormData.Errors.Network = "overlaps with an existing network"
				case errors.Is(err, cdnerrors.ErrCheckViolation):
					ipFormData.Errors.Network = "not a valid network prefix"
				default:
					ipFormData.Errors.ServerError = "IP network creation failed"
				}
				logger.Err(err).Msg("ip network creation failed")
				err = renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateIPNetworkContent(ipFormData))
				if err != nil {
					logger.Err(err).Msg("unable to render ip network creation page on error")
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			err = sh.addFlash(ctx, flashMessageKeys.ipNetworks, nil, fmt.Sprintf("IP network '%s' added!", prefix.String()))
			if err != nil {
				logger.Err(err).Msg(unableToSetFlashMessage)
				http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
				return
			}

			validatedRedirect(consoleSuperuserIPNetworks, w, r, http.StatusSeeOther)
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for create-ip-network handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		}
	}
}

func consoleUsersHandler(dbc *dbConn) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		users, err := selectUserListItems(ctx, dbc, ad)
		if err != nil {
			logger.Err(err).Msg("users console: database lookup failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		flashMessageStrings, err := sh.popFlashes(ctx, flashMessageKeys.users, nil)
		if err != nil {
			logger.Err(err).Msg("users console: reading flash messages failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		sessionCounts, err := userSessionCounts(ctx, sh.store)
		if err != nil {
			logger.Err(err).Msg("users console: counting sessions failed")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}

		err = renderConsolePage(ctx, dbc, w, r, ad, consoleUsersTitle, sh.selectedOrgName, components.UsersContent(users, sessionCounts, flashMessageStrings, ""))
		if err != nil {
			logger.Err(err).Msg(consoleUsersRenderErr)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}
}

func consoleUserDeleteHandler(dbc *dbConn) http.HandlerFunc {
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

		displayName, err := deleteUser(ctx, logger, dbc, ad, userID)
		if err != nil {
			var errorMessage string
			switch {
			case errors.Is(err, cdnerrors.ErrSelfDelete):
				logger.Err(err).Msg("users console: user attempted to delete themselves")
				errorMessage = consoleNotAllowedDeleteSelf
			case errors.Is(err, cdnerrors.ErrForbidden):
				logger.Err(err).Msg("users console: not authorized to delete user")
				errorMessage = "Not allowed to delete user"
			case errors.Is(err, cdnerrors.ErrNotFound):
				logger.Err(err).Msg("users console: user not found")
				errorMessage = consoleUserNotFound
			default:
				logger.Err(err).Msg("users console: deletion failed")
				errorMessage = "User deletion failed"
			}
			users, listErr := selectUserListItems(ctx, dbc, ad)
			if listErr != nil {
				logger.Err(listErr).Msg("users console: unable to fetch user list for re-render")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			sessionCounts, countErr := userSessionCounts(ctx, sh.store)
			if countErr != nil {
				logger.Err(countErr).Msg("users console: unable to count sessions for re-render")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, consoleUsersTitle, sh.selectedOrgName, components.UsersContent(users, sessionCounts, nil, errorMessage))
			if renderErr != nil {
				logger.Err(renderErr).Msg(consoleUsersRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		err = sh.addFlash(ctx, flashMessageKeys.users, nil, fmt.Sprintf("User '%s' deleted!", displayName))
		if err != nil {
			logger.Err(err).Msg(unableToSetFlashMessage)
			http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
			return
		}

		validatedRedirect(consoleSuperuserUsers, w, r, http.StatusSeeOther)
	}
}

func consoleCreateUserHandler(dbc *dbConn, a2Slots *argon2Slots) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()
		title := "Add user"

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		renderCreateForm := func(formData components.UserFormData) {
			roles, rolesErr := selectRoles(ctx, dbc)
			if rolesErr != nil {
				logger.Err(rolesErr).Msg("create user: unable to fetch roles")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			orgs, orgsErr := selectOrgs(ctx, dbc, ad)
			if orgsErr != nil {
				logger.Err(orgsErr).Msg("create user: unable to fetch orgs")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			err := renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.CreateUserContent(formData, roles, orgs))
			if err != nil {
				logger.Err(err).Msg(consoleCreateUserRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
		}

		switch r.Method {
		case http.MethodGet:
			renderCreateForm(components.UserFormData{})
		case http.MethodPost:
			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse create-user POST form")
				return
			}

			var formFields components.UserFormFields
			err := schemaDecoder.Decode(&formFields, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST create-user form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			formData := components.UserFormData{
				UserFormFields: formFields,
			}

			err = validate.Struct(formFields)
			if err != nil {
				validationErrors := err.(validator.ValidationErrors)
				for _, fieldError := range validationErrors {
					switch fieldError.StructField() {
					case "DisplayName":
						formData.Errors.DisplayName = fieldError.Error()
					case "Role":
						formData.Errors.Role = fieldError.Error()
					case "Orgs":
						formData.Errors.Org = consoleTooManyOrgs
					}
				}
				renderCreateForm(formData)
				return
			}

			// Validate password via PasswordResetFormFields (carries the validate tags)
			pwFields := components.PasswordResetFormFields{
				Password:        formFields.Password,
				ConfirmPassword: formFields.ConfirmPassword,
			}
			err = validate.Struct(pwFields)
			if err != nil {
				validationErrors := err.(validator.ValidationErrors)
				for _, fieldError := range validationErrors {
					switch fieldError.StructField() {
					case "Password":
						if fieldError.Tag() == "max" {
							formData.Errors.Password = consolePasswordTooLong
						} else {
							formData.Errors.Password = consolePasswordTooShort
						}
					case "ConfirmPassword":
						if fieldError.Tag() == "required" {
							formData.Errors.ConfirmPassword = consolePasswordConfirmRequired
						} else {
							formData.Errors.ConfirmPassword = consolePasswordMismatch
						}
					}
				}
				renderCreateForm(formData)
				return
			}

			// Hash password before the transaction (same pattern as setLocalPassword)
			a2Data, err := passwordToArgon2(ctx, a2Slots, formFields.Password)
			if err != nil {
				logger.Err(err).Msg("create user: unable to hash password")
				if errors.Is(err, cdnerrors.ErrLoginBusy) {
					formData.Errors.ServerError = consoleServerBusy
				} else {
					formData.Errors.ServerError = "User creation failed"
				}
				renderCreateForm(formData)
				return
			}

			_, err = createUser(ctx, dbc, formFields.DisplayName, formFields.Role, formFields.Orgs, &a2Data, ad)
			if err != nil {
				switch {
				case errors.Is(err, errUserOrgNotFound), errors.Is(err, cdnerrors.ErrUnableToParseNameOrID):
					formData.Errors.Org = consoleOrgDoesNotExist
				case errors.Is(err, cdnerrors.ErrAlreadyExists):
					formData.Errors.DisplayName = consoleAlreadyExists
				case errors.Is(err, cdnerrors.ErrCheckViolation):
					formData.Errors.DisplayName = "Invalid display name"
				case errors.Is(err, pgx.ErrNoRows):
					formData.Errors.Role = consoleRoleDoesNotExist
				default:
					formData.Errors.ServerError = "User creation failed"
				}
				logger.Err(err).Msg("user creation failed")
				renderCreateForm(formData)
				return
			}

			err = sh.addFlash(ctx, flashMessageKeys.users, nil, fmt.Sprintf("User '%s' created!", formFields.DisplayName))
			if err != nil {
				logger.Err(err).Msg(unableToSetFlashMessage)
				http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
				return
			}

			validatedRedirect(consoleSuperuserUsers, w, r, http.StatusSeeOther)
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for create-user handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
	}
}

func consoleEditUserHandler(dbc *dbConn) http.HandlerFunc {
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

		errorTitle := fmt.Sprintf(consoleEditUserTitleFmt, userID.String())

		// flashes is nil except for the GET: a re-rendered form keeps
		// queued messages for the page the user lands on next
		renderEditForm := func(displayName string, formData components.UserFormData, authProvider string, passwordResetData components.PasswordResetFormData, flashes []string) {
			title := fmt.Sprintf(consoleEditUserTitleFmt, displayName)
			roles, rolesErr := selectRoles(ctx, dbc)
			if rolesErr != nil {
				logger.Err(rolesErr).Msg("edit user: unable to fetch roles")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			orgs, orgsErr := selectOrgs(ctx, dbc, ad)
			if orgsErr != nil {
				logger.Err(orgsErr).Msg("edit user: unable to fetch orgs")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			err := renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.EditUserContent(formData, roles, orgs, authProvider, userID.String(), passwordResetData, flashes), displayName)
			if err != nil {
				logger.Err(err).Msg(consoleEditUserRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
		}

		switch r.Method {
		case http.MethodGet:
			userData, err := selectUserForEdit(ctx, dbc, userID, ad)
			if err != nil {
				logger.Err(err).Msg("edit user: unable to fetch user")
				switch {
				case errors.Is(err, cdnerrors.ErrNotFound):
					renderErr := renderConsolePage(ctx, dbc, w, r, ad, errorTitle, sh.selectedOrgName, components.ConsoleErrorContent(consoleUserNotFound))
					if renderErr != nil {
						logger.Err(renderErr).Msg(consoleEditUserRenderErr)
						http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					}
				default:
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			formData := components.UserFormData{
				DisplayName: userData.DisplayName,
				Role:        userData.RoleName,
				Orgs:        userData.OrgNames,
			}

			flashes, err := sh.popFlashes(ctx, userEditFlashCategory(userID), nil)
			if err != nil {
				logger.Err(err).Msg("edit user: unable to read flash messages")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}

			renderEditForm(userData.DisplayName, formData, userData.AuthProvider, components.PasswordResetFormData{}, flashes)
		case http.MethodPost:
			// Fetch existing user to determine auth provider — needed to
			// enforce that non-local (e.g. Keycloak) users cannot be renamed
			// (the form shows a readonly input, but that is only a UI hint).
			userData, err := selectUserForEdit(ctx, dbc, userID, ad)
			if err != nil {
				logger.Err(err).Msg("edit user POST: unable to fetch user")
				switch {
				case errors.Is(err, cdnerrors.ErrNotFound):
					renderErr := renderConsolePage(ctx, dbc, w, r, ad, errorTitle, sh.selectedOrgName, components.ConsoleErrorContent(consoleUserNotFound))
					if renderErr != nil {
						logger.Err(renderErr).Msg(consoleEditUserRenderErr)
						http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					}
				default:
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			if err := parseLimitedForm(w, r, formMaxSize); err != nil {
				logger.Err(err).Msg("unable to parse edit-user POST form")
				return
			}

			var formFields components.UserFormFields
			err = schemaDecoder.Decode(&formFields, r.PostForm)
			if err != nil {
				logger.Err(err).Msg("unable to decode POST edit-user form data")
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}

			// Non-local users cannot be renamed — ignore submitted name
			if userData.AuthProvider != cdntypes.LocalAuthProvider {
				formFields.DisplayName = userData.DisplayName
			}

			formData := components.UserFormData{
				UserFormFields: formFields,
			}

			err = validate.Struct(formFields)
			if err != nil {
				validationErrors := err.(validator.ValidationErrors)
				for _, fieldError := range validationErrors {
					switch fieldError.StructField() {
					case "DisplayName":
						formData.Errors.DisplayName = fieldError.Error()
					case "Role":
						formData.Errors.Role = fieldError.Error()
					case "Orgs":
						formData.Errors.Org = consoleTooManyOrgs
					}
				}
				renderEditForm(userData.DisplayName, formData, userData.AuthProvider, components.PasswordResetFormData{}, nil)
				return
			}

			_, changed, err := updateUser(ctx, logger, dbc, ad, userID, formFields.DisplayName, formFields.Orgs, formFields.Role)
			if err != nil {
				logger.Err(err).Msg("user update failed")
				switch {
				case errors.Is(err, errUserOrgNotFound), errors.Is(err, cdnerrors.ErrUnableToParseNameOrID):
					// Checked before cdnerrors.ErrNotFound, which
					// errUserOrgNotFound wraps.
					formData.Errors.Org = consoleOrgDoesNotExist
				case errors.Is(err, cdnerrors.ErrForbidden):
					formData.Errors.ServerError = "Not allowed to modify user"
				case errors.Is(err, cdnerrors.ErrNotFound):
					formData.Errors.ServerError = consoleUserNotFound
				case errors.Is(err, cdnerrors.ErrAlreadyExists):
					formData.Errors.DisplayName = consoleAlreadyExists
				case errors.Is(err, cdnerrors.ErrCheckViolation):
					formData.Errors.ServerError = "Invalid user data"
				case errors.Is(err, cdnerrors.ErrNotLocalUser):
					formData.Errors.DisplayName = "Renaming is only available for local users"
				case errors.Is(err, pgx.ErrNoRows):
					formData.Errors.Role = consoleRoleDoesNotExist
				default:
					formData.Errors.ServerError = "User update failed"
				}
				renderEditForm(userData.DisplayName, formData, userData.AuthProvider, components.PasswordResetFormData{}, nil)
				return
			}

			flash := fmt.Sprintf("User '%s' updated!", formFields.DisplayName)
			if changed {
				flash += " Role or organization memberships changed, the user was logged out."
			}
			err = sh.addFlash(ctx, flashMessageKeys.users, nil, flash)
			if err != nil {
				logger.Err(err).Msg(unableToSetFlashMessage)
				http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
				return
			}

			validatedRedirect(consoleSuperuserUsers, w, r, http.StatusSeeOther)
		default:
			logger.Error().Str("method", r.Method).Msg("method not supported for edit-user handler")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
	}
}

func consoleUserResetPasswordHandler(dbc *dbConn, a2Slots *argon2Slots, loginLimiter *loginRateLimiter, loginCache *lru.Cache[string, struct{}]) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logger := hlog.FromRequest(r)
		ctx := r.Context()

		ad, sh, ok := consoleSuperuserCheck(w, r)
		if !ok {
			return
		}

		if r.Method != http.MethodPost {
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}

		userID, ok := parseUUIDParam(w, r, "userID")
		if !ok {
			return
		}

		errorTitle := fmt.Sprintf(consoleEditUserTitleFmt, userID.String())

		renderEditWithPasswordError := func(passwordResetData components.PasswordResetFormData) {
			userData, fetchErr := selectUserForEdit(ctx, dbc, userID, ad)
			if fetchErr != nil {
				logger.Err(fetchErr).Msg("reset password: unable to fetch user for re-render")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}

			title := fmt.Sprintf(consoleEditUserTitleFmt, userData.DisplayName)

			formData := components.UserFormData{
				DisplayName: userData.DisplayName,
				Role:        userData.RoleName,
				Orgs:        userData.OrgNames,
			}

			roles, rolesErr := selectRoles(ctx, dbc)
			if rolesErr != nil {
				logger.Err(rolesErr).Msg("reset password: unable to fetch roles")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			orgs, orgsErr := selectOrgs(ctx, dbc, ad)
			if orgsErr != nil {
				logger.Err(orgsErr).Msg("reset password: unable to fetch orgs")
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, title, sh.selectedOrgName, components.EditUserContent(formData, roles, orgs, userData.AuthProvider, userID.String(), passwordResetData, nil), userData.DisplayName)
			if renderErr != nil {
				logger.Err(renderErr).Msg(consoleEditUserRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
		}

		// Verify user exists and get auth provider
		userData, err := selectUserForEdit(ctx, dbc, userID, ad)
		if err != nil {
			logger.Err(err).Msg("reset password: unable to fetch user")
			if errors.Is(err, cdnerrors.ErrNotFound) {
				renderErr := renderConsolePage(ctx, dbc, w, r, ad, errorTitle, sh.selectedOrgName, components.ConsoleErrorContent(consoleUserNotFound))
				if renderErr != nil {
					logger.Err(renderErr).Msg(consoleEditUserRenderErr)
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
			} else {
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		if userData.AuthProvider != cdntypes.LocalAuthProvider {
			renderErr := renderConsolePage(ctx, dbc, w, r, ad, errorTitle, sh.selectedOrgName, components.ConsoleErrorContent(consolePasswordLocalOnly))
			if renderErr != nil {
				logger.Err(renderErr).Msg(consoleEditUserRenderErr)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
			return
		}

		if err := parseLimitedForm(w, r, formMaxSize); err != nil {
			logger.Err(err).Msg("unable to parse reset-password POST form")
			return
		}

		var formFields components.PasswordResetFormFields
		err = schemaDecoder.Decode(&formFields, r.PostForm)
		if err != nil {
			logger.Err(err).Msg("unable to decode POST reset-password form data")
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		passwordResetData := components.PasswordResetFormData{
			PasswordResetFormFields: formFields,
		}

		err = validate.Struct(formFields)
		if err != nil {
			validationErrors := err.(validator.ValidationErrors)
			for _, fieldError := range validationErrors {
				switch fieldError.StructField() {
				case "Password":
					if fieldError.Tag() == "max" {
						passwordResetData.Errors.Password = consolePasswordTooLong
					} else {
						passwordResetData.Errors.Password = consolePasswordTooShort
					}
				case "ConfirmPassword":
					if fieldError.Tag() == "required" {
						passwordResetData.Errors.ConfirmPassword = consolePasswordConfirmRequired
					} else {
						passwordResetData.Errors.ConfirmPassword = consolePasswordMismatch
					}
				}
			}
			renderEditWithPasswordError(passwordResetData)
			return
		}

		// No client IP key needed: superusers skip the rate limited old
		// password verification.
		_, err = setLocalPassword(ctx, logger, ad, dbc, a2Slots, loginLimiter, loginCache, netip.Prefix{}, userID, "", formFields.Password)
		if err != nil {
			logger.Err(err).Msg("reset password: unable to set password")
			switch {
			case errors.Is(err, cdnerrors.ErrNotLocalUser):
				// Race condition: auth provider changed after the check above.
				// The template won't render the password section for non-local
				// users, so use ConsoleErrorContent instead.
				renderErr := renderConsolePage(ctx, dbc, w, r, ad, fmt.Sprintf(consoleEditUserTitleFmt, userData.DisplayName), sh.selectedOrgName, components.ConsoleErrorContent(consolePasswordLocalOnly))
				if renderErr != nil {
					logger.Err(renderErr).Msg(consoleEditUserRenderErr)
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
			case errors.Is(err, cdnerrors.ErrNotFound):
				renderErr := renderConsolePage(ctx, dbc, w, r, ad, errorTitle, sh.selectedOrgName, components.ConsoleErrorContent(consoleUserNotFound))
				if renderErr != nil {
					logger.Err(renderErr).Msg(consoleEditUserRenderErr)
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
			case errors.Is(err, cdnerrors.ErrForbidden):
				passwordResetData.Errors.ServerError = "Not allowed to reset password for this user."
				renderEditWithPasswordError(passwordResetData)
			case errors.Is(err, cdnerrors.ErrLoginBusy):
				passwordResetData.Errors.ServerError = consoleServerBusy
				renderEditWithPasswordError(passwordResetData)
			default:
				passwordResetData.Errors.ServerError = consolePasswordResetFailed
				renderEditWithPasswordError(passwordResetData)
			}
			return
		}

		err = sh.addFlash(ctx, userEditFlashCategory(userID), nil, fmt.Sprintf("Password for user '%s' has been reset!", userData.DisplayName))
		if err != nil {
			logger.Err(err).Msg(unableToSetFlashMessage)
			http.Error(w, unableToSetFlashMessage, http.StatusInternalServerError)
			return
		}

		validatedRedirect(fmt.Sprintf("/console/superuser/users/%s/edit", userID.String()), w, r, http.StatusSeeOther)
	}
}

func selectCacheNodeListItems(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData) ([]cdntypes.CacheNodeListItem, error) {
	if !ad.Superuser {
		return nil, cdnerrors.ErrForbidden
	}

	rows, err := dbc.dbPool.Query(
		ctx,
		`SELECT
			cache_nodes.id,
			cache_nodes.name,
			cache_nodes.description,
			cache_nodes.maintenance,
			COALESCE(agg_addresses.addresses, ARRAY[]::inet[]) as addresses,
			cache_nodes.node_group_id,
			node_groups.name as node_group_name
		FROM cache_nodes
		LEFT JOIN (
			SELECT node_id, array_agg(address ORDER BY address) as addresses
			FROM cache_node_addresses
			GROUP BY node_id
		) AS agg_addresses ON agg_addresses.node_id = cache_nodes.id
		LEFT JOIN node_groups ON node_groups.id = cache_nodes.node_group_id
		ORDER BY cache_nodes.name
		`,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to query for cache node list items: %w", err)
	}

	cacheNodes, err := pgx.CollectRows(rows, pgx.RowToStructByName[cdntypes.CacheNodeListItem])
	if err != nil {
		return nil, fmt.Errorf("unable to CollectRows for cache node list items: %w", err)
	}

	return cacheNodes, nil
}

func selectL4LBNodeListItems(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData) ([]cdntypes.L4LBNodeListItem, error) {
	if !ad.Superuser {
		return nil, cdnerrors.ErrForbidden
	}

	rows, err := dbc.dbPool.Query(
		ctx,
		`SELECT
			l4lb_nodes.id,
			l4lb_nodes.name,
			l4lb_nodes.description,
			l4lb_nodes.maintenance,
			COALESCE(agg_addresses.addresses, ARRAY[]::inet[]) as addresses,
			l4lb_nodes.node_group_id,
			node_groups.name as node_group_name
		FROM l4lb_nodes
		LEFT JOIN (
			SELECT node_id, array_agg(address ORDER BY address) as addresses
			FROM l4lb_node_addresses
			GROUP BY node_id
		) AS agg_addresses ON agg_addresses.node_id = l4lb_nodes.id
		LEFT JOIN node_groups ON node_groups.id = l4lb_nodes.node_group_id
		ORDER BY l4lb_nodes.name
		`,
	)
	if err != nil {
		return nil, fmt.Errorf("unable to query for l4lb node list items: %w", err)
	}

	l4lbNodes, err := pgx.CollectRows(rows, pgx.RowToStructByName[cdntypes.L4LBNodeListItem])
	if err != nil {
		return nil, fmt.Errorf("unable to CollectRows for l4lb node list items: %w", err)
	}

	return l4lbNodes, nil
}

func selectCacheNode(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, cacheNodeNameOrID string) (cdntypes.CacheNode, error) {
	if !ad.Superuser {
		return cdntypes.CacheNode{}, cdnerrors.ErrForbidden
	}

	var cacheNode cdntypes.CacheNode
	err := pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		cacheNodeIdent, err := newCacheNodeIdentifier(ctx, tx, cacheNodeNameOrID)
		if err != nil {
			return fmt.Errorf("selectCacheNode: unable to find cache node: %w", err)
		}

		rows, err := tx.Query(ctx,
			`SELECT
				cache_nodes.id,
				cache_nodes.name,
				cache_nodes.description,
				cache_nodes.maintenance,
				COALESCE(agg_addresses.addresses, ARRAY[]::inet[]) as addresses
			FROM cache_nodes
			LEFT JOIN (
				SELECT node_id, array_agg(address ORDER BY address) as addresses
				FROM cache_node_addresses
				GROUP BY node_id
			) AS agg_addresses ON agg_addresses.node_id = cache_nodes.id
			WHERE cache_nodes.id = $1`, cacheNodeIdent.id)
		if err != nil {
			return fmt.Errorf("selectCacheNode: query failed: %w", err)
		}

		cacheNode, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[cdntypes.CacheNode])
		if err != nil {
			return fmt.Errorf("selectCacheNode: collect row failed: %w", err)
		}

		return nil
	})
	if err != nil {
		return cdntypes.CacheNode{}, fmt.Errorf("selectCacheNode: transaction failed: %w", err)
	}

	return cacheNode, nil
}

func selectL4LBNode(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, l4lbNodeNameOrID string) (cdntypes.L4LBNode, error) {
	if !ad.Superuser {
		return cdntypes.L4LBNode{}, cdnerrors.ErrForbidden
	}

	var l4lbNode cdntypes.L4LBNode
	err := pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		l4lbNodeIdent, err := newL4LBNodeIdentifier(ctx, tx, l4lbNodeNameOrID)
		if err != nil {
			return fmt.Errorf("selectL4LBNode: unable to find l4lb node: %w", err)
		}

		rows, err := tx.Query(ctx,
			`SELECT
				l4lb_nodes.id,
				l4lb_nodes.name,
				l4lb_nodes.description,
				l4lb_nodes.maintenance,
				COALESCE(agg_addresses.addresses, ARRAY[]::inet[]) as addresses
			FROM l4lb_nodes
			LEFT JOIN (
				SELECT node_id, array_agg(address ORDER BY address) as addresses
				FROM l4lb_node_addresses
				GROUP BY node_id
			) AS agg_addresses ON agg_addresses.node_id = l4lb_nodes.id
			WHERE l4lb_nodes.id = $1`, l4lbNodeIdent.id)
		if err != nil {
			return fmt.Errorf("selectL4LBNode: query failed: %w", err)
		}

		l4lbNode, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[cdntypes.L4LBNode])
		if err != nil {
			return fmt.Errorf("selectL4LBNode: collect row failed: %w", err)
		}

		return nil
	})
	if err != nil {
		return cdntypes.L4LBNode{}, fmt.Errorf("selectL4LBNode: transaction failed: %w", err)
	}

	return l4lbNode, nil
}

func selectNodeGroup(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, nodeGroupNameOrID string) (cdntypes.NodeGroup, error) {
	if !ad.Superuser {
		return cdntypes.NodeGroup{}, cdnerrors.ErrForbidden
	}

	var nodeGroup cdntypes.NodeGroup
	err := pgx.BeginFunc(ctx, dbc.dbPool, func(tx pgx.Tx) error {
		nodeGroupIdent, err := newNodeGroupIdentifier(ctx, tx, nodeGroupNameOrID)
		if err != nil {
			return fmt.Errorf("selectNodeGroup: unable to find node group: %w", err)
		}

		rows, err := tx.Query(ctx,
			"SELECT id, name, description FROM node_groups WHERE id = $1",
			nodeGroupIdent.id)
		if err != nil {
			return fmt.Errorf("selectNodeGroup: query failed: %w", err)
		}

		nodeGroup, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[cdntypes.NodeGroup])
		if err != nil {
			return fmt.Errorf("selectNodeGroup: collect row failed: %w", err)
		}

		return nil
	})
	if err != nil {
		return cdntypes.NodeGroup{}, fmt.Errorf("selectNodeGroup: transaction failed: %w", err)
	}

	return nodeGroup, nil
}

func updateCacheNode(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, cacheNodeNameOrID string, name string, description string, addresses []netip.Addr) (cdntypes.CacheNode, error) {
	if !ad.Superuser {
		return cdntypes.CacheNode{}, cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	var updatedNode cdntypes.CacheNode
	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		cacheNodeIdent, err := newCacheNodeIdentifierForUpdate(dbCtx, tx, cacheNodeNameOrID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return cdnerrors.ErrNotFound
			}
			return fmt.Errorf("updateCacheNode: unable to parse cache node identifier: %w", err)
		}

		var maintenance bool
		err = tx.QueryRow(dbCtx, "UPDATE cache_nodes SET name = $1, description = $2 WHERE id = $3 RETURNING maintenance",
			name, description, cacheNodeIdent.id).Scan(&maintenance)
		if err != nil {
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
				switch pgErr.Code {
				case pgUniqueViolation:
					return cdnerrors.ErrAlreadyExists
				case pgCheckViolation:
					return cdnerrors.ErrCheckViolation
				}
			}
			return fmt.Errorf("updateCacheNode: UPDATE failed: %w", err)
		}

		_, err = tx.Exec(dbCtx, "DELETE FROM cache_node_addresses WHERE node_id = $1", cacheNodeIdent.id)
		if err != nil {
			return fmt.Errorf("updateCacheNode: DELETE addresses failed: %w", err)
		}

		for _, address := range addresses {
			_, err = tx.Exec(dbCtx, "INSERT INTO cache_node_addresses (node_id, address) VALUES ($1, $2)",
				cacheNodeIdent.id, address)
			if err != nil {
				var pgErr *pgconn.PgError
				if errors.As(err, &pgErr) && pgErr.Code == pgUniqueViolation {
					return &cdnerrors.AddressConflictError{Address: address.String()}
				}
				return fmt.Errorf("updateCacheNode: INSERT address failed: %w", err)
			}
		}

		updatedNode = cdntypes.CacheNode{
			ID:          cacheNodeIdent.id,
			Name:        name,
			Description: description,
			Addresses:   addresses,
			Maintenance: maintenance,
		}

		return nil
	})
	if err != nil {
		if errors.Is(err, cdnerrors.ErrNotFound) || errors.Is(err, cdnerrors.ErrAlreadyExists) {
			return cdntypes.CacheNode{}, err
		}
		return cdntypes.CacheNode{}, fmt.Errorf("updateCacheNode: transaction failed: %w", err)
	}

	return updatedNode, nil
}

func updateL4LBNode(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, l4lbNodeNameOrID string, name string, description string, addresses []netip.Addr) (cdntypes.L4LBNode, error) {
	if !ad.Superuser {
		return cdntypes.L4LBNode{}, cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	var updatedNode cdntypes.L4LBNode
	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		l4lbNodeIdent, err := newL4LBNodeIdentifierForUpdate(dbCtx, tx, l4lbNodeNameOrID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return cdnerrors.ErrNotFound
			}
			return fmt.Errorf("updateL4LBNode: unable to parse l4lb node identifier: %w", err)
		}

		var maintenance bool
		err = tx.QueryRow(dbCtx, "UPDATE l4lb_nodes SET name = $1, description = $2 WHERE id = $3 RETURNING maintenance",
			name, description, l4lbNodeIdent.id).Scan(&maintenance)
		if err != nil {
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
				switch pgErr.Code {
				case pgUniqueViolation:
					return cdnerrors.ErrAlreadyExists
				case pgCheckViolation:
					return cdnerrors.ErrCheckViolation
				}
			}
			return fmt.Errorf("updateL4LBNode: UPDATE failed: %w", err)
		}

		_, err = tx.Exec(dbCtx, "DELETE FROM l4lb_node_addresses WHERE node_id = $1", l4lbNodeIdent.id)
		if err != nil {
			return fmt.Errorf("updateL4LBNode: DELETE addresses failed: %w", err)
		}

		for _, address := range addresses {
			_, err = tx.Exec(dbCtx, "INSERT INTO l4lb_node_addresses (node_id, address) VALUES ($1, $2)",
				l4lbNodeIdent.id, address)
			if err != nil {
				var pgErr *pgconn.PgError
				if errors.As(err, &pgErr) && pgErr.Code == pgUniqueViolation {
					return &cdnerrors.AddressConflictError{Address: address.String()}
				}
				return fmt.Errorf("updateL4LBNode: INSERT address failed: %w", err)
			}
		}

		updatedNode = cdntypes.L4LBNode{
			ID:          l4lbNodeIdent.id,
			Name:        name,
			Description: description,
			Addresses:   addresses,
			Maintenance: maintenance,
		}

		return nil
	})
	if err != nil {
		if errors.Is(err, cdnerrors.ErrNotFound) || errors.Is(err, cdnerrors.ErrAlreadyExists) {
			return cdntypes.L4LBNode{}, err
		}
		return cdntypes.L4LBNode{}, fmt.Errorf("updateL4LBNode: transaction failed: %w", err)
	}

	return updatedNode, nil
}

func updateNodeGroup(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, nodeGroupNameOrID string, name string, description string) (cdntypes.NodeGroup, error) {
	if !ad.Superuser {
		return cdntypes.NodeGroup{}, cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	var updatedGroup cdntypes.NodeGroup
	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		nodeGroupIdent, err := newNodeGroupIdentifierForUpdate(dbCtx, tx, nodeGroupNameOrID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return cdnerrors.ErrNotFound
			}
			return fmt.Errorf("updateNodeGroup: unable to parse node group identifier: %w", err)
		}

		_, err = tx.Exec(dbCtx, "UPDATE node_groups SET name = $1, description = $2 WHERE id = $3",
			name, description, nodeGroupIdent.id)
		if err != nil {
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
				switch pgErr.Code {
				case pgUniqueViolation:
					return cdnerrors.ErrAlreadyExists
				case pgCheckViolation:
					return cdnerrors.ErrCheckViolation
				}
			}
			return fmt.Errorf("updateNodeGroup: UPDATE failed: %w", err)
		}

		updatedGroup = cdntypes.NodeGroup{
			ID:          nodeGroupIdent.id,
			Name:        name,
			Description: description,
		}

		return nil
	})
	if err != nil {
		if errors.Is(err, cdnerrors.ErrNotFound) || errors.Is(err, cdnerrors.ErrAlreadyExists) {
			return cdntypes.NodeGroup{}, err
		}
		return cdntypes.NodeGroup{}, fmt.Errorf("updateNodeGroup: transaction failed: %w", err)
	}

	return updatedGroup, nil
}

func deleteCacheNode(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, cacheNodeNameOrID string) error {
	if !ad.Superuser {
		return cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		cacheNodeIdent, err := newCacheNodeIdentifierForUpdate(dbCtx, tx, cacheNodeNameOrID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return cdnerrors.ErrNotFound
			}
			return fmt.Errorf("deleteCacheNode: unable to parse cache node identifier: %w", err)
		}

		_, err = tx.Exec(dbCtx, "DELETE FROM cache_node_addresses WHERE node_id = $1", cacheNodeIdent.id)
		if err != nil {
			return fmt.Errorf("deleteCacheNode: DELETE addresses failed: %w", err)
		}

		_, err = tx.Exec(dbCtx, "DELETE FROM cache_nodes WHERE id = $1", cacheNodeIdent.id)
		if err != nil {
			return fmt.Errorf("deleteCacheNode: DELETE node failed: %w", err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("deleteCacheNode: transaction failed: %w", err)
	}

	return nil
}

func deleteL4LBNode(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, l4lbNodeNameOrID string) error {
	if !ad.Superuser {
		return cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		l4lbNodeIdent, err := newL4LBNodeIdentifierForUpdate(dbCtx, tx, l4lbNodeNameOrID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return cdnerrors.ErrNotFound
			}
			return fmt.Errorf("deleteL4LBNode: unable to parse l4lb node identifier: %w", err)
		}

		_, err = tx.Exec(dbCtx, "DELETE FROM l4lb_node_addresses WHERE node_id = $1", l4lbNodeIdent.id)
		if err != nil {
			return fmt.Errorf("deleteL4LBNode: DELETE addresses failed: %w", err)
		}

		_, err = tx.Exec(dbCtx, "DELETE FROM l4lb_nodes WHERE id = $1", l4lbNodeIdent.id)
		if err != nil {
			return fmt.Errorf("deleteL4LBNode: DELETE node failed: %w", err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("deleteL4LBNode: transaction failed: %w", err)
	}

	return nil
}

func deleteNodeGroup(ctx context.Context, dbc *dbConn, ad cdntypes.AuthData, nodeGroupNameOrID string) error {
	if !ad.Superuser {
		return cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		nodeGroupIdent, err := newNodeGroupIdentifierForUpdate(dbCtx, tx, nodeGroupNameOrID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return cdnerrors.ErrNotFound
			}
			return fmt.Errorf("deleteNodeGroup: unable to parse node group identifier: %w", err)
		}

		_, err = tx.Exec(dbCtx, "DELETE FROM node_groups WHERE id = $1", nodeGroupIdent.id)
		if err != nil {
			return fmt.Errorf("deleteNodeGroup: DELETE node group failed: %w", err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("deleteNodeGroup: transaction failed: %w", err)
	}

	return nil
}

func unsetCacheNodeGroup(ctx context.Context, ad cdntypes.AuthData, dbc *dbConn, cacheNodeNameOrID string) error {
	if !ad.Superuser {
		return cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		cacheNodeIdent, err := newCacheNodeIdentifierForUpdate(dbCtx, tx, cacheNodeNameOrID)
		if err != nil {
			return fmt.Errorf("unsetCacheNodeGroup: unable to parse cache node identifier: %w", err)
		}

		_, err = tx.Exec(dbCtx, "UPDATE cache_nodes SET node_group_id = NULL WHERE id = $1", cacheNodeIdent.id)
		if err != nil {
			return fmt.Errorf("unsetCacheNodeGroup: UPDATE failed: %w", err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("unsetCacheNodeGroup: transaction failed: %w", err)
	}

	return nil
}

func unsetL4LBNodeGroup(ctx context.Context, ad cdntypes.AuthData, dbc *dbConn, l4lbNodeNameOrID string) error {
	if !ad.Superuser {
		return cdnerrors.ErrForbidden
	}

	dbCtx, cancel := dbc.detachedContext(ctx)
	defer cancel()

	err := pgx.BeginFunc(dbCtx, dbc.dbPool, func(tx pgx.Tx) error {
		l4lbNodeIdent, err := newL4LBNodeIdentifierForUpdate(dbCtx, tx, l4lbNodeNameOrID)
		if err != nil {
			return fmt.Errorf("unsetL4LBNodeGroup: unable to parse l4lb node identifier: %w", err)
		}

		_, err = tx.Exec(dbCtx, "UPDATE l4lb_nodes SET node_group_id = NULL WHERE id = $1", l4lbNodeIdent.id)
		if err != nil {
			return fmt.Errorf("unsetL4LBNodeGroup: UPDATE failed: %w", err)
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("unsetL4LBNodeGroup: transaction failed: %w", err)
	}

	return nil
}

func parseAddressesFromText(text string) ([]netip.Addr, error) {
	addresses := []netip.Addr{}
	lines := strings.SplitSeq(text, "\n")
	for line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		addr, err := netip.ParseAddr(line)
		if err != nil {
			return nil, fmt.Errorf("invalid IP address %q: %w", line, err)
		}
		addresses = append(addresses, addr)
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	addresses = slices.Compact(addresses)
	return addresses, nil
}
