package components

import (
	"strings"
	"testing"

	"github.com/SUNET/sunet-cdn-manager/pkg/cdntypes"
	"github.com/jackc/pgx/v5/pgtype"
)

// TestEditUserContentResetPasswordPushesEditURL checks that the reset password
// form keeps the edit page in the address bar, since its own URL only answers
// POST and a reload after a refused reset would otherwise fail.
func TestEditUserContentResetPasswordPushesEditURL(t *testing.T) {
	const userID = "00000001-0000-0000-0000-000000000001"

	html := render(t, EditUserContent(UserFormData{}, nil, nil, cdntypes.LocalAuthProvider, userID, PasswordResetFormData{}, nil))
	for _, want := range []string{
		`action="/console/superuser/users/` + userID + `/reset-password"`,
		`hx-push-url="/console/superuser/users/` + userID + `/edit"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("reset password form missing %q\n%s", want, html)
		}
	}
}

// TestEditUserContentOrgCheckboxes checks that the org choice is a group of
// checkboxes with the user's orgs checked, rather than a single select.
func TestEditUserContentOrgCheckboxes(t *testing.T) {
	orgs := []cdntypes.Org{{Name: "org1"}, {Name: "org2"}, {Name: "org3"}}
	formData := UserFormData{Orgs: []string{"org1", "org3"}}

	html := render(t, EditUserContent(formData, nil, orgs, cdntypes.LocalAuthProvider, "00000001-0000-0000-0000-000000000001", PasswordResetFormData{}, nil))

	if strings.Contains(html, `<select id="org"`) || strings.Contains(html, `name="org"`) {
		t.Errorf("single org select still rendered\n%s", html)
	}
	if !strings.Contains(html, "<fieldset") || !strings.Contains(html, "<legend>Organizations</legend>") {
		t.Errorf("missing Organizations fieldset\n%s", html)
	}
	if n := strings.Count(html, `<input type="checkbox" name="orgs"`); n != 3 {
		t.Errorf("got %d org checkboxes, want 3\n%s", n, html)
	}
	for _, tc := range []struct {
		org     string
		checked bool
	}{{"org1", true}, {"org2", false}, {"org3", true}} {
		prefix := `<input type="checkbox" name="orgs" value="` + tc.org + `"`
		i := strings.Index(html, prefix)
		if i < 0 {
			t.Errorf("checkbox for %s missing\n%s", tc.org, html)
			continue
		}
		tag := html[i : i+strings.Index(html[i:], ">")]
		if got := strings.Contains(tag, "checked"); got != tc.checked {
			t.Errorf("%s checked = %v, want %v (%s)", tc.org, got, tc.checked, tag)
		}
	}
}

// TestUserSessionsContentButtonsNamed checks that each session's End
// button names its session, so a screen reader listing the buttons can tell
// them apart.
func TestUserSessionsContentButtonsNamed(t *testing.T) {
	sessions := UserSessionsData{Sessions: []UserSessionRow{
		{ID: "11111111-0000-4000-8000-000000000001"},
		{ID: "22222222-0000-4000-8000-000000000002"},
	}}

	html := render(t, UserSessionsContent("00000001-0000-0000-0000-000000000001", sessions))
	for _, s := range sessions.Sessions {
		want := `aria-label="End session ` + s.ID + `"`
		if !strings.Contains(html, want) {
			t.Errorf("missing %q\n%s", want, html)
		}
	}
}

// TestUserSessionsContentEndAllWhenEmpty checks that "End all sessions" is
// offered even with no sessions listed: a login in flight is not listed
// yet, and ending all sessions waits for it and ends its session too.
func TestUserSessionsContentEndAllWhenEmpty(t *testing.T) {
	html := render(t, UserSessionsContent("00000001-0000-0000-0000-000000000001", UserSessionsData{}))
	if !strings.Contains(html, "No active sessions") || !strings.Contains(html, "End all sessions") {
		t.Errorf("empty sessions page without the End all button\n%s", html)
	}
}

// TestUsersContentRowControlsNamed checks that each user's Edit, Sessions
// and Delete controls name the user, so screen reader users navigating by
// controls can tell the rows apart, and that each name starts with the
// visible text.
func TestUsersContentRowControlsNamed(t *testing.T) {
	var alice, bob pgtype.UUID
	if err := alice.Scan("00000006-0000-0000-0000-00000000000a"); err != nil {
		t.Fatal(err)
	}
	if err := bob.Scan("00000006-0000-0000-0000-00000000000b"); err != nil {
		t.Fatal(err)
	}
	users := []cdntypes.UserListItem{{ID: alice, DisplayName: "alice"}, {ID: bob, DisplayName: "bob"}}

	html := render(t, UsersContent(users, map[string]int64{alice.String(): 2}, nil, ""))
	for _, want := range []string{
		`aria-label="Sessions (2) of alice"`, `aria-label="Sessions (0) of bob"`, "Sessions (2)</a>",
		`aria-label="Edit alice"`, `aria-label="Edit bob"`,
		`aria-label="Delete alice"`, `aria-label="Delete bob"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q\n%s", want, html)
		}
	}
}
