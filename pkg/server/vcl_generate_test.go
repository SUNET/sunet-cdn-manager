package server

import (
	"strings"
	"testing"

	"github.com/SUNET/sunet-cdn-manager/pkg/cdntypes"
	"github.com/jackc/pgx/v5/pgtype"
)

func testUUID(n byte) pgtype.UUID {
	var id pgtype.UUID
	id.Bytes[15] = n
	id.Valid = true
	return id
}

func testGroup(n byte, name string, isDefault bool, condition *string, position int64) cdntypes.OriginGroup {
	return cdntypes.OriginGroup{
		ID:           testUUID(n),
		DefaultGroup: isDefault,
		Name:         name,
		Condition:    condition,
		Position:     position,
	}
}

func testOrigin(groupID pgtype.UUID, host string, port int, tls bool) cdntypes.Origin {
	return cdntypes.Origin{OriginGroupID: groupID, Host: host, Port: port, TLS: tls, VerifyTLS: tls}
}

func TestGenerateCompleteVclSelection(t *testing.T) {
	confTemplates, err := newConfigTemplates()
	if err != nil {
		t.Fatal(err)
	}

	defaultOnlyGroups := []cdntypes.OriginGroup{testGroup(1, "default", true, nil, 0)}
	defaultOnlyOrigins := []cdntypes.Origin{
		testOrigin(testUUID(1), "198.51.100.10", 80, false),
		testOrigin(testUUID(1), "198.51.100.11", 443, true),
	}

	chainGroups := []cdntypes.OriginGroup{
		testGroup(2, "api", false, new(`req.url ~ "^/api/"`), 0),
		testGroup(3, "static", false, new(`req.http.host == "static.example.com"`), 1),
		testGroup(1, "default", true, nil, 2),
	}
	chainOrigins := []cdntypes.Origin{
		testOrigin(testUUID(2), "10.0.0.1", 443, true),
		testOrigin(testUUID(2), "10.0.0.2", 80, false),
		testOrigin(testUUID(3), "10.0.1.1", 443, true), // static: HTTPS only
		testOrigin(testUUID(1), "10.0.2.1", 443, true),
		testOrigin(testUUID(1), "10.0.2.2", 80, false),
	}

	multilineGroups := []cdntypes.OriginGroup{
		testGroup(2, "api", false, new("req.url ~ \"^/api/\" ||\n    req.url ~ \"^/graphql\""), 0),
		testGroup(1, "default", true, nil, 1),
	}
	multilineOrigins := []cdntypes.Origin{
		testOrigin(testUUID(2), "10.0.0.1", 443, true),
		testOrigin(testUUID(1), "10.0.2.1", 443, true),
	}

	tests := []struct {
		description string
		groups      []cdntypes.OriginGroup
		origins     []cdntypes.Origin
		contains    []string
		notContains []string
	}{
		{
			description: "only default group: plain assignment, no chain",
			groups:      defaultOnlyGroups,
			origins:     defaultOnlyOrigins,
			contains: []string{
				"set req.backend_hint = default_https;",
				"set req.backend_hint = default_http;",
			},
			// NOTE: bare "elseif"/"} else {" are not safe markers here — the
			// vcl_backend_response macro already contains an unrelated
			// "} elseif (...)" for Vary-header handling, and vcl_recv's
			// outer "if (proxy.is_ssl()) {...} else {...}" scheme wrapper
			// always contains "} else {" whether or not a chain exists.
			// "# origin group"/"# default origin group" are only emitted
			// by buildBackendSelection when a chain is actually generated,
			// so they are the precise signal for "no chain".
			notContains: []string{"# origin group", "# default origin group"},
		},
		{
			description: "conditional groups: full chain in position order with owner comments",
			groups:      chainGroups,
			origins:     chainOrigins,
			contains: []string{
				`if (req.url ~ "^/api/") { # origin group "api" (1/2)`,
				`} elseif (req.http.host == "static.example.com") { # origin group "static" (2/2)`,
				`} else { # default origin group "default"`,
				"set req.backend_hint = api_https;",
				"set req.backend_hint = default_https;",
				// static group has no HTTP origin: synth in the HTTP branch
				`return(synth(400, "HTTP request but origin group static has no HTTP origin"));`,
			},
		},
		{
			description: "multiline condition retained as multiple lines",
			groups:      multilineGroups,
			origins:     multilineOrigins,
			contains: []string{
				"if (req.url ~ \"^/api/\" ||\n    req.url ~ \"^/graphql\") { # origin group \"api\" (1/1)",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.description, func(t *testing.T) {
			vcl, err := generateCompleteVcl(confTemplates, test.groups, test.origins, cdntypes.DefaultVCLTemplate)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range test.contains {
				if !strings.Contains(vcl, want) {
					t.Errorf("generated VCL missing %q\n---\n%s", want, vcl)
				}
			}
			for _, unwanted := range test.notContains {
				if strings.Contains(vcl, unwanted) {
					t.Errorf("generated VCL unexpectedly contains %q\n---\n%s", unwanted, vcl)
				}
			}
		})
	}
}

func TestGenerateCompleteVclMissingCond(t *testing.T) {
	confTemplates, err := newConfigTemplates()
	if err != nil {
		t.Fatal(err)
	}

	legacyGroups := []cdntypes.OriginGroup{
		testGroup(1, "default", true, nil, 0),
		testGroup(4, "manual", false, nil, 1), // legacy: no condition
	}
	legacyOrigins := []cdntypes.Origin{
		testOrigin(testUUID(1), "198.51.100.10", 443, true),
		testOrigin(testUUID(4), "198.51.100.20", 443, true),
	}

	tests := []struct {
		description string
		groups      []cdntypes.OriginGroup
		origins     []cdntypes.Origin
	}{
		{
			description: "non-default origin groups must have conditions",
			groups:      legacyGroups,
			origins:     legacyOrigins,
		},
	}

	for _, test := range tests {
		t.Run(test.description, func(t *testing.T) {
			_, err := generateCompleteVcl(confTemplates, test.groups, test.origins, cdntypes.DefaultVCLTemplate)
			if err == nil {
				t.Fatal("expected non-default origin group with a nil condition to error out")
			}
		})
	}
}

// Chain order must follow position, both scheme branches in the same order.
func TestGenerateCompleteVclChainOrder(t *testing.T) {
	confTemplates, err := newConfigTemplates()
	if err != nil {
		t.Fatal(err)
	}
	groups := []cdntypes.OriginGroup{
		// deliberately passed out of position order
		testGroup(3, "second", false, new(`req.url ~ "^/b"`), 1),
		testGroup(2, "first", false, new(`req.url ~ "^/a"`), 0),
		testGroup(1, "default", true, nil, 2),
	}
	origins := []cdntypes.Origin{
		testOrigin(testUUID(2), "10.0.0.1", 443, true),
		testOrigin(testUUID(3), "10.0.1.1", 443, true),
		testOrigin(testUUID(1), "10.0.2.1", 443, true),
	}
	vcl, err := generateCompleteVcl(confTemplates, groups, origins, cdntypes.DefaultVCLTemplate)
	if err != nil {
		t.Fatal(err)
	}
	firstIdx := strings.Index(vcl, `"first" (1/2)`)
	secondIdx := strings.Index(vcl, `"second" (2/2)`)
	if firstIdx == -1 || secondIdx == -1 || firstIdx > secondIdx {
		t.Errorf("chain not ordered by position:\n%s", vcl)
	}
}

func TestGenerateCompleteVclLegacyStable(t *testing.T) {
	confTemplates, err := newConfigTemplates()
	if err != nil {
		t.Fatal(err)
	}
	groups := []cdntypes.OriginGroup{testGroup(1, "default", true, nil, 0)}
	origins := []cdntypes.Origin{
		testOrigin(testUUID(1), "198.51.100.10", 80, false),
		testOrigin(testUUID(1), "198.51.100.11", 443, true),
	}
	vcl, err := generateCompleteVcl(confTemplates, groups, origins, cdntypes.DefaultVCLTemplate)
	if err != nil {
		t.Fatal(err)
	}
	expectedRecvBlock := `# begin SUNET-CDN-MANAGER vcl_recv
  if (proxy.is_ssl()) {
    set req.http.X-Forwarded-Proto = "https";
    set req.backend_hint = default_https;
  } else {
    set req.http.X-Forwarded-Proto = "http";
    set req.backend_hint = default_http;
  }
# end SUNET-CDN-MANAGER vcl_recv`
	if !strings.Contains(vcl, expectedRecvBlock) {
		t.Errorf("legacy vcl_recv block changed:\n%s", vcl)
	}
}

// Rendered macro content must end directly before its end marker, without
// the trailing newline of the template file leaking in as a blank line.
func TestGenerateCompleteVclNoBlankLineBeforeEndMarker(t *testing.T) {
	confTemplates, err := newConfigTemplates()
	if err != nil {
		t.Fatal(err)
	}
	groups := []cdntypes.OriginGroup{testGroup(1, "default", true, nil, 0)}
	origins := []cdntypes.Origin{
		testOrigin(testUUID(1), "198.51.100.10", 80, false),
		testOrigin(testUUID(1), "198.51.100.11", 443, true),
	}
	vcl, err := generateCompleteVcl(confTemplates, groups, origins, cdntypes.DefaultVCLTemplate)
	if err != nil {
		t.Fatal(err)
	}

	for _, macro := range cdntypes.VCLRequiredMacros() {
		endMarker := "# end SUNET-CDN-MANAGER " + macro
		before, _, found := strings.Cut(vcl, endMarker)
		if !found {
			t.Errorf("missing end marker for %s:\n%s", macro, vcl)
			continue
		}
		if strings.HasSuffix(before, "\n\n") {
			t.Errorf("blank line before end marker for %s:\n%s", macro, vcl)
		}
	}
}

func TestGenerateCompleteVclRetryConnectHandling(t *testing.T) {
	confTemplates, err := newConfigTemplates()
	if err != nil {
		t.Fatal(err)
	}
	groups := []cdntypes.OriginGroup{testGroup(1, "default", true, nil, 0)}
	origins := []cdntypes.Origin{
		testOrigin(testUUID(1), "198.51.100.10", 80, false),
		testOrigin(testUUID(1), "198.51.100.11", 443, true),
	}
	vcl, err := generateCompleteVcl(confTemplates, groups, origins, cdntypes.DefaultVCLTemplate)
	if err != nil {
		t.Fatal(err)
	}
	expectedRetryConnectHandling := `  if (bereq.method != "GET" && bereq.method != "HEAD" && bereq.method != "OPTIONS") {
    set bereq.retry_connect = false;
  }`
	if !strings.Contains(vcl, expectedRetryConnectHandling) {
		t.Errorf("retry connect handling missing:\n%s", vcl)
	}
}

func TestNormalizeVCLLineEndings(t *testing.T) {
	tests := []struct {
		description string
		input       string
		expected    string
	}{
		{
			description: "LF only is unchanged",
			input:       "sub vcl_recv {\n}\n",
			expected:    "sub vcl_recv {\n}\n",
		},
		{
			description: "CRLF becomes LF",
			input:       "sub vcl_recv {\r\n}\r\n",
			expected:    "sub vcl_recv {\n}\n",
		},
		{
			description: "mixed CRLF and LF",
			input:       "a\r\nb\nc\r\n",
			expected:    "a\nb\nc\n",
		},
		{
			description: "lone CR becomes LF",
			input:       "a\rb\r\nc",
			expected:    "a\nb\nc",
		},
		{
			description: "CR CR LF is two line breaks",
			input:       "a\r\r\nb",
			expected:    "a\n\nb",
		},
		{
			description: "empty string",
			input:       "",
			expected:    "",
		},
	}

	for _, test := range tests {
		t.Run(test.description, func(t *testing.T) {
			got := normalizeVCLLineEndings(test.input)
			if got != test.expected {
				t.Errorf("got %q, want %q", got, test.expected)
			}
		})
	}
}

func TestGenerateCompleteVclDeliver(t *testing.T) {
	confTemplates, err := newConfigTemplates()
	if err != nil {
		t.Fatal(err)
	}
	groups := []cdntypes.OriginGroup{testGroup(1, "default", true, nil, 0)}
	origins := []cdntypes.Origin{
		testOrigin(testUUID(1), "198.51.100.10", 80, false),
		testOrigin(testUUID(1), "198.51.100.11", 443, true),
	}
	vcl, err := generateCompleteVcl(confTemplates, groups, origins, cdntypes.DefaultVCLTemplate)
	if err != nil {
		t.Fatal(err)
	}
	expectedDeliverBlock := `sub vcl_deliver {
# begin SUNET-CDN-MANAGER vcl_deliver
  # Remove X-Forwarded-Proto from the Vary header sent to the client.`

	for _, want := range []string{
		expectedDeliverBlock,
		`set resp.http.Vary = regsuball(resp.http.Vary, "(?i)(^|,)\s*X-Forwarded-Proto\s*(?=,|$)", "");`,
		`set resp.http.Vary = regsub(resp.http.Vary, "^\s*,\s*", "");`,
		`if (resp.http.Vary ~ "^\s*$") {
      unset resp.http.Vary;
    }`,
		`unset resp.http.Sunet-Cdn-Obj-Url;`,
		`unset resp.http.Sunet-Cdn-Obj-Host;`,
	} {
		if !strings.Contains(vcl, want) {
			t.Errorf("generated VCL missing %q:\n%s", want, vcl)
		}
	}
}

func TestGenerateCompleteVclBackendResponse(t *testing.T) {
	confTemplates, err := newConfigTemplates()
	if err != nil {
		t.Fatal(err)
	}
	groups := []cdntypes.OriginGroup{testGroup(1, "default", true, nil, 0)}
	origins := []cdntypes.Origin{
		testOrigin(testUUID(1), "198.51.100.10", 80, false),
		testOrigin(testUUID(1), "198.51.100.11", 443, true),
	}
	vcl, err := generateCompleteVcl(confTemplates, groups, origins, cdntypes.DefaultVCLTemplate)
	if err != nil {
		t.Fatal(err)
	}
	expectedBackendResponseBlock := `sub vcl_backend_response {
# begin SUNET-CDN-MANAGER vcl_backend_response
  call sunet_cdn_stored_object;`

	for _, want := range []string{
		expectedBackendResponseBlock,
	} {
		if !strings.Contains(vcl, want) {
			t.Errorf("generated VCL missing %q:\n%s", want, vcl)
		}
	}
}

// TestGenerateCompleteVclBackendRefresh verifies the default template has a
// vcl_backend_refresh sub between vcl_backend_fetch and vcl_backend_response
// (the order Vinyl calls them in) and that the manager adds no content of
// its own to it.
func TestGenerateCompleteVclBackendRefresh(t *testing.T) {
	confTemplates, err := newConfigTemplates()
	if err != nil {
		t.Fatal(err)
	}
	groups := []cdntypes.OriginGroup{testGroup(1, "default", true, nil, 0)}
	origins := []cdntypes.Origin{
		testOrigin(testUUID(1), "198.51.100.10", 80, false),
		testOrigin(testUUID(1), "198.51.100.11", 443, true),
	}
	vcl, err := generateCompleteVcl(confTemplates, groups, origins, cdntypes.DefaultVCLTemplate)
	if err != nil {
		t.Fatal(err)
	}
	expectedBackendRefreshBlock := `# end SUNET-CDN-MANAGER vcl_backend_fetch
}

sub vcl_backend_refresh {
# begin SUNET-CDN-MANAGER vcl_backend_refresh
# end SUNET-CDN-MANAGER vcl_backend_refresh
}

sub vcl_backend_response {
`
	if !strings.Contains(vcl, expectedBackendRefreshBlock) {
		t.Errorf("generated VCL missing %q:\n%s", expectedBackendRefreshBlock, vcl)
	}
}

func TestGenerateCompleteVclBackendError(t *testing.T) {
	confTemplates, err := newConfigTemplates()
	if err != nil {
		t.Fatal(err)
	}
	groups := []cdntypes.OriginGroup{testGroup(1, "default", true, nil, 0)}
	origins := []cdntypes.Origin{
		testOrigin(testUUID(1), "198.51.100.10", 80, false),
		testOrigin(testUUID(1), "198.51.100.11", 443, true),
	}
	vcl, err := generateCompleteVcl(confTemplates, groups, origins, cdntypes.DefaultVCLTemplate)
	if err != nil {
		t.Fatal(err)
	}
	expectedBackendErrorBlock := `sub vcl_backend_error {
# begin SUNET-CDN-MANAGER vcl_backend_error
  call sunet_cdn_stored_object;`

	for _, want := range []string{
		expectedBackendErrorBlock,
	} {
		if !strings.Contains(vcl, want) {
			t.Errorf("generated VCL missing %q:\n%s", want, vcl)
		}
	}
}

func TestGenerateCompleteVclPreamble(t *testing.T) {
	confTemplates, err := newConfigTemplates()
	if err != nil {
		t.Fatal(err)
	}
	groups := []cdntypes.OriginGroup{testGroup(1, "default", true, nil, 0)}
	origins := []cdntypes.Origin{
		testOrigin(testUUID(1), "198.51.100.10", 80, false),
		testOrigin(testUUID(1), "198.51.100.11", 443, true),
	}
	vcl, err := generateCompleteVcl(confTemplates, groups, origins, cdntypes.DefaultVCLTemplate)
	if err != nil {
		t.Fatal(err)
	}
	expectedPreambleBlock := `sub sunet_cdn_stored_object {
  # Rules that must apply to every object entering the cache, whether
  # from a backend response (vcl_backend_response) or a synthetic
  # response (vcl_backend_error).

  # Use slash/fellow for storage
  set beresp.storage = storage.fellow;

  # https://www.varnish-software.com/developers/tutorials/avoid-http-to-https-redirect-loops-varnish/#create-cache-variations-based-on-the-x-forwarded-proto-header
  if (!beresp.http.Vary) {
    set beresp.http.Vary = "X-Forwarded-Proto";
  } elseif (beresp.http.Vary !~ "(?i)X-Forwarded-Proto") {
    set beresp.http.Vary = beresp.http.Vary + ", X-Forwarded-Proto";
  }

  # Platform-provided object metadata (URL and Host of the backend request),
  # available to tenant VCL as obj.http.Sunet-Cdn-Obj-Url and
  # obj.http.Sunet-Cdn-Obj-Host, e.g. for ban-lurker-friendly bans.
  # Tenant VCL must not modify or remove these.
  # https://vinyl-cache.org/docs/9.1/users-guide/purging.html
  set beresp.http.Sunet-Cdn-Obj-Url = bereq.url;
  set beresp.http.Sunet-Cdn-Obj-Host = bereq.http.host;

  # ID of the client request that triggered this fetch, returned to
  # clients so cache hits can be traced to the origin request that
  # filled the cache. Tenant VCL must not modify or remove this.
  set beresp.http.Sunet-Cdn-Fetch-Id = bereq.http.Sunet-Cdn-Request-Id;
}`

	for _, want := range []string{
		expectedPreambleBlock,
	} {
		if !strings.Contains(vcl, want) {
			t.Errorf("generated VCL missing %q:\n%s", want, vcl)
		}
	}
}

// TestGenerateCompleteVclTrailingNewline verifies the generated VCL ends in
// exactly one newline no matter how the stored template ends.
func TestGenerateCompleteVclTrailingNewline(t *testing.T) {
	confTemplates, err := newConfigTemplates()
	if err != nil {
		t.Fatal(err)
	}
	groups := []cdntypes.OriginGroup{testGroup(1, "default", true, nil, 0)}
	origins := []cdntypes.Origin{testOrigin(testUUID(1), "10.0.0.1", 443, true)}

	base := strings.TrimRight(cdntypes.DefaultVCLTemplate, "\n")
	for name, suffix := range map[string]string{
		"none":     "",
		"one":      "\n",
		"multiple": "\n\n\n",
	} {
		t.Run(name, func(t *testing.T) {
			vcl, err := generateCompleteVcl(confTemplates, groups, origins, base+suffix)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasSuffix(vcl, "\n") || strings.HasSuffix(vcl, "\n\n") {
				t.Errorf("want exactly one trailing newline, got:\n%q", vcl)
			}
		})
	}
}
