package components

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/a-h/templ"

	"github.com/SUNET/sunet-cdn-manager/pkg/cdntypes"
)

// TestConsolePageHtmxConfig checks that every console page turns off
// htmx's localStorage page cache and makes history misses do a full
// reload. Without the first, page contents such as a new API token's
// secret outlive the session in localStorage. Without the second, the
// browser's back button shows redirectToLoginPage's plain text body
// once the session has ended.
func TestConsolePageHtmxConfig(t *testing.T) {
	username := "admin"
	html := render(t, ConsolePage(&url.URL{Path: "/console"}, "Dashboard", cdntypes.AuthData{Username: &username}, "", nil, templ.Raw(""), ""))

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	if err != nil {
		t.Fatal(err)
	}

	meta := doc.Find(`head meta[name="htmx-config"]`)
	if meta.Length() != 1 {
		t.Fatalf("want exactly one htmx-config meta in <head>, got %d\n--- HTML ---\n%s", meta.Length(), html)
	}

	content, _ := meta.Attr("content")
	var config struct {
		HistoryCacheSize     *int  `json:"historyCacheSize"`
		RefreshOnHistoryMiss *bool `json:"refreshOnHistoryMiss"`
	}
	if err := json.Unmarshal([]byte(content), &config); err != nil {
		t.Fatalf("htmx-config content %q is not valid JSON: %s", content, err)
	}
	if config.HistoryCacheSize == nil || *config.HistoryCacheSize != 0 {
		t.Errorf("historyCacheSize: want 0, got content %q", content)
	}
	if config.RefreshOnHistoryMiss == nil || !*config.RefreshOnHistoryMiss {
		t.Errorf("refreshOnHistoryMiss: want true, got content %q", content)
	}

	// htmx reads the config when it initializes, so it has to be in the
	// same document as the htmx script.
	if doc.Find(`head script[src*="/htmx.min.js"]`).Length() != 1 {
		t.Errorf("want htmx script in <head>\n--- HTML ---\n%s", html)
	}
}
