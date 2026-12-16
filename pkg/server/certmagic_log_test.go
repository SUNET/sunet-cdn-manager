package server

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"go.uber.org/zap"
	"go.uber.org/zap/exp/zapslog"
)

func TestZapToZerologBridge(t *testing.T) {
	var buf bytes.Buffer
	l := newZapLogger(zerolog.New(&buf))
	l.Named("tls").Info("started background certificate maintenance")

	out := buf.String()
	for _, want := range []string{`"level":"info"`, `"logger":"tls"`, `"message":"started background certificate maintenance"`} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q missing %q", out, want)
		}
	}
}

func TestZapPanicStillPanicsAndKeepsLevel(t *testing.T) {
	var buf bytes.Buffer
	l := newZapLogger(zerolog.New(&buf))

	var recovered any
	func() {
		defer func() { recovered = recover() }()
		l.Panic("boom")
	}()

	if recovered == nil {
		t.Error("expected zap Panic to still panic")
	}
	if !strings.Contains(buf.String(), `"level":"panic"`) {
		t.Errorf("output %q does not have panic level", buf.String())
	}
}

func TestZapBridgeReportsOriginatingCaller(t *testing.T) {
	var buf bytes.Buffer
	// Same setup as main.go, with the zerolog caller hook enabled.
	l := newZapLogger(zerolog.New(&buf).With().Caller().Logger())

	l.Info("info call")
	l.Warn("warn call")
	l.Error("error call")
	l.Named("tls").With(zap.String("k", "v")).Info("child call")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 log lines, got %d: %q", len(lines), buf.String())
	}
	for _, line := range lines {
		if !strings.Contains(line, `"caller":"certmagic_log_test.go:`) {
			t.Errorf("caller is not the originating call site: %s", line)
		}
		if strings.Count(line, `"caller"`) != 1 {
			t.Errorf("expected exactly one caller field: %s", line)
		}
	}
}

func TestZapBridgeReportsOriginatingCallerViaSlog(t *testing.T) {
	var buf bytes.Buffer
	l := newZapLogger(zerolog.New(&buf).With().Caller().Logger())

	// Same construction as CertMagic uses for its ACME client.
	sl := slog.New(zapslog.NewHandler(l.Core(), zapslog.WithName("tls.acme_client")))
	sl.Info("slog info call")
	sl.With("k", "v").Warn("slog warn call")
	sl.WithGroup("g").Error("slog error call", "a", 1)

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 log lines, got %d: %q", len(lines), buf.String())
	}
	for _, line := range lines {
		if !strings.Contains(line, `"caller":"certmagic_log_test.go:`) {
			t.Errorf("caller is not the originating call site: %s", line)
		}
		if strings.Count(line, `"caller"`) != 1 {
			t.Errorf("expected exactly one caller field: %s", line)
		}
	}
}
