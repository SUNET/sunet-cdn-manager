package server

import (
	"strings"
	"testing"
)

func TestCanonicalizeDomainPublicSuffix(t *testing.T) {
	tests := []struct {
		description string
		input       string
		want        string
		errContains string
	}{
		{description: "registrable domain", input: "example.se", want: "example.se"},
		{description: "subdomain", input: "stuff.example.se", want: "stuff.example.se"},
		{description: "per-host name", input: "srv-www1.example.se", want: "srv-www1.example.se"},
		{description: "deep per-host name", input: "a.b.c.example.se", want: "a.b.c.example.se"},
		{description: "multi-label ICANN suffix", input: "foo.co.uk", want: "foo.co.uk"},
		{description: "private section suffix", input: "mysite.github.io", want: "mysite.github.io"},
		{description: "trailing dot is stripped", input: "example.se.", want: "example.se"},
		{description: "IDN is checked after punycode conversion", input: "räksmörgås.example.se", want: "xn--rksmrgs-5wao1o.example.se"},

		{description: "bare ICANN suffix", input: "se", errContains: "is itself a public suffix"},
		{description: "bare multi-label ICANN suffix", input: "co.uk", errContains: "is itself a public suffix"},
		{description: "bare private suffix", input: "github.io", errContains: "is itself a public suffix"},
		{description: "single label", input: "intranet", errContains: "not in the public suffix list"},
		{description: "unlisted suffix internal", input: "foo.internal", errContains: "not in the public suffix list"},
		{description: "unlisted suffix local", input: "foo.local", errContains: "not in the public suffix list"},
		{description: "unlisted suffix localhost", input: "foo.localhost", errContains: "not in the public suffix list"},
		{description: "unlisted suffix example", input: "foo.example", errContains: "not in the public suffix list"},
		{description: "unlisted suffix notatld", input: "foo.notatld", errContains: "not in the public suffix list"},
		{description: "localhost", input: "localhost", errContains: "not in the public suffix list"},

		{description: "IP literal keeps its existing error", input: "127.0.0.1", errContains: "looks like an IP address"},
		{description: "space in name is rejected", input: "example .nu", errContains: "unable to do IDN domain parsing"},
	}

	for _, test := range tests {
		t.Run(test.description, func(t *testing.T) {
			got, err := canonicalizeDomain(test.input)
			if test.errContains != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil (result %q)", test.errContains, got)
				}
				if !strings.Contains(err.Error(), test.errContains) {
					t.Fatalf("expected error containing %q, got: %v", test.errContains, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if got != test.want {
				t.Errorf("expected %q, got %q", test.want, got)
			}
		})
	}
}
