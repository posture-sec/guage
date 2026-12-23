package sep1

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode"

	"github.com/posture-sec/guage/internal/sanitize"
)

// idnRefusedDetail is the fixed phrase Fetch reports for any refused home domain.
// It is a constant on purpose: the detail must never be built from the input.
const idnRefusedDetail = "the home domain is not a host name Gauge will contact"

func hasNonASCII(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r > unicode.MaxASCII }) >= 0
}

// testIDNRefusal runs as the IDNRefusal subtest of TestFetchBadHostnameIsRefusedBeforeDNS, so the generated test count is unchanged. It pins the ASCII-only boundary of the fetcher. A name with any rune
// above 0x7f is refused at StepHostname before a lookup or a dial, and nothing of
// the internationalized original is carried into the result. The punycode form of
// the same name is the control: every byte is ASCII, so it is accepted and reaches
// the resolver, which proves the line is "ASCII", not "looks like a foreign name".
func testIDNRefusal(t *testing.T) {
	t.Parallel()

	// visible marks a name whose non-ASCII runes are printable, so sanitizing keeps
	// them: the report layer shows such a name with an "(IDN)" flag rather than
	// hiding it. Every other row is invisible or bidi content that sanitizing
	// removes, so nothing of the original may survive in the result.
	refused := map[string]struct {
		domain  string
		visible bool
	}{
		"non-ascii letter":        {"ex\u00e4mple.com", true},
		"mixed ascii and non":     {"example.b\u00fccher.com", true},
		"cyrillic lookalike":      {"\u0435xample.com", true},
		"fullwidth dot":           {"example\uff0ecom", true},
		"non-ascii after the dot": {"example.c\u00f6m", true},
		"zero-width space":        {"exam\u200bple.com", false},
		"zero-width joiner":       {"exam\u200dple.com", false},
		"trailing zero-width":     {"example.com\u200b", false},
		"right-to-left override":  {"example.\u202ecom", false},
	}
	for name, tc := range refused {
		domain := tc.domain
		t.Run("refused/"+name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
				t.Error("a refused host must never be dialed")
			}))
			defer server.Close()
			c, res, rec := clientFor(t, server, map[string][]string{domain: {"93.184.216.34"}})
			// The ASCII check is the stated reason for the refusal, and a later
			// character check would refuse the same input for a different reason.
			// Pin the sentinel so relaxing the check cannot hide behind that one.
			if _, err := ValidateHostname(domain); !errors.Is(err, errHostNotASCII) {
				t.Fatalf("input %q: ValidateHostname error = %v, want the non-ASCII refusal", domain, err)
			}
			got := c.Fetch(context.Background(), domain)

			if got.FailedAt != StepHostname {
				t.Fatalf("input %q: FailedAt = %v (%q), want hostname", domain, got.FailedAt, got.Detail)
			}
			if rec.count() != 0 {
				t.Fatalf("input %q: dial addresses = %v, want none", domain, rec.addresses())
			}
			if n := res.lookups(domain); n != 0 {
				t.Fatalf("input %q: lookups = %d, want none", domain, n)
			}
			if got.Detail != idnRefusedDetail {
				t.Fatalf("input %q: Detail = %q, want the fixed phrase", domain, got.Detail)
			}
			if hasNonASCII(got.Detail) {
				t.Fatalf("input %q: Detail %q carries non-ASCII runes", domain, got.Detail)
			}
			// The echo is the sanitized input and nothing else.
			if got.HomeDomain != sanitize.Text(domain) {
				t.Fatalf("input %q: HomeDomain = %q, want exactly the sanitized input %q", domain, got.HomeDomain, sanitize.Text(domain))
			}
			if tc.visible {
				if _, idn := sanitize.Domain(got.HomeDomain); !idn {
					t.Fatalf("input %q: HomeDomain %q is not flagged IDN", domain, got.HomeDomain)
				}
			} else if hasNonASCII(got.HomeDomain) {
				t.Fatalf("input %q: HomeDomain %q kept invisible or bidi runes", domain, got.HomeDomain)
			}
			if got.Reachable() {
				t.Fatalf("input %q: Reachable() = true", domain)
			}
		})
	}

	t.Run("punycode control is accepted and reaches the resolver", func(t *testing.T) {
		t.Parallel()
		// xn--exmple-cua.com is the punycode form of "exämple.com".
		const puny = "xn--exmple-cua.com"
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(tomlBody(mainnetPass)))
		}))
		defer server.Close()
		c, res, rec := clientFor(t, server, map[string][]string{puny: {"93.184.216.34"}})
		got := c.Fetch(context.Background(), puny)

		// The test server's certificate names example.com, so the fetch itself ends
		// at the transport; what matters is that the name was accepted and used.
		if got.FailedAt == StepHostname {
			t.Fatalf("FailedAt = hostname (%q), want an accepted ASCII name", got.Detail)
		}
		if got.HomeDomain != puny {
			t.Fatalf("HomeDomain = %q, want %q", got.HomeDomain, puny)
		}
		if res.lookups(puny) == 0 || rec.count() == 0 {
			t.Fatalf("lookups = %d dials = %d, want the name to reach the resolver and the dialer", res.lookups(puny), rec.count())
		}
	})
}
