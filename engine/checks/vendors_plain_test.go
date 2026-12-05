package checks_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/internal/testdns"
)

// Every vendors finding says what it means in plain words, whether
// companies are recognised, not recognised, absent or unreadable.
func TestVendorsPlainWording(t *testing.T) {
	run := func(t *testing.T, srv *testdns.Server) *engine.Result {
		t.Helper()
		e := engine.New(engine.Options{SystemServers: []string{srv.Addr}, Timeout: 300 * time.Millisecond, Retries: -1})
		res, err := checks.Vendors(context.Background(), e, checks.VendorsRequest{Name: "example.test"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		mailPlain(t, res)
		return res
	}
	known := testdns.Start(t)
	known.Set("example.test.", "example.test. 300 IN NS ada.ns.cloudflare.com.")
	known.Set("example.test.", "example.test. 300 IN MX 1 aspmx.l.google.com.")
	known.Set("example.test.", `example.test. 300 IN TXT "v=spf1 include:sendgrid.net -all"`,
		`example.test. 300 IN TXT "google-site-verification=TOKEN"`, `example.test. 300 IN TXT "mystery-verification=TOKEN"`)
	res := run(t, known)
	if f := titled(t, res, "Receives mail"); !strings.Contains(f.Plain, "Google Workspace") {
		t.Errorf("plain wording does not name the mail provider: %q", f.Plain)
	}

	unknown := testdns.Start(t)
	unknown.Set("example.test.", "example.test. 300 IN NS ns1.unknown.test.")
	unknown.Set("example.test.", `example.test. 300 IN TXT "v=spf1 include:spf.unknown.test -all"`)
	if res := run(t, unknown); len(res.Findings) < 4 {
		t.Errorf("expected a line for each role, got %d findings", len(res.Findings))
	}

	e := engine.New(engine.Options{SystemServers: []string{testdns.Silent(t)}, Timeout: 100 * time.Millisecond, Retries: -1})
	down, err := checks.Vendors(context.Background(), e, checks.VendorsRequest{Name: "example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mailPlain(t, down)
	if down.Findings[0].Severity != checks.SevError {
		t.Errorf("unreadable records should be an error: %+v", down.Findings[0])
	}
}
