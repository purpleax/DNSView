package checks_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/external"
	"dnsview/internal/testdns"
)

// TestRegistrationAndProviderFindingsArePlain runs the registration and
// provider checks down each of their paths and requires every finding to
// say what it rests on and to carry plain wording.
func TestRegistrationAndProviderFindingsArePlain(t *testing.T) {
	defer checks.PaceForTest(nil, 0, time.Millisecond)()
	h := testdns.NewHierarchy(t)
	e := treeEngine(h, h.Resolver)
	reg := newRegistry(t, e.Log())
	in := func(days int) string {
		return time.Now().Add(time.Duration(days) * 24 * time.Hour).UTC().Format(time.RFC3339)
	}
	reg.rdap["example.test"] = rdapJSON("Example Registrar, Inc.", in(400), "ns1.example.test", "ns2.example.test")
	reg.whois["example.nordap"] = "refer: whois.registry.test\nRegistrar: Whois Registrar Ltd\nRegistry Expiry Date: " + in(10)[:10] + "\nName Server: ns1.elsewhere.test\nDomain Status: clientHold\n"
	for _, name := range []string{"example.test", "example.nordap", "missing.test"} {
		res, err := checks.Registration(context.Background(), e, reg.ext, checks.RegistrationRequest{Name: name}, nil)
		if err != nil {
			t.Fatal(err)
		}
		requireSourced(t, res)
	}
	for _, days := range []int{-3, 20, 45} {
		reg.rdap["example.test"] = rdapJSON("Example Registrar, Inc.", in(days), "ns9.example.test")
		res, err := checks.Registration(context.Background(), e, reg.ext, checks.RegistrationRequest{Name: "example.test"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		requireSourced(t, res)
	}

	de, dh := driftEngine(t)
	dh.NS2.Set("example.test", "example.test. 300 IN MX 10 oldmail.example.test.")
	provider := func(p external.Provider, zone string) *engine.Result {
		t.Helper()
		res, err := checks.Provider(context.Background(), de, p, checks.ProviderRequest{Zone: zone}, nil)
		if err != nil {
			t.Fatal(err)
		}
		requireSourced(t, res)
		return res
	}
	provider(&fakeProvider{ns: []string{"ns1.example.test", "ns2.example.test"}, records: []external.ProviderRecord{
		rec("example.test", "A", "192.0.2.10", 300, -1),
		rec("example.test", "MX", "mail.example.test", 300, 10),
		rec("example.test", "TXT", "v=spf1 -all", 600, -1),
		rec("new.example.test", "A", "192.0.2.77", 300, -1),
		rec("example.test", "HTTPS", "1 . alpn=h3", 300, -1),
	}}, "example.test")
	provider(&fakeProvider{ns: []string{"ns1.provider.test"}, records: []external.ProviderRecord{rec("example.test", "A", "192.0.2.10", 300, -1)}}, "example.test")
	provider(&fakeProvider{ns: []string{"ns1.example.test", "ns2.example.test"}}, "example.test")
	provider(&fakeProvider{}, "")
	provider(&fakeProvider{err: fmt.Errorf("Porkbun did not accept the API key")}, "")
	provider(&fakeProvider{err: fmt.Errorf("Porkbun did not accept the API key")}, "example.test")
}
