package checks_test

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/internal/testdns"

	"codeberg.org/miekg/dns"
)

func TestWatchQuestion(t *testing.T) {
	for _, tc := range []struct{ name, typ, wantName, wantType, wantErr string }{
		{"Example.COM.", "", "Example.COM.", "A", ""},
		{"example.com", "mx", "example.com", "MX", ""},
		{"192.0.2.10", "", "192.0.2.10", "PTR", ""},
		{"bad name!", "A", "", "", "bad name!"},
		{"example.com", "NOPE", "", "", "NOPE"},
		{"example.com", "ANY", "", "", "cannot be watched"},
		{"", "A", "", "", "enter"},
	} {
		name, typ, err := checks.WatchQuestion(tc.name, tc.typ)
		switch {
		case tc.wantErr != "":
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%q %q: got %v, want an error with %q", tc.name, tc.typ, err, tc.wantErr)
			}
		case err != nil || name != tc.wantName || typ != tc.wantType:
			t.Errorf("%q %q: got %q %q %v", tc.name, tc.typ, name, typ, err)
		}
	}
}

func TestWatchCheckThroughAResolver(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{Timeout: 300 * time.Millisecond, Retries: -1, SystemServers: []string{srv.Addr}})
	check := func(name, typ string) checks.WatchState {
		t.Helper()
		st, _ := checks.WatchCheck(context.Background(), e, name, typ, nil)
		return st
	}

	// TTL and order are left out: the same records in another order and
	// with other TTLs are the same state.
	srv.Set("multi.example.test", "multi.example.test. 300 IN A 192.0.2.2", "multi.example.test. 300 IN A 192.0.2.1")
	first := check("multi.example.test", "A")
	if first.Error != "" || first.Status != "NOERROR" || !reflect.DeepEqual(first.Values, []string{"192.0.2.1", "192.0.2.2"}) {
		t.Fatalf("first = %+v", first)
	}
	srv.Set("multi.example.test", "multi.example.test. 17 IN A 192.0.2.1", "multi.example.test. 17 IN A 192.0.2.2")
	if again := check("multi.example.test", "A"); !reflect.DeepEqual(again, first) {
		t.Errorf("TTL or order changed the state: %+v", again)
	}

	if st := check("example.test", "MX"); st.Status != "NOERROR" || !reflect.DeepEqual(st.Values, []string{"10 mail.example.test."}) {
		t.Errorf("MX = %+v", st)
	}
	if st := check("missing.example.test", "A"); st.Error != "" || st.Status != "NXDOMAIN" || len(st.Values) != 0 {
		t.Errorf("missing name = %+v", st)
	}
	if st := check("example.test", "SRV"); st.Error != "" || st.Status != "NODATA" || len(st.Values) != 0 {
		t.Errorf("no records of the type = %+v", st)
	}
	// A code that says the server could not answer is a failed check, not
	// a state to compare.
	if st := check(testdns.RefusedName, "A"); st.Error == "" || !strings.Contains(st.Error, "REFUSED") || st.Status != "" {
		t.Errorf("REFUSED = %+v", st)
	}
	srv.SetRcode(dns.RcodeServerFailure)
	if st := check("example.test", "A"); !strings.Contains(st.Error, "SERVFAIL") {
		t.Errorf("SERVFAIL = %+v", st)
	}
	srv.SetRcode(0)
	silent := engine.Profile{ID: "custom-0", Name: "Silent", Kind: engine.KindServer, Transport: "udp", Addresses: []string{testdns.Silent(t)}}
	if st, _ := checks.WatchCheck(context.Background(), e, "example.test", "A", &silent); !strings.Contains(st.Error, "no response") {
		t.Errorf("no answer = %+v", st)
	}

	// Through a named resolver, and one that has no address.
	other := testdns.StartZone(t, "example.test. 60 IN A 198.51.100.9")
	p := engine.Profile{ID: "custom-1", Name: "Office", Kind: engine.KindServer, Transport: "udp", Addresses: []string{other.Addr}}
	st, qs := checks.WatchCheck(context.Background(), e, "example.test", "A", &p)
	if !reflect.DeepEqual(st.Values, []string{"198.51.100.9"}) || len(qs) != 1 || qs[0].Resolver != "Office" || qs[0].Tags[0] != checks.TagWatch {
		t.Errorf("named resolver: %+v %+v", st, qs)
	}
	home := engine.Profile{ID: "home", Name: "Home", Kind: engine.KindServer}
	if st, _ := checks.WatchCheck(context.Background(), e, "example.test", "A", &home); !strings.Contains(st.Error, "no address") {
		t.Errorf("resolver without an address: %+v", st)
	}
	if st, _ := checks.WatchCheck(context.Background(), e, "bad name!", "A", nil); st.Error == "" {
		t.Error("a bad name was checked")
	}
}

func TestWatchCheckAtTheZonesNameservers(t *testing.T) {
	h := testdns.NewHierarchy(t)
	// The stand-in system resolver has to know the zone's nameservers, as
	// a real resolver would.
	h.Resolver.Set("example.test", "example.test. 300 IN NS ns1.example.test.", "example.test. 300 IN NS ns2.example.test.")
	e := treeEngine(h, h.Resolver)
	auth := engine.Profile{ID: "authoritative", Name: "Authoritative", Kind: engine.KindAuthoritative}
	check := func(name, typ string) (checks.WatchState, []engine.Query) {
		t.Helper()
		return checks.WatchCheck(context.Background(), e, name, typ, &auth)
	}

	st, qs := check("www.example.test", "A")
	if st.Error != "" || st.Status != "NOERROR" || !reflect.DeepEqual(st.Values, []string{"192.0.2.10"}) || len(qs) != 2 {
		t.Fatalf("in sync: %+v (%d queries)", st, len(qs))
	}
	// One nameserver has the new record: both values show, so the change
	// is seen as soon as any server has it.
	h.NS1.Set("www.example.test", "www.example.test. 300 IN A 192.0.2.99")
	if st, _ := check("www.example.test", "A"); !reflect.DeepEqual(st.Values, []string{"192.0.2.10", "192.0.2.99"}) {
		t.Errorf("mid-change: %+v", st)
	}
	h.NS2.Set("www.example.test", "www.example.test. 300 IN A 192.0.2.99")
	if st, _ := check("www.example.test", "A"); !reflect.DeepEqual(st.Values, []string{"192.0.2.99"}) {
		t.Errorf("after the change: %+v", st)
	}
	// One server down is not a failed check while the other answers.
	h.Map(testdns.NS2IP, &testdns.Server{Addr: testdns.Silent(t)})
	if st, _ := check("www.example.test", "A"); st.Error != "" || !reflect.DeepEqual(st.Values, []string{"192.0.2.99"}) {
		t.Errorf("one server down: %+v", st)
	}
	h.Map(testdns.NS1IP, &testdns.Server{Addr: testdns.Silent(t)})
	if st, _ := check("www.example.test", "A"); !strings.Contains(st.Error, "none of the zone's nameservers") {
		t.Errorf("both servers down: %+v", st)
	}
	h.Map(testdns.NS1IP, h.NS1)
	h.Map(testdns.NS2IP, h.NS2)
	if st, _ := check("missing.example.test", "A"); st.Error != "" || st.Status != "NXDOMAIN" {
		t.Errorf("missing name: %+v", st)
	}
	// An alias with no address of its own here is watched by its target.
	for _, s := range []*testdns.Server{h.NS1, h.NS2} {
		s.Set("shop.example.test", "shop.example.test. 300 IN CNAME shops.cdn.invalid.")
	}
	if st, _ := check("shop.example.test", "A"); st.Status != "NOERROR" || !reflect.DeepEqual(st.Values, []string{"CNAME shops.cdn.invalid."}) {
		t.Errorf("alias: %+v", st)
	}
}
