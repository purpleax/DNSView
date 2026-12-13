package api_test

import (
	"fmt"
	"testing"
	"time"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/store"
)

func TestInfrastructureEvidence(t *testing.T) {
	h := start(t)
	now := time.Now().UTC()
	save := func(feature, name string, age time.Duration, qs ...engine.Query) int64 {
		t.Helper()
		id, err := h.db.AddHistory(&engine.Result{Feature: feature, Target: name, Started: now.Add(-age), Queries: qs})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	rr := func(name, typ, data string) engine.Record { return engine.Record{Name: name, Type: typ, Data: data} }
	query := func(question string, answers ...engine.Record) engine.Query {
		return engine.Query{Question: question, Rcode: "NOERROR", Answers: answers}
	}
	other := save("lookup", "notexample.test", 0, query("notexample.test A", rr("notexample.test", "A", "192.0.2.99")))
	// Insert out of time order. Whole RRsets replace earlier ones.
	latest := save("lookup", "EXAMPLE.test.", 0, query("example.test A", rr("example.test.", "A", "192.0.2.3"), rr("example.test", "A", "192.0.2.4")))
	child := save("edge", "www.example.test", time.Hour, query("www.example.test A", rr("www.example.test.", "CNAME", "cdn.cloudflare.net."), rr("cdn.cloudflare.net.", "A", "192.0.2.3")))
	old := save("report", "example.test", 2*time.Hour,
		query("example.test A", rr("example.test", "A", "192.0.2.1")),
		query("example.test NS", rr("example.test", "NS", "alice.ns.cloudflare.com."), rr("example.test", "NS", "alice.ns.cloudflare.com.")),
		query("example.test MX", rr("example.test", "MX", "20 mail.example.test."), rr("example.test", "MX", "5 mail.example.test.")),
		query("mail.example.test AAAA", rr("mail.example.test", "AAAA", "2001:db8::1")),
		query("dnsview-probe-123.example.test A", rr("dnsview-probe-123.example.test", "A", "192.0.2.55")),
		query("unrelated.test A", rr("unrelated.test", "A", "192.0.2.56")))
	type response struct {
		Runs  []store.HistoryItem
		Roots map[string]int64
		Links []checks.Dependency
	}
	const path = "/api/infrastructure?name=Example.test."
	get := func(id int64) response {
		t.Helper()
		var v response
		url := path
		if id > 0 {
			url += fmt.Sprintf("&id=%d", id)
		}
		if h.get(t, url, &v) != 200 {
			t.Fatal(url)
		}
		return v
	}
	got := get(0)
	if len(got.Runs) != 3 || got.Runs[0].ID != latest || got.Roots["www.example.test"] != child || len(got.Links) != 8 {
		t.Fatalf("combined: %+v", got)
	}
	var mx []uint16
	for _, e := range got.Links {
		switch e.Type {
		case "NS":
			if e.Provider != "Cloudflare" || e.Run != old {
				t.Fatal(e)
			}
		case "CNAME":
			if e.Provider != "Cloudflare" || e.Run != child {
				t.Fatal(e)
			}
		case "MX":
			mx = append(mx, *e.Priority)
		case "A":
			if e.Run == old || e.Run == other || e.Provider != "" {
				t.Fatal(e)
			}
		}
	}
	if len(mx) != 2 || mx[0] != 5 || mx[1] != 20 {
		t.Fatal(mx)
	}
	if v := get(latest); len(v.Links) != 2 || len(v.Roots) != 1 {
		t.Fatal(v)
	}
	for _, e := range get(old).Links {
		if e.Run != old {
			t.Fatal(e)
		}
	}
	if h.get(t, path+fmt.Sprintf("&id=%d", other), nil) != 404 || h.get(t, path+"&id=-1", nil) != 400 || h.get(t, "/api/infrastructure?name=.", nil) != 400 {
		t.Fatal("accepted invalid selection")
	}
	if len(h.dns.Seen()) != 0 || len(h.eng.Log().Entries()) != 0 {
		t.Fatal("map issued network requests")
	}
}
