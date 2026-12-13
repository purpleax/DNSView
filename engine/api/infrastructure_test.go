package api_test

import (
	"fmt"
	"slices"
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

func TestInfrastructureReportWindow(t *testing.T) {
	h := start(t)
	now := time.Now().UTC()
	save := func(feature, target string, age time.Duration, records ...engine.Record) int64 {
		t.Helper()
		run := &engine.Result{Feature: feature, Target: target, Started: now.Add(-age)}
		for _, r := range records {
			run.Queries = append(run.Queries, engine.Query{Question: r.Name + " " + r.Type, Rcode: "NOERROR", Answers: []engine.Record{r}})
		}
		id, err := h.db.AddHistory(run)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	type response struct {
		Baseline int64
		Roots    map[string]int64
		Links    []checks.Dependency
		Runs     []store.HistoryItem
	}
	read := func(id int64) response {
		t.Helper()
		url := "/api/infrastructure?name=example.test"
		if id != 0 {
			url += fmt.Sprintf("&id=%d", id)
		}
		var v response
		if h.get(t, url, &v) != 200 {
			t.Fatal(url)
		}
		return v
	}
	retired := save("lookup", "retired.example.test", 10*time.Hour, engine.Record{Name: "retired.example.test", Type: "A", Data: "192.0.2.1"})
	current := save("lookup", "example.test", 9*time.Hour, engine.Record{Name: "example.test", Type: "MX", Data: "10 mail.example.test."})
	if v := read(0); v.Baseline != 0 || len(v.Links) != 1 || v.Links[0].Run != current || len(v.Roots) != 1 {
		t.Fatalf("no report: %+v", v)
	}
	save("report", "example.test", 8*time.Hour, engine.Record{Name: "example.test", Type: "AAAA", Data: "2001:db8::1"})
	save("edge", "old.example.test", 7*time.Hour, engine.Record{Name: "old.example.test", Type: "CNAME", Data: "retired.test."})
	baseline := save("report", "EXAMPLE.TEST.", 6*time.Hour, engine.Record{Name: "example.test", Type: "NS", Data: "ns.example.test."})
	save("report", "shop.example.test", 5*time.Hour, engine.Record{Name: "shop.example.test", Type: "CNAME", Data: "shop.example.net."})
	save("lookup", "example.test", 4*time.Hour, engine.Record{Name: "example.test", Type: "MX", Data: "10 mx.example.net."})
	v := read(0)
	if v.Baseline != baseline || len(v.Links) != 3 || len(v.Roots) != 2 || len(v.Runs) != 7 {
		t.Fatalf("report window: %+v", v)
	}
	if old := read(retired); len(old.Links) != 1 || old.Links[0].Run != retired || old.Links[0].To != "192.0.2.1" {
		t.Fatalf("historical selection: %+v", old)
	}
	empty := save("report", "example.test", time.Hour)
	if v := read(0); v.Baseline != empty || len(v.Links) != 0 || len(v.Roots) != 0 {
		t.Fatalf("older results leaked into empty report: %+v", v)
	}
}

func TestInfrastructureSavedFamily(t *testing.T) {
	h := start(t)
	now := time.Now()
	for _, child := range []string{"api.example.test", "nested.dev.example.test", "missing.example.test"} {
		if err := h.db.ChangeDomain(store.DomainChange{Action: "add", Name: child}); err != nil {
			t.Fatal(err)
		}
	}
	record := func(name, typ, data string) engine.Query {
		return engine.Query{Question: name + " " + typ, Rcode: "NOERROR", Answers: []engine.Record{{Name: name, Type: typ, Data: data}}}
	}
	save := func(name, feature string, age int, qs ...engine.Query) int64 {
		id, err := h.db.AddHistory(&engine.Result{Target: name, Feature: feature, Started: now.Add(-time.Duration(age) * time.Hour), Queries: qs})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	const root = "example.test"
	const api = "api.example.test"
	const nested = "nested.dev.example.test"
	save(root, "lookup", 6, record(root, "A", "192.0.2.1"))
	save(api, "lookup", 5, record(api, "A", "192.0.2.2"))
	id := save(api, "report", 4, record(api, "CNAME", "cdn.test."), record("cdn.test", "A", "192.0.2.3"), record("old.example.test", "A", "192.0.2.4"), record(root, "MX", "10 retired.test."))
	save(nested, "lookup", 3, record(nested, "AAAA", "2001:db8::1"))
	read := func(extra string, want int, missing ...string) map[string]int64 {
		t.Helper()
		var got struct {
			Links   []checks.Dependency
			Missing []string
		}
		if h.get(t, "/api/infrastructure?name=example.test"+extra, &got) != 200 || len(got.Links) != want {
			t.Fatalf("links: %+v", got)
		}
		if !slices.Equal(got.Missing, missing) {
			t.Fatal(got.Missing)
		}
		ids := map[string]int64{}
		for _, link := range got.Links {
			ids[link.To] = link.Run
		}
		return ids
	}
	if got := read("", 4, "missing.example.test"); got["192.0.2.1"] == 0 || got["192.0.2.3"] != id || got["cdn.test"] != id || got["2001:db8::1"] == 0 {
		t.Fatal(got)
	}
	baseline := save(root, "report", 2, record(root, "NS", "ns.test."), record(nested, "AAAA", "2001:db8::2"))
	if got := read("", 4, "missing.example.test"); got["2001:db8::2"] != baseline || got["192.0.2.3"] != id || got["ns.test"] != baseline {
		t.Fatal(got)
	}
	read(fmt.Sprintf("&id=%d", baseline), 2)
	save(root, "lookup", 1, engine.Query{Question: api + " A", Rcode: "NXDOMAIN"})
	read("", 2, api, "missing.example.test")
	if len(h.dns.Seen()) > 0 || len(h.eng.Log().Entries()) > 0 {
		t.Fatal("opening a family issued network requests")
	}
}
