package store_test

import (
	"database/sql"
	"errors"
	"reflect"
	"testing"

	"dnsview/engine"
	"dnsview/store"
)

func TestSavedDomainLifecycle(t *testing.T) {
	s := open(t)
	id, err := s.AddHistory(&engine.Result{Feature: "lookup", Target: "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.AddWatch("example.test", "A", "system"); err != nil {
		t.Fatal(err)
	}
	group, notes := " Work ", "Test account\nRelease window"
	change := store.DomainChange{Action: "add", Name: " EXAMPLE.Test. ", Group: &group, Tags: []string{"Team A", " Prod ", "prod", ""}, Notes: &notes}
	if err := s.ChangeDomain(change); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"api.example.test", "Bücher.test"} {
		if err := s.ChangeDomain(store.DomainChange{Action: "add", Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"example.test", "XN--BCHER-KVA.TEST."} {
		if err := s.ChangeDomain(store.DomainChange{Action: "add", Name: name}); !errors.Is(err, store.ErrDuplicateDomain) {
			t.Errorf("duplicate %q: %v", name, err)
		}
	}
	yes := true
	if err := s.ChangeDomain(store.DomainChange{Action: "edit", Name: "example.test", Favourite: &yes}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	got, err := db.Domains()
	want := []store.Domain{{Name: "example.test", Favourite: true, Group: "Work", Tags: []string{"Team A", "Prod"}, Notes: notes}, {Name: "api.example.test", Tags: []string{}}, {Name: "xn--bcher-kva.test", Tags: []string{}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("after restart: %+v %v", got, err)
	}
	if err := db.ChangeDomain(store.DomainChange{Action: "remove", Name: "Example.test."}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.HistoryResult(id); err != nil {
		t.Fatal(err)
	}
	if watches, err := db.Watches(); err != nil || len(watches) != 1 {
		t.Fatal("lost watch")
	}
	if _, err := db.ClearHistory(); err != nil {
		t.Fatal(err)
	}
	if domains, err := db.Domains(); err != nil || len(domains) != 2 {
		t.Fatal("history affected domains")
	}
}

func TestInfrastructureDomainBoundaries(t *testing.T) {
	s := open(t)
	for _, target := range []string{"API.Dev.Bücher.com.au.", "xn--bcher-kva.com.au", "notbücher.com.au", "bücher.com.au.other.test", "neighbour.com.au"} {
		if _, err := s.AddHistory(&engine.Result{Feature: "lookup", Target: target}); err != nil {
			t.Fatal(err)
		}
	}
	name, err := store.DomainName("BÜCHER.com.au.")
	if err != nil {
		t.Fatal(err)
	}
	runs, err := s.InfrastructureRuns(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 || runs[0].Target != name || runs[1].Target != "api.dev."+name {
		t.Fatalf("unexpected family: %+v", runs)
	}
}

func TestDomainRootBackfillAndRemoval(t *testing.T) {
	s := open(t)
	path := s.Path()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`DELETE FROM meta WHERE key='domain_roots';
 INSERT INTO domains(name,notes) VALUES ('a.b.example.com.au','kept'),('other.com.au','other');`)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	reopen := func() *store.Store {
		d, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		return d
	}
	s = reopen()
	check := func(want ...string) {
		t.Helper()
		domains, err := s.Domains()
		if err != nil || len(domains) != len(want) {
			t.Fatalf("domains %+v %v", domains, err)
		}
		for i, d := range domains {
			if d.Name != want[i] || d.Name == "a.b.example.com.au" && d.Notes != "kept" {
				t.Fatal(domains)
			}
		}
	}
	change := func(action, name string) {
		t.Helper()
		if err := s.ChangeDomain(store.DomainChange{Action: action, Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	check("a.b.example.com.au", "example.com.au", "other.com.au")
	change("remove", "example.com.au")
	s.Close()
	s = reopen()
	check("a.b.example.com.au", "other.com.au")
	change("add", "api.example.com.au")
	check("a.b.example.com.au", "api.example.com.au", "example.com.au", "other.com.au")
	if err := s.ChangeDomain(store.DomainChange{Action: "remove_family", Name: "api.example.com.au"}); !errors.Is(err, store.ErrInvalidDomain) {
		t.Fatal(err)
	}
	change("remove_family", "example.com.au")
	check("other.com.au")
	change("add", "www.demo.github.io")
	check("demo.github.io", "other.com.au", "www.demo.github.io")
}
