package store_test

import (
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
