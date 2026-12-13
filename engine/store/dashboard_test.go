package store_test

import (
	"context"
	"testing"
	"time"

	"dnsview/engine"
)

func TestDomainRuns(t *testing.T) {
	s := open(t)
	now := time.Now()
	save := func(feature, target string, age time.Duration) int64 {
		id, err := s.AddHistory(&engine.Result{Feature: feature, Target: target, Started: now.Add(-age)})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	web := save("web", "https://www.xn--bcher-kva.de:443/a?q=test", 0)
	save("web", "https://example.org/?www.xn--bcher-kva.de", 0)
	save("email", "xn--bcher-kva.de", 0)
	dns := save("lookup", "WWW.Bücher.de.", time.Hour)
	reg := save("registration", "xn--bcher-kva.de", time.Minute)
	for i := 0; i < 105; i++ {
		save("lookup", "other.test", 0)
	}
	items, err := s.DomainRuns(context.Background(), "www.xn--bcher-kva.de", "xn--bcher-kva.de")
	if err != nil || len(items) != 3 || items[0].ID != web || items[1].ID != reg || items[2].ID != dns {
		t.Fatalf("matched runs: %+v, %v", items, err)
	}
}
