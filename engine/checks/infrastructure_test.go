package checks_test

import (
	"testing"

	"dnsview/checks"
	"dnsview/engine"
)

func TestInfrastructureTermination(t *testing.T) {
	g := checks.NewInfrastructure("example.test")
	g.Add(2, &engine.Result{Target: "example.test", Queries: []engine.Query{
		{Question: "example.test MX", Rcode: "NOERROR", Answers: []engine.Record{{Name: "example.test.", Type: "MX", Data: "0 ."}}},
		{Question: "example.test NS", Error: "timeout"},
		{Question: "example.test A", Rcode: "NOERROR"},
		{Question: "www.example.test A", Rcode: "NOERROR", Answers: []engine.Record{{Name: "www.example.test", Type: "CNAME", Data: "loop.test."}, {Name: "loop.test", Type: "CNAME", Data: "www.example.test."}}},
		{Question: "gone.example.test A", Rcode: "NXDOMAIN", Answers: []engine.Record{{Name: "gone.example.test", Type: "CNAME", Data: "missing.test."}}},
	}})
	g.Add(1, &engine.Result{Target: "example.test", Queries: []engine.Query{
		{Question: "example.test NS", Rcode: "NOERROR", Answers: []engine.Record{{Name: "example.test", Type: "NS", Data: "ns.example.test."}}},
		{Question: "example.test A", Rcode: "NOERROR", Answers: []engine.Record{{Name: "example.test", Type: "A", Data: "192.0.2.1"}, {Name: "missing.test", Type: "A", Data: "192.0.2.2"}, {Name: "www.example.test", Type: "AAAA", Data: "2001:db8::1"}}},
	}})
	roots, links := g.Graph()
	if _, ok := roots["example.test"]; ok {
		t.Fatal("null MX and failed queries produced a standalone root")
	}
	if len(links) != 3 {
		t.Fatalf("unexpected graph: %+v", links)
	}
	for _, link := range links {
		if link.Run != 2 || link.Type != "CNAME" || link.To == "" {
			t.Fatal(link)
		}
	}
}
