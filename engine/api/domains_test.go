package api_test

import (
	"testing"

	"dnsview/store"
)

func TestSavedDomainsAreLocal(t *testing.T) {
	h := start(t)
	var v struct {
		Domains []store.Domain `json:"domains"`
	}
	for _, tc := range []struct {
		body   string
		status int
	}{
		{`{"action":"add","name":"Example.TEST.","notes":"only here","tags":["one"]}`, 200},
		{`{"action":"add","name":"example.test"}`, 409},
		{`{"action":"edit","name":"example.test","tags":[],"favourite":true}`, 200},
		{`{"action":"edit","name":"missing.test"}`, 404},
		{`{"action":"add","name":"192.0.2.1"}`, 400},
		{`{"action":"add","name":"::1"}`, 400},
		{`{"action":"add","name":"."}`, 400},
		{`{"action":"add","name":"https://example.test"}`, 400},
		{`{"action":"add","name":"bad..name"}`, 400},
		{`{"action":"clear"}`, 400},
	} {
		if code, body := h.post(t, "/api/domains", tc.body, &v); code != tc.status {
			t.Errorf("%s: %d %s", tc.body, code, body)
		}
	}
	if h.get(t, "/api/domains", &v) != 200 || len(v.Domains) != 1 || v.Domains[0].Notes != "only here" || !v.Domains[0].Favourite || len(v.Domains[0].Tags) != 0 {
		t.Fatalf("after edit: %+v", v)
	}
	if code, _ := h.post(t, "/api/domains", `{"action":"remove","name":"example.test"}`, &v); code != 200 || len(v.Domains) != 0 {
		t.Fatal("remove failed")
	}
	if len(h.dns.Seen()) > 0 || len(h.eng.Log().Entries()) > 0 {
		t.Fatal("domain actions issued network requests")
	}
}

func TestSavedParentRelationships(t *testing.T) {
	h := start(t)
	var v struct{ Parents map[string]string }
	for _, name := range []string{"example.test", "www.example.test", "dev.api.example.test", "notexample.test", "other.test"} {
		if err := h.db.ChangeDomain(store.DomainChange{Action: "add", Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	if h.get(t, "/api/domains", &v) != 200 || len(v.Parents) != 2 || v.Parents["www.example.test"] != "example.test" || v.Parents["dev.api.example.test"] != "example.test" {
		t.Fatalf("unexpected parent map: %+v", v)
	}
	v.Parents = nil
	if status, _ := h.post(t, "/api/domains", `{"action":"remove","name":"example.test"}`, &v); status != 200 || len(v.Parents) != 0 {
		t.Fatalf("detached hosts still grouped: %+v", v)
	}
}
