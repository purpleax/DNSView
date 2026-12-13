package checks_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/internal/testdns"
)

func snapshot(t *testing.T, e *engine.Engine, name string, before *engine.Result) *engine.Result {
	t.Helper()
	res, err := checks.Snapshot(context.Background(), e, checks.SnapshotRequest{Name: name, Before: before}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Feature != "snapshot" || len(res.Findings) == 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	requireSourced(t, res)
	return res
}

// saved passes a result through JSON, as history does, so a comparison is
// tested against what it would really be given.
func saved(t *testing.T, res *engine.Result) *engine.Result {
	t.Helper()
	var out engine.Result
	viaJSON(t, res, &out)
	return &out
}

func snapRecords(t *testing.T, res *engine.Result) string {
	t.Helper()
	var recs []checks.SnapRecord
	viaJSON(t, res.Findings[0].Evidence["records"], &recs)
	var out []string
	for _, r := range recs {
		out = append(out, r.Type+" "+r.Data)
	}
	return strings.Join(out, " | ")
}

func TestSnapshotAndCompare(t *testing.T) {
	h := testdns.NewHierarchy(t)
	both(h, "app.example.test", "app.example.test. 3600 IN A 192.0.2.10", "app.example.test. 3600 IN A 192.0.2.11")
	both(h, "app.example.test", `app.example.test. 300 IN TXT "note=one"`)
	e := treeEngine(h, h.Resolver)

	first := snapshot(t, e, "app.example.test", nil)
	if f := first.Findings[0]; f.Severity != checks.SevOK || f.Title != "Snapshot of app.example.test: 3 records of 2 types" ||
		f.Evidence["source"] != checks.SnapAuthoritative || f.Evidence["zone"] != "example.test" {
		t.Errorf("snapshot: %+v", f)
	}
	if got := snapRecords(t, first); got != `A 192.0.2.10 | A 192.0.2.11 | TXT "note=one"` {
		t.Errorf("records: %s", got)
	}
	// The records come from the zone's nameservers, not the resolver.
	if src := findingSources(t, first.Findings[0]); len(src) != 9 || !strings.HasPrefix(src[0].Of, "ns1.example.test") || src[0].Answer[0] != "app.example.test. 3600 A 192.0.2.10" {
		t.Errorf("sources: %+v", src)
	}

	// Nothing changed.
	same := snapshot(t, e, "app.example.test", saved(t, first))
	if f := same.Findings[0]; f.Severity != checks.SevOK || !strings.HasPrefix(f.Title, "Nothing has changed at app.example.test since ") || len(same.Findings) != 1 {
		t.Errorf("unchanged: %+v", same.Findings)
	}

	// One address replaced and a lower TTL on the other; the TXT record stays.
	both(h, "app.example.test", "app.example.test. 300 IN A 192.0.2.10", "app.example.test. 300 IN A 192.0.2.99")
	both(h, "app.example.test", `app.example.test. 300 IN TXT "note=one"`)
	after := snapshot(t, e, "app.example.test", saved(t, first))
	head := after.Findings[0]
	if !strings.Contains(head.Title, "app.example.test has changed since ") || !strings.HasSuffix(head.Title, ": 1 added, 1 removed, 1 TTL changed") {
		t.Errorf("headline: %s", head.Title)
	}
	var diff []checks.SnapDiff
	viaJSON(t, head.Evidence["diff"], &diff)
	got := ""
	for _, d := range diff {
		got += d.Type + " " + d.Data + "=" + d.State + " "
	}
	if got != `A 192.0.2.10=ttl A 192.0.2.99=added A 192.0.2.11=removed TXT "note=one"=same ` {
		t.Errorf("diff: %s", got)
	}
	a := titled(t, after, "A records changed")
	if a.Explanation != "Before: 192.0.2.10, 192.0.2.11. Now: 192.0.2.10, 192.0.2.99." {
		t.Errorf("A: %s", a.Explanation)
	}
	// The finding shows both sides: what the earlier snapshot was told
	// and what the nameserver says now.
	src := findingSources(t, a)
	if len(src) != 2 || src[0].For != "Before" || !strings.Contains(src[0].Of, "ns1.example.test") || !strings.Contains(src[0].Of, "in the snapshot taken on") ||
		strings.Join(src[0].Answer, " + ") != "app.example.test. 3600 A 192.0.2.10 + app.example.test. 3600 A 192.0.2.11" ||
		src[1].For != "Now" || strings.Join(src[1].Answer, " + ") != "app.example.test. 300 A 192.0.2.10 + app.example.test. 300 A 192.0.2.99" {
		t.Errorf("A sources: %+v", src)
	}
	ttl := titled(t, after, "TTL changed on 1 record")
	if !strings.Contains(ttl.Explanation, "A 192.0.2.10 from 3600 to 300 seconds") {
		t.Errorf("TTL: %s", ttl.Explanation)
	}
	// A comparison is itself a snapshot, so it can be the next baseline.
	if got := snapRecords(t, after); got != `A 192.0.2.10 | A 192.0.2.99 | TXT "note=one"` {
		t.Errorf("records carried by the comparison: %s", got)
	}
	again := snapshot(t, e, "app.example.test", saved(t, after))
	if !strings.HasPrefix(again.Findings[0].Title, "Nothing has changed") {
		t.Errorf("comparison used as a baseline: %+v", again.Findings[0])
	}
}

func TestSnapshotNamesAMoveBetweenProviders(t *testing.T) {
	h := testdns.NewHierarchy(t)
	both(h, "shop.example.test", "shop.example.test. 300 IN CNAME shop.map.fastly.net.")
	e := treeEngine(h, h.Resolver)
	first := snapshot(t, e, "shop.example.test", nil)
	// The alias answers every question; it is kept once.
	if got := snapRecords(t, first); got != "CNAME shop.map.fastly.net." {
		t.Errorf("records: %s", got)
	}
	both(h, "shop.example.test", "shop.example.test. 300 IN CNAME shop.example.test.cdn.cloudflare.net.")
	after := snapshot(t, e, "shop.example.test", saved(t, first))
	f := titled(t, after, "CNAME records changed")
	if !strings.Contains(f.Explanation, "Before: shop.map.fastly.net. Now: shop.example.test.cdn.cloudflare.net. The name has moved from Fastly to Cloudflare") {
		t.Errorf("move: %s", f.Explanation)
	}
}

func TestSnapshotValidation(t *testing.T) {
	if err := checks.ValidateSnapshot(checks.SnapshotRequest{Name: "192.0.2.1"}); err == nil {
		t.Error("an address was accepted")
	}
	other := &engine.Result{Feature: "health", Target: "www.example.test"}
	if err := checks.ValidateSnapshot(checks.SnapshotRequest{Name: "www.example.test", Before: other}); err == nil || !strings.Contains(err.Error(), "not a snapshot") {
		t.Errorf("another feature's run: %v", err)
	}
	var snap engine.Result
	if err := json.Unmarshal([]byte(`{"feature":"snapshot","target":"www.example.test","findings":[{"severity":"ok","title":"x","explanation":"","evidence":{"records":[]}}]}`), &snap); err != nil {
		t.Fatal(err)
	}
	if err := checks.ValidateSnapshot(checks.SnapshotRequest{Name: "other.example.test", Before: &snap}); err == nil || !strings.Contains(err.Error(), "is of www.example.test") {
		t.Errorf("another name's snapshot: %v", err)
	}
	if err := checks.ValidateSnapshot(checks.SnapshotRequest{Name: "WWW.example.test.", Before: &snap}); err != nil {
		t.Error(err)
	}
}

func TestSnapshotCoverage(t *testing.T) {
	h := testdns.NewHierarchy(t)
	e := treeEngine(h, h.Resolver)
	const name = "empty.example.test"
	empty := snapshot(t, e, name, nil)
	same := snapshot(t, e, name, saved(t, empty))
	if f := same.Findings[0]; f.Severity != checks.SevOK || !strings.Contains(f.Title, "Nothing has changed") {
		t.Errorf("valid empty comparison: %s", f.Title)
	}
	before := saved(t, empty)
	before.Findings[0].Evidence["unread"] = []string{"TXT"}
	both(h, name, `empty.example.test. 300 IN TXT "new"`)
	for _, changed := range []bool{false, true} {
		if changed {
			both(h, name, "empty.example.test. 300 IN A 192.0.2.10")
		}
		result := saved(t, snapshot(t, e, name, before))
		f := result.Findings[0]
		if f.Severity != checks.SevWarn || !strings.Contains(f.Title, "Incomplete comparison") || !strings.Contains(f.Explanation, "TXT") || strings.Contains(f.Plain, "Nothing is different") {
			t.Errorf("partial comparison: %s / %s", f.Title, f.Explanation)
		}
		var diff []checks.SnapDiff
		viaJSON(t, f.Evidence["diff"], &diff)
		if !changed && len(diff) != 0 || changed && (len(diff) != 1 || diff[0].Type != "A" || diff[0].State != checks.DiffAdded || !strings.Contains(f.Title, "1 added")) {
			t.Errorf("partial diff: %+v", diff)
		}
		if strings.Contains(f.Explanation, "Every one") {
			t.Error("counted unread records")
		}
	}
	failed := saved(t, empty)
	failed.Target = "refused.example.test"
	after := saved(t, snapshot(t, e, failed.Target, failed))
	if f := after.Findings[0]; f.Severity != checks.SevError || !strings.Contains(f.Title, "Unable to compare") {
		t.Errorf("failed read: %s", f.Title)
	}
	if err := checks.ValidateSnapshot(checks.SnapshotRequest{Name: failed.Target, Before: after}); err == nil {
		t.Error("accepted wholly unreadable baseline")
	}
}

// Saved findings keep their identity even when the display copy changes.
func TestFindingIdentity(t *testing.T) {
	h := testdns.NewHierarchy(t)
	e := treeEngine(h, h.Resolver)
	base := snapshot(t, e, "example.test", nil)
	before := saved(t, base)
	before.Findings[0].Evidence["unread"] = []string{"TXT"}
	partial := snapshot(t, e, "example.test", before)
	for _, tc := range []struct {
		res      *engine.Result
		code     string
		coverage engine.Coverage
	}{
		{base, "snapshot.capture.records", engine.Coverage{Unit: "record_types", Answered: 9, Requested: 9}},
		{partial, "snapshot.comparison.partial", engine.Coverage{Unit: "record_types", Answered: 8, Requested: 9}},
		{propagation(t, e, "example.test", "A"), "propagation.servers", engine.Coverage{Unit: "nameservers", Answered: 2, Requested: 2}},
	} {
		for i, f := range tc.res.Findings {
			if f.Code == "" {
				t.Errorf("missing code for %s", f.Title)
			}
			tc.res.Findings[i].Title = "Reworded"
			tc.res.Findings[i].Plain = "A new explanation."
			tc.res.Findings[i].Explanation = "Technical details."
		}
		reopened := saved(t, tc.res)
		head := reopened.Findings[0]
		if head.Code != tc.code || head.Coverage == nil || *head.Coverage != tc.coverage {
			t.Errorf("got %s %+v, want %s %+v", head.Code, head.Coverage, tc.code, tc.coverage)
		}
		for i, f := range reopened.Findings {
			if f.Code != tc.res.Findings[i].Code {
				t.Errorf("lost code %s", tc.res.Findings[i].Code)
			}
		}
	}
}
