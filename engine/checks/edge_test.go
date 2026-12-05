package checks_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/internal/testdns"
)

func edge(t *testing.T, e *engine.Engine, req checks.EdgeRequest) *engine.Result {
	t.Helper()
	res, err := checks.Edge(context.Background(), e, req, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		requirePlainFinding(t, f)
	}
	if res.Feature != "edge" || len(res.Findings) == 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	// The finding that names the CDN or host comes first when the name has
	// addresses. It has its own tests in cdn_test.go; these tests are about
	// the rest, so it is checked for and set aside here.
	if _, ok := res.Findings[0].Evidence["identified"]; ok {
		res.Findings = res.Findings[1:]
	} else if res.Findings[0].Severity == checks.SevOK {
		t.Errorf("no finding names the service behind %s: %+v", req.Name, res.Findings[0])
	}
	return res
}

func sawCymru(s *testdns.Server) int {
	n := 0
	for _, q := range s.Seen() {
		if strings.Contains(q, "cymru.com") {
			n++
		}
	}
	return n
}

func TestEdgeFollowsTheAliasChain(t *testing.T) {
	h := testdns.NewHierarchy(t)
	r := h.Resolver
	r.Set("example.test", "example.test. 300 IN AAAA 2001:db8::10")
	// The stand-in resolver follows one alias itself; the rest are followed
	// one question at a time.
	r.Set("shop.example.test", "shop.example.test. 300 IN CNAME shop.cdn.test.")
	r.Set("shop.cdn.test", "shop.cdn.test. 300 IN CNAME edge7.cdn.test.")
	r.Set("edge7.cdn.test", "edge7.cdn.test. 60 IN A 192.0.2.80", "edge7.cdn.test. 60 IN A 192.0.2.81")
	r.Set("loop1.example.test", "loop1.example.test. 300 IN CNAME loop2.example.test.")
	r.Set("loop2.example.test", "loop2.example.test. 300 IN CNAME loop1.example.test.")
	r.Set("old.example.test", "old.example.test. 300 IN CNAME gone.hosting.test.")
	r.Set("txtonly.example.test", `txtonly.example.test. 300 IN TXT "x"`)
	e := treeEngine(h, r)

	res := edge(t, e, checks.EdgeRequest{Name: "example.test"})
	f := res.Findings[0]
	if f.Severity != checks.SevOK || f.Title != "example.test points straight at 2 addresses" {
		t.Errorf("direct: %+v", f)
	}
	if rows := f.Evidence["addresses"].([]map[string]any); len(rows) != 2 || rows[0]["address"] != "192.0.2.10" || rows[1]["family"] != "IPv6" {
		t.Errorf("addresses: %v", rows)
	}
	if len(res.Findings) != 1 || sawCymru(r) != 0 {
		t.Errorf("without --owner nothing may go to Team Cymru: %d findings, %d questions", len(res.Findings), sawCymru(r))
	}

	res = edge(t, e, checks.EdgeRequest{Name: "shop.example.test"})
	f = res.Findings[0]
	if f.Severity != checks.SevOK || f.Title != "shop.example.test reaches 2 addresses through 2 aliases" ||
		!strings.Contains(f.Explanation, "shop.example.test → shop.cdn.test → edge7.cdn.test") {
		t.Errorf("chain: %+v", f)
	}
	steps := f.Evidence["chain"].([]checks.AliasStep)
	if len(steps) != 2 || steps[1] != (checks.AliasStep{From: "shop.cdn.test", To: "edge7.cdn.test"}) || f.Evidence["final_name"] != "edge7.cdn.test" {
		t.Errorf("steps: %+v", steps)
	}

	for name, want := range map[string]string{
		"loop1.example.test":   "error: The aliases of loop1.example.test go round in a loop",
		"old.example.test":     "error: The alias chain of old.example.test ends at a name that does not exist",
		"nope.example.test":    "error: nope.example.test does not exist",
		"txtonly.example.test": "warn: txtonly.example.test has no addresses",
	} {
		f := edge(t, e, checks.EdgeRequest{Name: name}).Findings[0]
		if got := f.Severity + ": " + f.Title; got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
	if f := edge(t, e, checks.EdgeRequest{Name: "old.example.test"}).Findings[0]; !strings.Contains(f.Explanation, "gone.hosting.test") {
		t.Errorf("dangling explanation: %s", f.Explanation)
	}

	// With no resolver answering, the failure is clear and prompt.
	dead := engine.New(engine.Options{Timeout: 80 * 1e6, Retries: -1, SystemServers: []string{testdns.Silent(t)}})
	if f := edge(t, dead, checks.EdgeRequest{Name: "example.test"}).Findings[0]; f.Severity != checks.SevError || !strings.Contains(f.Explanation, "no response") {
		t.Errorf("dead resolver: %+v", f)
	}
}

func TestEdgeNetworkOwner(t *testing.T) {
	h := testdns.NewHierarchy(t)
	r := h.Resolver
	r.Set("example.test", "example.test. 300 IN A 192.0.2.10", "example.test. 300 IN A 192.0.2.99", "example.test. 300 IN A 203.0.113.5")
	r.Set("example.test", "example.test. 300 IN AAAA 2001:db8::10")
	r.Set("10.2.0.192.in-addr.arpa", "10.2.0.192.in-addr.arpa. 300 IN PTR web1.hosting.test.")
	r.Set("10.2.0.192.origin.asn.cymru.com", `10.2.0.192.origin.asn.cymru.com. 300 IN TXT "64500 | 192.0.2.0/24 | ZZ | arin | 2020-01-02"`)
	r.Set("5.113.0.203.origin.asn.cymru.com", `5.113.0.203.origin.asn.cymru.com. 300 IN TXT "64501 64502 | 203.0.113.0/24 | AU | apnic | 2019-05-06"`)
	r.Set("AS64500.asn.cymru.com", `AS64500.asn.cymru.com. 300 IN TXT "64500 | ZZ | arin | 2010-01-01 | EXAMPLE-NET - Example Networks, ZZ"`)
	r.Set("AS64501.asn.cymru.com", `AS64501.asn.cymru.com. 300 IN TXT "64501 | AU | apnic | 2011-01-01 | OTHER-NET, AU"`)
	e := treeEngine(h, r)

	res := edge(t, e, checks.EdgeRequest{Name: "example.test", Owner: true})
	if len(res.Findings) != 2 {
		t.Fatalf("findings: %+v", res.Findings)
	}
	f := res.Findings[1]
	if f.Severity != checks.SevInfo || f.Title != "The addresses are spread over 3 network operators" {
		t.Errorf("owner finding: %+v", f)
	}
	rows := f.Evidence["addresses"].([]map[string]any)
	if len(rows) != 4 {
		t.Fatalf("rows: %v", rows)
	}
	if r0 := rows[0]; r0["reverse"] != "web1.hosting.test" || r0["asn"] != "64500" || r0["network"] != "192.0.2.0/24" ||
		r0["owner"] != "AS64500 EXAMPLE-NET - Example Networks, ZZ" || r0["country"] != "ZZ" || r0["registry"] != "ARIN" || r0["allocated"] != "2020-01-02" {
		t.Errorf("first row: %v", r0)
	}
	// The second address is in the same /24: same network, no second question.
	if rows[1]["owner"] != rows[0]["owner"] || rows[1]["reverse"] != "" {
		t.Errorf("second row: %v", rows[1])
	}
	// A network announced by two operators lists both; one has no name on file.
	if rows[2]["owner"] != "AS64501 OTHER-NET, AU; AS64502" {
		t.Errorf("third row: %v", rows[2])
	}
	// The IPv6 address is asked under origin6 with its nibbles reversed, and is not announced.
	if rows[3]["problem"] != "not in a network announced on the internet" {
		t.Errorf("IPv6 row: %v", rows[3])
	}
	var origin4, origin6 int
	for _, q := range r.Seen() {
		if strings.Contains(q, ".origin.asn.cymru.com. TXT") {
			origin4++
		}
		if q == "0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.origin6.asn.cymru.com. TXT udp" {
			origin6++
		}
	}
	if origin4 != 2 || origin6 != 1 {
		t.Errorf("Team Cymru was asked %d IPv4 and %d IPv6 origin questions; want 2 and 1:\n%s", origin4, origin6, strings.Join(r.Seen(), "\n"))
	}
	if n := len(tagged(res, checks.TagOwner)); n != 6 {
		t.Errorf("%d owner queries tagged; want 6", n)
	}

	// An IP address has no chain, only an owner.
	res = edge(t, e, checks.EdgeRequest{Name: "192.0.2.10", Owner: true})
	if len(res.Findings) != 1 || res.Findings[0].Title != "Every address is in a network run by AS64500 EXAMPLE-NET - Example Networks, ZZ" {
		t.Errorf("IP target: %+v", res.Findings)
	}
}

func TestEdgeClientSubnets(t *testing.T) {
	h := testdns.NewHierarchy(t)
	e := treeEngine(h, h.Resolver)

	// Nameservers that know nothing of client subnets.
	res := edge(t, e, checks.EdgeRequest{Name: "example.test", Subnets: []string{"198.51.100.0/24"}})
	f := res.Findings[len(res.Findings)-1]
	if f.Severity != checks.SevInfo || f.Title != "The nameservers of example.test ignore the client subnet" {
		t.Errorf("ignored: %+v", f)
	}

	for _, s := range []*testdns.Server{h.NS1, h.NS2} {
		s.SetForSubnet("198.51.100.0/24", "example.test. 60 IN A 192.0.2.77")
		s.SetForSubnet("2001:db8:5::/48", "example.test. 60 IN A 192.0.2.78")
	}
	res = edge(t, e, checks.EdgeRequest{Name: "example.test", Subnets: []string{"198.51.100.9, 203.0.113.0/24", "2001:db8:5:1::1"}})
	f = res.Findings[len(res.Findings)-1]
	if f.Title != "The answer for example.test changes with the client's network" || !strings.Contains(f.Explanation, "3 different answers came back across 3 subnets") {
		t.Errorf("differs: %+v", f)
	}
	rows := f.Evidence["subnets"].([]checks.SubnetRow)
	got := ""
	for _, r := range rows {
		got += fmt.Sprintf("[%s %v scope=%d used=%v %s] ", r.Subnet, r.Answers, r.Scope, r.Used, r.Problem)
	}
	want := "[ [192.0.2.10] scope=-1 used=false ] [198.51.100.0/24 [192.0.2.77] scope=24 used=true ] " +
		"[203.0.113.0/24 [192.0.2.10] scope=0 used=false ] [2001:db8:5::/56 [192.0.2.78] scope=48 used=true ] "
	if got != want {
		t.Errorf("rows:\n got %s\nwant %s", got, want)
	}
	if rows[1].Server != "ns1.example.test" {
		t.Errorf("server asked: %q", rows[1].Server)
	}
	// The subnet goes to the zone's own nameservers, never to the resolver.
	for _, q := range tagged(res, checks.TagSubnet) {
		if q.Server != testdns.NS1IP+":53" || hasFlagRD(q) {
			t.Errorf("subnet question went to %s with flags %v", q.Server, q.Flags)
		}
	}
	if n := len(tagged(res, checks.TagSubnet)); n != 4 {
		t.Errorf("%d subnet questions; want 4", n)
	}

	// Subnets that all map to the default answer.
	res = edge(t, e, checks.EdgeRequest{Name: "example.test", Subnets: []string{"203.0.113.0/24", "192.0.2.0/24"}})
	if f := res.Findings[len(res.Findings)-1]; f.Title != "example.test gets the same answer whatever the client's network" {
		t.Errorf("same: %+v", f)
	}

	// An alias on the way is followed at the nameservers too.
	res = edge(t, e, checks.EdgeRequest{Name: "www.example.test", Subnets: []string{"198.51.100.0/24"}})
	rows = res.Findings[len(res.Findings)-1].Evidence["subnets"].([]checks.SubnetRow)
	if len(rows) != 2 || len(rows[1].Chain) != 1 || rows[1].Chain[0].To != "example.test" || len(rows[1].Answers) != 1 || rows[1].Answers[0] != "192.0.2.77" {
		t.Errorf("alias with subnet: %+v", rows)
	}
}

func hasFlagRD(q engine.Query) bool {
	for _, f := range q.Flags {
		if f == "rd" {
			return true
		}
	}
	return false
}

func TestEdgeValidation(t *testing.T) {
	srv := testdns.Start(t)
	e := engine.New(engine.Options{SystemServers: []string{srv.Addr}})
	for _, req := range []checks.EdgeRequest{
		{Name: ""},
		{Name: "bad name"},
		{Name: "example.test", Subnets: []string{"not-a-subnet"}},
		{Name: "example.test", Subnets: []string{"10.0.0.0/33"}},
		{Name: "example.test", Subnets: []string{"0.0.0.0/0"}},
		{Name: "example.test", Subnets: []string{"fe80::1%en0"}},
		{Name: "192.0.2.1", Subnets: []string{"198.51.100.0/24"}},
		{Name: "example.test", Subnets: []string{"1.0.0.0/8 2.0.0.0/8 3.0.0.0/8 4.0.0.0/8 5.0.0.0/8 6.0.0.0/8 7.0.0.0/8 8.0.0.0/8 9.0.0.0/8"}},
	} {
		if _, err := checks.Edge(context.Background(), e, req, nil); err == nil || checks.ValidateEdge(req) == nil {
			t.Errorf("%+v: no error", req)
		}
	}
	if n := len(srv.Seen()); n != 0 {
		t.Errorf("invalid requests sent %d queries", n)
	}
	got, err := checks.ParseSubnets([]string{"203.0.113.77", "203.0.113.0/24, 198.51.100.128/25", "2001:db8:1:2:3::/80", "10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprint(got); s != "[203.0.113.0/24 198.51.100.0/24 2001:db8:1::/56 10.0.0.0/8]" {
		t.Errorf("ParseSubnets: %s", s)
	}
}

// A report gathers the other checks' findings under its sections and adds
// no service the request did not tick.
func TestReport(t *testing.T) {
	h := testdns.NewHierarchy(t)
	e := treeEngine(h, h.Resolver)
	if err := checks.ValidateReport(checks.ReportRequest{Name: "192.0.2.1"}); err == nil {
		t.Error("an IP address was accepted")
	}
	res, err := checks.Report(context.Background(), e, nil, checks.ReportRequest{Name: "www.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Feature != "report" || res.Target != "example.test" || len(res.Queries) == 0 {
		t.Fatalf("feature %q, target %q, %d queries", res.Feature, res.Target, len(res.Queries))
	}
	seen := map[string]bool{}
	order := ""
	for _, f := range res.Findings {
		sec, _ := f.Evidence["section"].(string)
		if sec == "" {
			t.Errorf("a finding has no section: %q", f.Title)
		}
		if !seen[sec] {
			seen[sec] = true
			order += sec + "; "
		}
	}
	for _, want := range []string{checks.SecHosting, checks.SecVendors, checks.SecEmail, checks.SecDNS} {
		if !seen[want] {
			t.Errorf("no %q section in %s", want, order)
		}
	}
	if seen[checks.SecEstate] || seen[checks.SecRegistry] || seen[checks.SecWeb] {
		t.Errorf("a part that was not ticked is in the report: %s", order)
	}
	last := res.Findings[len(res.Findings)-1]
	if !strings.Contains(last.Title, "Left out of this report: its subdomains (crt.sh), registration (the registry), network owners (Team Cymru), the website's headers and certificate (the site itself)") {
		t.Errorf("last finding: %q", last.Title)
	}
	// The report opens with the overview, then the security section, and
	// every finding says what it means in plain words and what it rests on.
	requireSourced(t, res)
	first := res.Findings[0]
	o, ok := first.Evidence["overview"].(checks.Overview)
	if !ok || first.Evidence["section"] != checks.SecOverview || o.Complete || o.Urgent+o.Look+o.Fine+o.Noted != len(res.Findings)-1 {
		t.Errorf("overview: %+v in %q", first.Evidence["overview"], first.Title)
	}
	if order[:len("Overview; Security; ")] != "Overview; Security; " {
		t.Errorf("sections are out of order: %s", order)
	}
	rows := map[string]string{}
	for _, f := range res.Findings {
		if row, ok := f.Evidence["security"].(checks.SecurityRow); ok {
			rows[row.Key] = row.State
		}
	}
	// The website was not contacted, so what it would show is unknown, and
	// nothing is called missing.
	if rows["bots"] != "unknown" || rows["firewall"] != "unknown" || rows["browser"] != "unknown" || rows["shield"] == "" || rows["certificates"] == "" {
		t.Errorf("security rows: %v", rows)
	}
	if sawCymru(h.Resolver) != 0 {
		t.Error("Team Cymru was asked although the owner lookup was not ticked")
	}
	md := string(checks.Markdown(res))
	if !strings.Contains(md, "# Discovery report: example.test") || !strings.Contains(md, "## Hosting") || !strings.Contains(md, "## In short") || !strings.Contains(md, "## Needs attention") || strings.Index(md, "## Evidence") < strings.Index(md, "## Hosting") || strings.Contains(md, "## Queries") {
		t.Errorf("markdown:\n%s", md)
	}
}

// sourcesText writes a finding's sources on one line each, for tests.
func sourcesText(t *testing.T, f engine.Finding) string {
	t.Helper()
	var list []engine.Source
	viaJSON(t, f.Evidence["sources"], &list)
	out := ""
	for _, s := range list {
		out += s.For + " | " + s.Asked + " | " + s.Of + " | " + strings.Join(s.Answer, " + ") + "\n"
	}
	return out
}

// Every finding of the CDN & Hosting check names the questions it rests on
// and gives their answers in full.
func TestEdgeFindingsCarryTheirSources(t *testing.T) {
	h := testdns.NewHierarchy(t)
	r := h.Resolver
	r.Set("shop.example.test", "shop.example.test. 300 IN CNAME shop.map.fastly.net.")
	r.Set("shop.map.fastly.net", "shop.map.fastly.net. 60 IN A 192.0.2.80")
	r.Set("80.2.0.192.origin.asn.cymru.com", `80.2.0.192.origin.asn.cymru.com. 300 IN TXT "54113 | 192.0.2.0/24 | US | arin | 2020-01-02"`)
	r.Set("AS54113.asn.cymru.com", `AS54113.asn.cymru.com. 300 IN TXT "54113 | US | arin | 2011-01-01 | FASTLY, US"`)
	e := treeEngine(h, r)
	res, err := checks.Edge(context.Background(), e, checks.EdgeRequest{Name: "shop.example.test", Owner: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		requirePlainFinding(t, f)
	}
	for _, f := range res.Findings {
		if sourcesText(t, f) == "" {
			t.Errorf("no sources under %q", f.Title)
		}
	}
	who := sourcesText(t, res.Findings[0])
	for _, want := range []string{
		"shop.example.test. 300 CNAME shop.map.fastly.net.",
		"shop.map.fastly.net. 60 A 192.0.2.80",
		`Network holding 192.0.2.0/24 | 80.2.0.192.origin.asn.cymru.com TXT | `,
		`"54113 | 192.0.2.0/24 | US | arin | 2020-01-02"`,
		"Who runs AS54113 | AS54113.asn.cymru.com TXT",
		"Fastly | Which service do these aliases and networks belong to? | dnsview's built-in list of CDNs and hosting services | Its alias shop.map.fastly.net belongs to Fastly.",
	} {
		if !strings.Contains(who, want) {
			t.Errorf("the finding that names the service lacks %q:\n%s", want, who)
		}
	}
	chain := sourcesText(t, res.Findings[1])
	if !strings.Contains(chain, " | shop.example.test A | System ") || strings.Contains(chain, "cymru") {
		t.Errorf("alias chain sources:\n%s", chain)
	}
	// A name that does not exist still shows what was asked and what came back.
	res, err = checks.Edge(context.Background(), e, checks.EdgeRequest{Name: "nothing.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		requirePlainFinding(t, f)
	}
	if got := sourcesText(t, res.Findings[0]); !strings.Contains(got, "nothing.example.test A | ") || !strings.Contains(got, "NXDOMAIN") {
		t.Errorf("sources of a missing name:\n%s", got)
	}
}
