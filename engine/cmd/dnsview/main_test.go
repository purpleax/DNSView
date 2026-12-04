package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnsview/engine"
	"dnsview/internal/testdns"
)

func cli(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = run(args, nil, &out, &errb)
	return code, out.String(), errb.String()
}

func TestBareNameIsALookup(t *testing.T) {
	srv := testdns.Start(t)
	code, out, errb := cli("example.test", "--server", srv.Addr)
	if code != 0 || errb != "" {
		t.Fatalf("code %d stderr %q", code, errb)
	}
	for _, want := range []string{"example.test A", "NOERROR", srv.Addr + " (udp)", "192.0.2.10", "300", "flags: qr aa rd"} {
		if !strings.Contains(out, want) {
			t.Errorf("output is missing %q:\n%s", want, out)
		}
	}
	// "dnsview lookup <name>" is the same thing, and flags may come first.
	code2, out2, _ := cli("lookup", "-s", srv.Addr, "example.test")
	if code2 != 0 || !strings.Contains(out2, "192.0.2.10") {
		t.Errorf("lookup subcommand: code %d\n%s", code2, out2)
	}
}

func TestTypeAllTCPAndRaw(t *testing.T) {
	srv := testdns.Start(t)
	_, out, _ := cli("example.test", "-t", "mx,TXT", "--type=65400", "-s", srv.Addr, "--tcp")
	for _, want := range []string{"example.test MX", "10 mail.example.test.", "example.test TXT", "v=spf1", "example.test TYPE65400", "(tcp)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	code, out, _ := cli("example.test", "--all", "-s", srv.Addr)
	if code != 0 || strings.Count(out, " NOERROR ") != len(engine.CommonTypes) {
		t.Errorf("--all: code %d, %d blocks\n%s", code, strings.Count(out, " NOERROR "), out)
	}
	_, out, _ = cli("example.test", "--raw", "-s", srv.Addr)
	for _, want := range []string{"rcode: NOERROR", "ANSWER SECTION", ";; SERVER: 127.0.0.1#"} {
		if !strings.Contains(out, want) {
			t.Errorf("raw output is missing %q:\n%s", want, out)
		}
	}
	_, out, _ = cli("192.0.2.10", "-s", srv.Addr)
	if !strings.Contains(out, "10.2.0.192.in-addr.arpa PTR") || !strings.Contains(out, "example.test.") {
		t.Errorf("reverse lookup:\n%s", out)
	}
	_, out, _ = cli("missing.example.test", "-s", srv.Addr)
	if !strings.Contains(out, "NXDOMAIN") || !strings.Contains(out, "the name does not exist") {
		t.Errorf("nxdomain:\n%s", out)
	}
	_, out, _ = cli("big.example.test", "-t", "TXT", "-s", srv.Addr)
	if !strings.Contains(out, "truncated over UDP, retried over TCP") {
		t.Errorf("truncation note missing:\n%s", out[:200])
	}
}

// --json prints the structure the API returns.
func TestJSONOutput(t *testing.T) {
	srv := testdns.Start(t)
	code, out, _ := cli("example.test", "--json", "-s", srv.Addr)
	if code != 0 {
		t.Fatal(code)
	}
	var res engine.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if res.Feature != "lookup" || len(res.Queries) != 1 || res.Queries[0].Answers[0].Data != "192.0.2.10" {
		t.Errorf("%+v", res)
	}
}

func TestErrorsAndExitCodes(t *testing.T) {
	srv := testdns.Start(t)
	for _, args := range [][]string{
		{},
		{"lookup"},
		{"a.test", "b.test"},
		{"example.test", "--bogus"},
		{"example.test", "--type"},
		{"example.test", "--raw", "--json"},
		{"bad name", "-s", srv.Addr},
		{"example.test", "-t", "NOPE", "-s", srv.Addr},
		{"example.test", "-s", "bad resolver"},
		{"example.test", "-s", "google", "--tcp"},
		{"compare"},
		{"compare", "example.test", "-r", "bad resolver"},
		{"compare", "example.test", "-t", "A", "-t", "MX", "-r", srv.Addr},
		{"compare", "bad name", "-r", srv.Addr},
		{"system", "a.test", "b.test"},
		{"profiles", "extra"},
	} {
		code, out, errb := cli(args...)
		if code != 2 || errb == "" || out != "" {
			t.Errorf("%v: code %d stdout %q stderr %q; want code 2 and a message on stderr", args, code, out, errb)
		}
	}
	if n := len(srv.Seen()); n != 0 {
		t.Errorf("usage errors sent %d queries", n)
	}
	// A query that fails exits 1 with a clear reason on stdout.
	code, out, _ := cli("example.test", "--tcp", "-s", testdns.Closed(t))
	if code != 1 || !strings.Contains(out, "FAILED") || !strings.Contains(out, "refused the connection") {
		t.Errorf("failed query: code %d\n%s", code, out)
	}
	if code, out, _ := cli("--help"); code != 0 || !strings.Contains(out, "Usage:") {
		t.Errorf("help: code %d", code)
	}
	if code, out, _ := cli("version"); code != 0 || !strings.HasPrefix(out, "dnsview ") {
		t.Errorf("version: %d %q", code, out)
	}
}

// Control characters in record data cannot reach the terminal.
func TestCleanEscapesControlCharacters(t *testing.T) {
	got := clean("ok\x1b[31mred\x07\r\n\u009b", false)
	if want := `ok\x1b[31mred\x07\x0d\x0a\x9b`; got != want {
		t.Errorf("clean = %q, want %q", got, want)
	}
	if got := clean("a\nb", true); got != "a\nb" {
		t.Errorf("newlines should survive in raw text: %q", got)
	}
}

// buildBinary compiles the real binary once for the serve tests.
func buildBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "dnsview")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

func freePort(t *testing.T) int {
	t.Helper()
	addr := testdns.Closed(t)
	var port int
	fmt.Sscanf(addr[strings.LastIndex(addr, ":")+1:], "%d", &port)
	return port
}

// serve follows the shell-to-engine contract: port and token from the
// environment, credentials on standard input, one "ready" line, and exit on
// SIGTERM.
func TestServeContract(t *testing.T) {
	bin := buildBinary(t)
	port := freePort(t)
	const tok = "serve-test-token-0123456789"
	const secret = "PORKBUN-SECRET-VALUE-SHOULD-NEVER-APPEAR"

	cmd := exec.Command(bin, "serve")
	cmd.Env = append(os.Environ(), fmt.Sprintf("DNSVIEW_PORT=%d", port), "DNSVIEW_TOKEN="+tok)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	fmt.Fprintf(stdin, `{"porkbun":{"api_key":"k","secret_key":%q}}`, secret)
	stdin.Close()

	lines := make(chan string, 4)
	rest := make(chan string, 1)
	go func() {
		r := bufio.NewReader(stdout)
		line, _ := r.ReadString('\n')
		lines <- line
		b, _ := io.ReadAll(r)
		rest <- string(b)
	}()
	select {
	case line := <-lines:
		if line != "ready\n" {
			t.Fatalf("first stdout line %q, want \"ready\"", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no ready line within 5s")
	}

	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	get := func(token string) int {
		req, _ := http.NewRequest("GET", base+"/api/health", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if c := get(tok); c != 200 {
		t.Errorf("health with token: %d", c)
	}
	if c := get(""); c != 401 {
		t.Errorf("health without token: %d", c)
	}

	cmd.Process.Signal(os.Interrupt)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("engine did not exit within 5s of the signal")
	}
	out := <-rest
	for name, text := range map[string]string{"stdout": out, "stderr": stderr.String()} {
		if strings.Contains(text, secret) || strings.Contains(text, tok) {
			t.Errorf("%s leaks a credential or the token: %q", name, text)
		}
	}
	if out != "" || stderr.Len() != 0 {
		t.Errorf("started by the app, serve should print only \"ready\"; stdout %q stderr %q", out, stderr.String())
	}
}

// The engine exits by itself when the process that started it disappears.
func TestServeExitsWhenParentDies(t *testing.T) {
	bin := buildBinary(t)
	port := freePort(t)
	// A shell starts the engine in the background, prints its PID and stays
	// alive as its parent until killed.
	script := fmt.Sprintf(`DNSVIEW_PORT=%d DNSVIEW_TOKEN=parent-test-token-012345 %q serve </dev/null >/dev/null 2>&1 & echo $!; wait`, port, bin)
	sh := exec.Command("/bin/sh", "-c", script)
	out, _ := sh.StdoutPipe()
	if err := sh.Start(); err != nil {
		t.Fatal(err)
	}
	var pid int
	fmt.Fscan(out, &pid)
	if pid == 0 {
		t.Fatal("could not read the engine PID")
	}
	engineProc, _ := os.FindProcess(pid)
	defer engineProc.Kill()

	url := fmt.Sprintf("http://127.0.0.1:%d/", port)
	up := false
	for i := 0; i < 50 && !up; i++ {
		if res, err := http.Get(url); err == nil {
			res.Body.Close()
			up = true
		} else {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !up {
		t.Fatal("engine did not start")
	}

	sh.Process.Kill()
	sh.Wait()
	for i := 0; i < 50; i++ {
		if _, err := http.Get(url); err != nil {
			return // engine is gone
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Error("engine was still serving 5s after its parent died")
}

// Run by hand with no environment, serve picks a port and token and prints
// the address to open; the token is only in the URL fragment.
func TestServeByHandPrintsAddress(t *testing.T) {
	bin := buildBinary(t)
	cmd := exec.Command(bin, "serve")
	cmd.Env = []string{"HOME=" + os.Getenv("HOME"), "PATH=" + os.Getenv("PATH")}
	stderrPipe, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	r := bufio.NewReader(stderrPipe)
	r.ReadString('\n')
	line, _ := r.ReadString('\n')
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "http://127.0.0.1:") || !strings.Contains(line, "/#token=") {
		t.Fatalf("address line %q", line)
	}
	page := line[:strings.Index(line, "#")]
	tok := line[strings.Index(line, "#token=")+7:]
	if len(tok) < 32 {
		t.Errorf("generated token is short: %d characters", len(tok))
	}
	req, _ := http.NewRequest("GET", page+"api/health", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Errorf("health with printed token: %d", res.StatusCode)
	}
}

// compare asks each resolver given and marks the one that filters.
func TestCompareCommand(t *testing.T) {
	a, b := testdns.Start(t), testdns.Start(t)
	filter := testdns.Start(t)
	filter.SetBlackhole(true)
	code, out, errb := cli("compare", "example.test", "-r", a.Addr, "-r", "tcp://"+b.Addr, "-r", filter.Addr)
	if code != 0 || errb != "" {
		t.Fatalf("code %d stderr %q", code, errb)
	}
	for _, want := range []string{"example.test A across 3 resolvers", a.Addr, "tcp://" + b.Addr, "A 192.0.2.10", "A 0.0.0.0  [differs, filtered]", "WARN  " + filter.Addr + " looks filtered"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	code, out, _ = cli("compare", "example.test", "-t", "MX", "-r", a.Addr, "-r", b.Addr, "--json")
	var res engine.Result
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != 0 {
		t.Fatalf("json: %v\n%s", err, out)
	}
	if res.Feature != "compare" || len(res.Queries) != 2 || len(res.Findings) != 1 || res.Findings[0].Severity != "ok" {
		t.Errorf("%+v", res)
	}
	// Every resolver failing exits 1.
	if code, _, _ := cli("compare", "example.test", "-r", "tcp://"+testdns.Closed(t)); code != 1 {
		t.Errorf("all failed: code %d", code)
	}
}

func TestProfilesAndSystemCommands(t *testing.T) {
	code, out, _ := cli("profiles")
	if code != 0 {
		t.Fatal(code)
	}
	for _, want := range []string{"quad9-doq", "dns.quad9.net", "8.8.8.8, 8.8.4.4", "opendns-dot", "this Mac's resolver", "not set"} {
		if !strings.Contains(out, want) {
			t.Errorf("profiles output is missing %q:\n%s", want, out)
		}
	}
	// system reads this Mac's configuration with scutil and sends nothing.
	code, out, errb := cli("system", "www.example.test")
	if code != 0 {
		t.Fatalf("system: code %d %s", code, errb)
	}
	for _, want := range []string{"www.example.test", "USED FOR", "sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder"} {
		if !strings.Contains(out, want) {
			t.Errorf("system output is missing %q:\n%s", want, out)
		}
	}
}

func treeOptions(h *testdns.Hierarchy) engine.Options {
	return engine.Options{Timeout: 300 * time.Millisecond, Retries: -1, SystemServers: []string{h.Resolver.Addr}, AddrMap: h.AddrMap}
}

func TestTraceCommand(t *testing.T) {
	h := testdns.NewHierarchy(t)
	h.NS2.SetRcode(5)
	var out, errb bytes.Buffer
	if code := trace([]string{"example.test"}, &out, &errb, treeOptions(h)); code != 0 || errb.Len() != 0 {
		t.Fatalf("code %d stderr %q", code, errb.String())
	}
	for _, want := range []string{
		"1  System resolver (" + h.Resolver.Addr + ")  NOERROR",
		"root servers: a.root",
		"2  a.root (198.51.100.1:53)  NOERROR",
		"referral to test.: a.nic.test",
		"referral to example.test.: ns1.example.test, ns2.example.test",
		"4  ns1.example.test (198.51.100.11:53)  NOERROR",
		"example.test.  300  A  192.0.2.10",
		"Nameserver check (example.test SOA, recursion off)",
		"2026120401",
		"LAME",
		"OK  example.test A was answered by ns1.example.test",
		"WARN  ns2.example.test is lame for example.test",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	code := trace([]string{"--json", "-t", "MX", "example.test"}, &out, &errb, treeOptions(h))
	var res engine.Result
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || code != 0 || res.Feature != "trace" {
		t.Fatalf("json: code %d, %v\n%s", code, err, out.String())
	}
	// A trace that cannot finish exits 1; bad usage exits 2 and sends nothing.
	h.NS1.SetRcode(5)
	out.Reset()
	if code := trace([]string{"example.test"}, &out, &errb, treeOptions(h)); code != 1 || !strings.Contains(out.String(), "ERROR  The trace stopped at example.test") {
		t.Errorf("stopped trace: code %d\n%s", code, out.String())
	}
	for _, bad := range [][]string{{}, {"a.test", "b.test"}, {"bad name"}, {"example.test", "-t", "A", "-t", "MX"}, {"example.test", "--nope"}} {
		if code := trace(bad, &out, &errb, treeOptions(h)); code != 2 {
			t.Errorf("%v: code %d", bad, code)
		}
	}
}

func TestPropagationCommand(t *testing.T) {
	h := testdns.NewHierarchy(t)
	h.NS2.Set("example.test", "example.test. 300 IN SOA ns1.example.test. hostmaster.example.test. 2026120302 7200 3600 1209600 300")
	var out, errb bytes.Buffer
	if code := propagation([]string{"www.example.test"}, &out, &errb, treeOptions(h)); code != 0 || errb.Len() != 0 {
		t.Fatalf("code %d stderr %q", code, errb.String())
	}
	for _, want := range []string{
		"www.example.test is in the zone example.test, served by 2 nameservers",
		"ns1.example.test  198.51.100.11:53  parent, zone  2026120401",
		"ns2.example.test  198.51.100.12:53  parent, zone  2026120302",
		"A 192.0.2.10",
		"WARN  The nameservers have different SOA serials",
		"OK  All 2 nameservers give the same answer for www.example.test A",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	code := propagation([]string{"example.test", "--json"}, &out, &errb, treeOptions(h))
	var res engine.Result
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || code != 0 || res.Feature != "propagation" {
		t.Fatalf("json: code %d, %v\n%s", code, err, out.String())
	}
	if code := propagation([]string{"bad name"}, &out, &errb, treeOptions(h)); code != 2 {
		t.Errorf("bad name: code %d", code)
	}
}

func TestDNSSECCommand(t *testing.T) {
	h := testdns.NewHierarchy(t)
	opts := treeOptions(h)
	opts.TrustAnchors = h.SignAll(t)
	var out, errb bytes.Buffer
	if code := dnssec([]string{"example.test"}, &out, &errb, opts); code != 0 || errb.Len() != 0 {
		t.Fatalf("code %d stderr %q\n%s", code, errb.String(), out.String())
	}
	for _, want := range []string{
		".  SECURE", "test  SECURE", "example.test  SECURE", "answer: example.test A  SECURE",
		"vouched for by: the trust anchors built into dnsview",
		"ECDSAP256SHA256 (13)", "(matches)", "over example.test DNSKEY by key", "valid",
		"OK  example.test A is signed and validates from the root",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q:\n%s", want, out.String())
		}
	}
	// A broken chain names the link and exits 1.
	h.TLD.Set("example.test", "example.test. 300 IN DS 4242 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")
	out.Reset()
	if code := dnssec([]string{"example.test"}, &out, &errb, opts); code != 1 {
		t.Errorf("broken chain: code %d", code)
	}
	for _, want := range []string{"example.test  BROKEN", "ERROR  DNSSEC validation fails: the DS for example.test matches no DNSKEY in the zone"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	code := dnssec([]string{"example.test", "--json"}, &out, &errb, opts)
	var res engine.Result
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || code != 1 || res.Feature != "dnssec" {
		t.Fatalf("json: code %d, %v", code, err)
	}
	if code := dnssec([]string{"bad name"}, &out, &errb, opts); code != 2 {
		t.Errorf("bad name: code %d", code)
	}
}

func TestHealthAndEmailCommands(t *testing.T) {
	h := testdns.NewHierarchy(t)
	h.NS1.Set("example.test", "example.test. 300 IN CNAME site.hosting.test.")
	h.NS2.Set("example.test", "example.test. 300 IN CNAME site.hosting.test.")
	h.NS2.SetRefuseTCP(true)
	var out, errb bytes.Buffer
	if code := health([]string{"example.test"}, &out, &errb, treeOptions(h)); code != 1 || errb.Len() != 0 {
		t.Fatalf("code %d stderr %q\n%s", code, errb.String(), out.String())
	}
	for _, want := range []string{
		"Nameservers of example.test",
		"ns1.example.test  198.51.100.11:53  ok   ok      2026120401",
		"!   ns2.example.test  198.51.100.12:53  ok   failed  2026120401",
		"ERROR  example.test has a CNAME record at the top of the zone",
		"WARN  ns2.example.test does not answer over TCP",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q:\n%s", want, out.String())
		}
	}

	h.Resolver.Set("example.test", `example.test. 300 IN TXT "v=spf1 mx include:_spf.example.test -all"`)
	h.Resolver.Set("_spf.example.test", `_spf.example.test. 300 IN TXT "v=spf1 a ip4:192.0.2.0/24 -all"`)
	h.Resolver.Set("_dmarc.example.test", `_dmarc.example.test. 300 IN TXT "v=DMARC1; p=reject; rua=mailto:d@example.test"`)
	out.Reset()
	if code := email([]string{"example.test", "-s", "mysel"}, &out, &errb, treeOptions(h)); code != 0 || errb.Len() != 0 {
		t.Fatalf("code %d stderr %q\n%s", code, errb.String(), out.String())
	}
	for _, want := range []string{
		"SPF  v=spf1 mx include:_spf.example.test -all",
		"    include:_spf.example.test   [1 lookup, 2 with what it includes]",
		"        a   [1 lookup]",
		"    total: 3 of 10 DNS lookups",
		"OK  SPF is valid and uses 3 of 10 DNS lookups",
		"WARN  No DKIM key found for selector mysel",
		"OK  DMARC tells receivers to reject mail that fails",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q:\n%s", want, out.String())
		}
	}
	for _, bad := range [][]string{{}, {"192.0.2.1"}, {"example.test", "-s", "no!good"}, {"a.test", "b.test"}} {
		if code := email(bad, &out, &errb, treeOptions(h)); code != 2 {
			t.Errorf("email %v: code %d", bad, code)
		}
	}
	if code := health([]string{"a.test", "b.test"}, &out, &errb, treeOptions(h)); code != 2 {
		t.Errorf("health with two names: code %d", code)
	}
}
