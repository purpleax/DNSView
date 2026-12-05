package checks_test

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dnsview/checks"
	"dnsview/engine"
	"dnsview/external"
)

// webWorld is two stand-in web servers: the one a name's DNS leads to and
// a "new" one reached only by its address. Both present httptest's
// certificate, which is valid for example.com.
type webWorld struct {
	current, next *httptest.Server
	ext           *external.Client
	log           *engine.RequestLog
}

func newWebWorld(t *testing.T, current, next http.HandlerFunc) *webWorld {
	t.Helper()
	w := &webWorld{current: httptest.NewTLSServer(current), log: engine.NewRequestLog(100)}
	t.Cleanup(w.current.Close)
	pool := x509.NewCertPool()
	pool.AddCert(w.current.Certificate())
	if next != nil {
		w.next = httptest.NewTLSServer(next)
		t.Cleanup(w.next.Close)
		pool.AddCert(w.next.Certificate())
	}
	w.ext = external.New(external.Options{Log: w.log, Version: "test", WebRootCAs: pool, WebAddr: func(addr string) string {
		if w.next != nil && strings.HasPrefix(addr, "203.0.113.9:") {
			return w.next.Listener.Addr().String()
		}
		return w.current.Listener.Addr().String()
	}})
	return w
}

func TestWebReadsHeadersCertificateAndRedirects(t *testing.T) {
	w := newWebWorld(t, func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "dnsview/test" {
			t.Errorf("user agent: %q", r.Header.Get("User-Agent"))
		}
		switch r.URL.Path {
		case "/":
			rw.Header().Set("Location", "/home")
			rw.WriteHeader(http.StatusMovedPermanently)
		default:
			rw.Header().Set("X-Served-By", "cache-syd10120-SYD")
			rw.Header().Set("X-Cache", "HIT")
			rw.Header().Set("Via", "1.1 varnish")
			rw.Header().Set("X-Amz-Cf-Id", "abc")
			rw.Header().Add("Set-Cookie", "_abck=SECRETVALUE; Path=/")
			rw.Write([]byte("the body is not read"))
		}
	}, nil)
	res, err := checks.Web(context.Background(), w.ext, checks.WebRequest{Name: "example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireSourced(t, res)
	if f := res.Findings[0]; f.Severity != checks.SevOK || !strings.HasPrefix(f.Title, "example.com answered 200 OK over HTTP/") || !strings.HasPrefix(f.Explanation, "It took 1 redirect to get there.") {
		t.Errorf("headline: %+v", f)
	}
	titled(t, res, "https://example.com/ redirects to https://example.com/home")
	served := titled(t, res, "example.com answers through more than one layer: Fastly and Amazon CloudFront")
	if !strings.Contains(served.Explanation, "Security products seen: Akamai Bot Manager") {
		t.Errorf("served: %s", served.Explanation)
	}
	// The evidence is the header lines themselves; a cookie's value is not shown.
	text := ""
	for _, s := range findingSources(t, served) {
		text += s.For + " <- " + strings.Join(s.Answer, " + ") + "; "
	}
	for _, want := range []string{"Fastly <- x-served-by: cache-syd10120-SYD", "Amazon CloudFront <- x-amz-cf-id: abc", "Akamai Bot Manager <- set-cookie: _abck=…", "Caching <- x-cache: HIT"} {
		if !strings.Contains(text, want) {
			t.Errorf("sources lack %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "SECRETVALUE") || strings.Contains(text, "Varnish") {
		t.Errorf("sources: %s", text)
	}
	cert := titled(t, res, "The certificate of example.com is valid until")
	if src := findingSources(t, cert); cert.Severity != checks.SevOK || len(src) != 1 || !strings.Contains(strings.Join(src[0].Answer, "\n"), "valid for: example.com") {
		t.Errorf("certificate: %+v", cert)
	}
	// Both requests are in the request log, and nothing else.
	var log []string
	for _, e := range w.log.Entries() {
		log = append(log, e.Destination+" "+e.Question)
	}
	if got := strings.Join(log, " | "); got != "example.com GET / | example.com GET /home" {
		t.Errorf("request log: %s", got)
	}

	// A name the certificate does not cover.
	res, err = checks.Web(context.Background(), w.ext, checks.WebRequest{Name: "https://other.example.net/home"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		requirePlainFinding(t, f)
	}
	if f := titled(t, res, "Browsers would refuse the certificate of other.example.net"); f.Severity != checks.SevError || !strings.Contains(f.Explanation, "example.com") {
		t.Errorf("mismatch: %+v", f)
	}
}

func TestWebFailuresAndValidation(t *testing.T) {
	w := newWebWorld(t, func(rw http.ResponseWriter, r *http.Request) { rw.WriteHeader(http.StatusServiceUnavailable) }, nil)
	res, err := checks.Web(context.Background(), w.ext, checks.WebRequest{Name: "example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if f := res.Findings[0]; f.Severity != checks.SevError || f.Title != "example.com answered 503 Service Unavailable" {
		t.Errorf("503: %+v", f)
	}
	w.current.Close()
	res, err = checks.Web(context.Background(), w.ext, checks.WebRequest{Name: "example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if f := res.Findings[0]; f.Severity != checks.SevError || f.Title != "example.com did not answer" || len(res.Findings) != 1 {
		t.Errorf("down: %+v", res.Findings)
	}
	requireSourced(t, res)
	for _, bad := range []string{"", "ftp://example.com", "https://user:pw@example.com/", "localnet", "https://"} {
		if err := checks.ValidateWeb(checks.WebRequest{Name: bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	for _, bad := range []checks.HostsRequest{{Name: "example.com"}, {Name: "example.com", New: "not a host"}, {Name: "", New: "203.0.113.9"}} {
		if err := checks.ValidateHosts(bad); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

func TestHostsComparesTheNewHostWithTheCurrentOne(t *testing.T) {
	page := func(server, cache string, status int) http.HandlerFunc {
		return func(rw http.ResponseWriter, r *http.Request) {
			if r.Host != "example.com" {
				t.Errorf("asked for host %q", r.Host)
			}
			rw.Header().Set("Server", server)
			rw.Header().Set("Cache-Control", cache)
			rw.Header().Set("Content-Type", "text/html")
			rw.WriteHeader(status)
		}
	}
	w := newWebWorld(t, page("cloudflare", "max-age=60", 200), page("Netlify", "no-store", 200))
	res, err := checks.Hosts(context.Background(), w.ext, checks.HostsRequest{Name: "example.com", New: "203.0.113.9"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireSourced(t, res)
	if f := res.Findings[0]; f.Severity != checks.SevOK || f.Title != "The new host 203.0.113.9 answers for example.com as the current one does" {
		t.Errorf("headline: %+v", f)
	}
	titled(t, res, "Both hosts answer 200 OK")
	titled(t, res, "The current host answers through Cloudflare; the new one through Netlify")
	h := titled(t, res, "2 headers differ between the hosts: cache-control, server")
	src := findingSources(t, h)
	if len(src) != 2 || src[0].For != "Current host" || strings.Join(src[0].Answer, " + ") != "cache-control: max-age=60 + server: cloudflare" ||
		!strings.Contains(src[1].Of, "example.com at 203.0.113.9") || strings.Join(src[1].Answer, " + ") != "cache-control: no-store + server: Netlify" {
		t.Errorf("header sources: %+v", src)
	}
	titled(t, res, "The certificate the new host presents for example.com is valid until")
	titled(t, res, "First byte:")
	// Three requests to each host, the new one named in the log.
	n := 0
	for _, e := range w.log.Entries() {
		if e.Destination == "203.0.113.9 for example.com" {
			n++
		}
	}
	if n != 3 || len(w.log.Entries()) != 6 {
		t.Errorf("request log: %+v", w.log.Entries())
	}

	// A new host that fails where the current one works.
	w = newWebWorld(t, page("nginx", "", 200), page("nginx", "", 502))
	res, err = checks.Hosts(context.Background(), w.ext, checks.HostsRequest{Name: "example.com", New: "203.0.113.9"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		requirePlainFinding(t, f)
	}
	if f := res.Findings[0]; f.Severity != checks.SevError || f.Title != "The new host 203.0.113.9 is not ready to serve example.com" {
		t.Errorf("headline: %+v", f)
	}
	titled(t, res, "The new host answers 502 Bad Gateway where the current one answers 200 OK")
}
