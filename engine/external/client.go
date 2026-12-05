// Package external holds the clients for the third-party services dnsview
// can ask on request: registry RDAP and WHOIS servers, the crt.sh
// certificate search, Globalping and a DNS provider's read-only API.
//
// Nothing here runs unless a feature the user started calls it, and every
// request is written to the engine's request log before it is sent.
package external

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"dnsview/engine"
)

// The services' real addresses, as listed in SPEC.md (Defaults and external
// services). Tests point a Client at local stand-ins instead.
const (
	DefaultRDAPBootstrap = "https://data.iana.org/rdap/dns.json"
	DefaultCrtSh         = "https://crt.sh/"
	DefaultGlobalping    = "https://api.globalping.io"
	DefaultPorkbun       = "https://api.porkbun.com/api/json/v3"
	DefaultWhoisRoot     = "whois.iana.org"
	whoisPort            = "43"
)

// Options configure a Client. The zero value talks to the real services.
type Options struct {
	// Log receives one entry for every request sent. Nil keeps no log.
	Log *engine.RequestLog
	// Version goes into the User-Agent header, which names the app and
	// nothing about the user or the Mac.
	Version string

	RDAPBootstrap string
	CrtSh         string
	Globalping    string
	Porkbun       string
	// WhoisRoot is the WHOIS server that names each registry's own server.
	WhoisRoot string

	// AllowHTTP lets tests use plain-HTTP stand-in servers. Without it only
	// https addresses are asked.
	AllowHTTP bool
	// WhoisAddr, if set, maps a WHOIS host name to the address to dial.
	// Tests use it to reach stand-in servers on loopback.
	WhoisAddr func(host string) string
	// CertPause replaces the wait between tries when crt.sh is busy. Tests only.
	CertPause time.Duration
	// WebAddr, if set, maps the address a web check connects to. Tests use
	// it to reach stand-in web servers on loopback.
	WebAddr func(addr string) string
	// WebRootCAs replaces the certificate authorities a web check trusts.
	// Nil means the system's. Tests only.
	WebRootCAs *x509.CertPool
	// Transport replaces the HTTP transport. Tests only.
	Transport http.RoundTripper
}

// Client sends the requests of every external feature.
type Client struct {
	o    Options
	http *http.Client
	// noRedirect is used where a redirect must never be followed, so that
	// credentials are only ever sent to the host they belong to.
	noRedirect *http.Client

	mu        sync.Mutex
	bootstrap *rdapBootstrap
	bootAt    time.Time
}

// New returns a Client.
func New(o Options) *Client {
	def := func(v *string, d string) {
		if *v == "" {
			*v = d
		}
	}
	def(&o.RDAPBootstrap, DefaultRDAPBootstrap)
	def(&o.CrtSh, DefaultCrtSh)
	def(&o.Globalping, DefaultGlobalping)
	def(&o.Porkbun, DefaultPorkbun)
	def(&o.WhoisRoot, DefaultWhoisRoot)
	def(&o.Version, "dev")

	tr := o.Transport
	if tr == nil {
		tr = &http.Transport{
			Proxy:                 nil, // straight to the service, never through a proxy from the environment
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 90 * time.Second,
			MaxIdleConns:          4,
			IdleConnTimeout:       30 * time.Second,
		}
	}
	c := &Client{o: o}
	c.http = &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "https" && !o.AllowHTTP {
			return errors.New("redirected to an address that is not https")
		}
		c.note(req.Context(), req.URL.Host, "https", "GET "+req.URL.RequestURI()+" (redirect)")
		return nil
	}}
	c.noRedirect = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return c
}

func (c *Client) userAgent() string { return "dnsview/" + c.o.Version }

func (c *Client) log(destination, transport, question string) {
	e := engine.LogEntry{Time: time.Now().UTC(), Destination: destination, Transport: transport, Question: question}
	if c.o.Log != nil {
		c.o.Log.Add(e)
	}
}

// Sent is one request made to an external service, as a result shows it.
type Sent struct {
	Time        time.Time `json:"time"`
	Destination string    `json:"destination"`
	Transport   string    `json:"transport"`
	Question    string    `json:"question"`
}

type recorderKey struct{}

// Recorder collects the external requests made on behalf of one run, so the
// run's result can list them.
type Recorder struct {
	mu   sync.Mutex
	sent []Sent
}

// Attach returns a context whose external requests are added to r.
func (r *Recorder) Attach(ctx context.Context) context.Context {
	return context.WithValue(ctx, recorderKey{}, r)
}

// Sent returns what has been recorded so far.
func (r *Recorder) Sent() []Sent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Sent, len(r.sent))
	copy(out, r.sent)
	return out
}

// note writes a request to the request log and to the run's recorder.
func (c *Client) note(ctx context.Context, destination, transport, question string) {
	c.log(destination, transport, question)
	if r, ok := ctx.Value(recorderKey{}).(*Recorder); ok {
		r.mu.Lock()
		r.sent = append(r.sent, Sent{Time: time.Now().UTC(), Destination: destination, Transport: transport, Question: question})
		r.mu.Unlock()
	}
}

// StatusError is an HTTP answer that was not a success.
type StatusError struct {
	Host       string
	Status     int
	RetryAfter time.Duration
	Body       []byte
	Header     http.Header
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s answered HTTP %d (%s)", e.Host, e.Status, http.StatusText(e.Status))
}

// call describes one HTTP request.
type call struct {
	method string
	url    string
	// shown is what the request log says was asked. It never holds a
	// credential.
	shown   string
	header  http.Header
	body    []byte
	limit   int64 // most bytes of the response to read
	timeout time.Duration
	// pinned requests are never redirected.
	pinned bool
}

// do sends one request and returns the response body of a 2xx answer. Any
// other status comes back as a *StatusError.
func (c *Client) do(ctx context.Context, k call) ([]byte, http.Header, error) {
	u, err := url.Parse(k.url)
	if err != nil || u.Host == "" {
		return nil, nil, fmt.Errorf("bad address %q", k.url)
	}
	if u.Scheme != "https" && !(c.o.AllowHTTP && u.Scheme == "http") {
		return nil, nil, fmt.Errorf("%s is not an https address; refusing to ask it", u.Host)
	}
	if k.timeout == 0 {
		k.timeout = 20 * time.Second
	}
	if k.limit == 0 {
		k.limit = 2 << 20
	}
	ctx, cancel := context.WithTimeout(ctx, k.timeout)
	defer cancel()

	var body io.Reader
	if k.body != nil {
		body = strings.NewReader(string(k.body))
	}
	req, err := http.NewRequestWithContext(ctx, k.method, k.url, body)
	if err != nil {
		return nil, nil, err
	}
	for name, vs := range k.header {
		req.Header[name] = vs
	}
	req.Header.Set("User-Agent", c.userAgent())
	if k.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	shown := k.shown
	if shown == "" {
		shown = k.method + " " + u.RequestURI()
	}
	c.note(ctx, u.Host, "https", shown)

	hc := c.http
	if k.pinned {
		hc = c.noRedirect
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %s", u.Host, plainError(err))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, k.limit+1))
	if err != nil {
		return nil, resp.Header, fmt.Errorf("%s: the answer was cut short: %s", u.Host, plainError(err))
	}
	if int64(len(data)) > k.limit {
		return nil, resp.Header, fmt.Errorf("%s sent more than %d MB; the answer was not used", u.Host, k.limit>>20)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		se := &StatusError{Host: u.Host, Status: resp.StatusCode, Body: data, Header: resp.Header}
		if s := resp.Header.Get("Retry-After"); s != "" {
			var secs int
			if _, err := fmt.Sscanf(s, "%d", &secs); err == nil && secs > 0 {
				se.RetryAfter = time.Duration(secs) * time.Second
			}
		}
		return nil, resp.Header, se
	}
	return data, resp.Header, nil
}

// getJSON sends a GET and decodes a JSON answer into out.
func (c *Client) getJSON(ctx context.Context, k call, out any) (http.Header, error) {
	if k.method == "" {
		k.method = http.MethodGet
	}
	data, h, err := c.do(ctx, k)
	if err != nil {
		return h, err
	}
	if err := json.Unmarshal(data, out); err != nil {
		u, _ := url.Parse(k.url)
		return h, fmt.Errorf("%s sent an answer that is not the JSON expected", u.Host)
	}
	return h, nil
}

// plainError turns a transport error into words without the URL, which for
// some services could repeat what was asked.
func plainError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "no answer in time"
	case errors.Is(err, context.Canceled):
		return "the run was stopped"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "no answer in time"
	}
	var de *net.DNSError
	if errors.As(err, &de) {
		return "its address could not be looked up; the network may be off"
	}
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Op == "dial" {
		return "could not connect; the network may be off"
	}
	return err.Error()
}
