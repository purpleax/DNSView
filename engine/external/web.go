package external

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sort"
	"strings"
	"time"
)

// MaxRedirects is how many redirects a web check follows.
const MaxRedirects = 5

// webTimeout bounds one request, from connecting to the response headers.
const webTimeout = 15 * time.Second

// WebCert is the certificate a server presented, as far as a reader needs.
type WebCert struct {
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`
	// Names are the hostnames and addresses the certificate is valid for.
	Names     []string  `json:"names"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Serial    string    `json:"serial"`
	Key       string    `json:"key"`
	// Chain is the subject of each certificate the server sent, its own first.
	Chain []string `json:"chain"`
}

// WebHop is one request of a web check and what came back.
type WebHop struct {
	URL  string `json:"url"`
	Host string `json:"host"`
	// Via is the address or hostname connected to when it was not the
	// URL's own host.
	Via string `json:"via,omitempty"`
	// Addr is the address the connection was made to.
	Addr   string `json:"addr"`
	Status int    `json:"status"`
	// StatusText is the status line, such as "200 OK".
	StatusText string `json:"status_text"`
	Proto      string `json:"proto"`
	// Headers are the response headers, names in lower case.
	Headers  map[string][]string `json:"headers"`
	Location string              `json:"location,omitempty"`
	TLS      string              `json:"tls,omitempty"`
	Cert     *WebCert            `json:"cert,omitempty"`
	// CertProblem says why the certificate would be refused by a browser.
	CertProblem string `json:"cert_problem,omitempty"`

	ConnectMS   float64 `json:"connect_ms"`
	TLSMS       float64 `json:"tls_ms"`
	FirstByteMS float64 `json:"first_byte_ms"`
	// Error is set when no response came back.
	Error string `json:"error,omitempty"`
	// Text is the start of the body, kept only by FetchText and FetchPage.
	Text string `json:"text,omitempty"`
}

// OK reports whether the hop got a response.
func (h WebHop) OK() bool { return h.Error == "" }

// Header returns the first value of a response header, or "".
func (h WebHop) Header(name string) string {
	if v := h.Headers[strings.ToLower(name)]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// ParseWebURL turns what the user typed into the URL to fetch: a bare
// hostname means https and the front page.
func ParseWebURL(in string) (*url.URL, error) {
	in = strings.TrimSpace(in)
	if in == "" {
		return nil, errors.New("enter a hostname or a web address, such as www.example.com")
	}
	if !strings.Contains(in, "://") {
		in = "https://" + in
	}
	u, err := url.Parse(in)
	if err != nil {
		return nil, fmt.Errorf("%q is not a web address", in)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("only http and https addresses can be checked, not %s", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("a web address with a user name or password in it is not accepted")
	}
	host := u.Hostname()
	if host == "" || strings.ContainsAny(host, " \t") {
		return nil, fmt.Errorf("%q has no hostname", in)
	}
	if net.ParseIP(host) == nil && !strings.Contains(strings.TrimSuffix(host, "."), ".") && host != "localhost" {
		return nil, fmt.Errorf("%q is not a full hostname; enter one such as www.example.com", host)
	}
	if u.Path == "" {
		u.Path = "/"
	}
	u.Fragment = ""
	return u, nil
}

func keyText(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d bits", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}

func certOf(chain []*x509.Certificate) *WebCert {
	c := chain[0]
	w := &WebCert{Subject: c.Subject.String(), Issuer: c.Issuer.String(), NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(),
		Serial: c.SerialNumber.Text(16), Key: keyText(c), Names: append([]string{}, c.DNSNames...)}
	for _, ip := range c.IPAddresses {
		w.Names = append(w.Names, ip.String())
	}
	for _, x := range chain {
		w.Chain = append(w.Chain, x.Subject.String())
	}
	return w
}

// FetchOnce sends one GET request and reads the response's status, headers
// and certificate; the body is not read. It never follows a redirect. via,
// if set, is an address or hostname to connect to in place of the URL's own
// host, while the request still names the URL's host: that is how a site is
// tested on a host its DNS does not point at yet. The certificate is checked
// as a browser would, but a failure is reported and not fatal, so a bad
// certificate can be read.
func (c *Client) FetchOnce(ctx context.Context, u *url.URL, via string) WebHop {
	return c.fetch(ctx, u, via, 0)
}

// MaxText is the most of a text file FetchText reads.
const MaxText = 16 << 10

// FetchText fetches a small text file and keeps up to MaxText bytes of it
// in the last hop's Text. It follows up to two redirects. It is for files
// published to be read by programs, such as security.txt, and is the only
// place a response body is read.
func (c *Client) FetchText(ctx context.Context, u *url.URL) WebHop {
	var hop WebHop
	for i := 0; i < 3; i++ {
		hop = c.fetch(ctx, u, "", MaxText)
		next, err := ParseWebURL(hop.Location)
		if !hop.OK() || hop.Location == "" || err != nil {
			break
		}
		u = next
	}
	return hop
}

// fetch makes one request. With maxBody above 0 it also reads that much of
// a successful response's body into Text.
func (c *Client) fetch(ctx context.Context, u *url.URL, via string, maxBody int64) WebHop {
	hop := WebHop{URL: u.String(), Host: u.Hostname(), Via: via, Headers: map[string][]string{}}
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
	}
	dest := u.Host
	if via != "" {
		dest = via + " for " + u.Host
	}
	c.note(ctx, dest, u.Scheme, "GET "+u.RequestURI())

	ctx, cancel := context.WithTimeout(ctx, webTimeout)
	defer cancel()
	var connStart, tlsStart, sent time.Time
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if via != "" {
			addr = net.JoinHostPort(strings.Trim(via, "[]"), port)
		}
		asked := addr
		if c.o.WebAddr != nil {
			addr = c.o.WebAddr(addr)
		}
		connStart = time.Now()
		conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
		if err == nil {
			hop.ConnectMS = ms(time.Since(connStart))
			hop.Addr = conn.RemoteAddr().String()
			if c.o.WebAddr != nil {
				hop.Addr = asked
			}
		}
		return conn, err
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dial,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: webTimeout,
		TLSClientConfig: &tls.Config{
			ServerName: u.Hostname(),
			// The check is made by hand below, so that a certificate a
			// browser would refuse can still be read and reported.
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				hop.TLS = tls.VersionName(cs.Version)
				if len(cs.PeerCertificates) == 0 {
					return nil
				}
				hop.Cert = certOf(cs.PeerCertificates)
				opts := x509.VerifyOptions{DNSName: u.Hostname(), Roots: c.o.WebRootCAs, Intermediates: x509.NewCertPool()}
				for _, ic := range cs.PeerCertificates[1:] {
					opts.Intermediates.AddCert(ic)
				}
				if _, err := cs.PeerCertificates[0].Verify(opts); err != nil {
					hop.CertProblem = err.Error()
				}
				return nil
			},
		},
	}
	defer tr.CloseIdleConnections()
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart:    func() { tlsStart = time.Now() },
		TLSHandshakeDone:     func(tls.ConnectionState, error) { hop.TLSMS = ms(time.Since(tlsStart)) },
		WroteRequest:         func(httptrace.WroteRequestInfo) { sent = time.Now() },
		GotFirstResponseByte: func() { hop.FirstByteMS = ms(time.Since(sent)) },
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, u.String(), nil)
	if err != nil {
		hop.Error = err.Error()
		return hop
	}
	req.Header.Set("User-Agent", c.userAgent())
	req.Header.Set("Accept", "*/*")
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		hop.Error = err.Error()
		return hop
	}
	if maxBody > 0 && resp.StatusCode == http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		hop.Text = string(data)
	}
	resp.Body.Close()
	hop.Status, hop.StatusText, hop.Proto = resp.StatusCode, resp.Status, resp.Proto
	for k, v := range resp.Header {
		hop.Headers[strings.ToLower(k)] = v
	}
	if loc := resp.Header.Get("Location"); loc != "" && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if next, err := u.Parse(loc); err == nil {
			hop.Location = next.String()
		} else {
			hop.Location = loc
		}
	}
	return hop
}

// Fetch sends a GET request and follows up to MaxRedirects redirects,
// returning every hop. Each request is written to the request log. A
// redirect to anything but http or https ends the chain.
func (c *Client) Fetch(ctx context.Context, u *url.URL) []WebHop {
	var hops []WebHop
	seen := map[string]bool{}
	for {
		hop := c.FetchOnce(ctx, u, "")
		hops = append(hops, hop)
		seen[u.String()] = true
		if !hop.OK() || hop.Location == "" || len(hops) > MaxRedirects {
			return hops
		}
		next, err := ParseWebURL(hop.Location)
		if err != nil || seen[next.String()] {
			return hops
		}
		u = next
	}
}

// MaxPage is the most of a web page FetchPage reads.
const MaxPage = 512 << 10

// FetchPage is Fetch, and also keeps up to MaxPage bytes of the last
// response's body in its Text, for the caller to read links from.
func (c *Client) FetchPage(ctx context.Context, u *url.URL) []WebHop {
	var hops []WebHop
	seen := map[string]bool{}
	for {
		hop := c.fetch(ctx, u, "", MaxPage)
		hops = append(hops, hop)
		seen[u.String()] = true
		if !hop.OK() || hop.Location == "" || len(hops) > MaxRedirects {
			return hops
		}
		next, err := ParseWebURL(hop.Location)
		if err != nil || seen[next.String()] {
			return hops
		}
		u = next
	}
}

// HeaderLines writes a hop's headers one to a line, sorted by name.
func (h WebHop) HeaderLines() []string {
	names := make([]string, 0, len(h.Headers))
	for k := range h.Headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []string
	for _, k := range names {
		for _, v := range h.Headers[k] {
			out = append(out, k+": "+v)
		}
	}
	return out
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
