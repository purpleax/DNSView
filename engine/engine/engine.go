package engine

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/rdata"
)

// Defaults from SPEC.md (Defaults and external services).
const (
	DefaultTimeout     = 3 * time.Second
	DefaultRetries     = 1
	DefaultConcurrency = 50
	// udpSize is the EDNS buffer size advertised on every query.
	udpSize = 1232
)

// Options configures an Engine. Zero values take the defaults above.
type Options struct {
	Timeout     time.Duration
	Retries     int // extra attempts after the first; negative means none
	Concurrency int
	Log         *RequestLog
	// SystemServers overrides the system resolver list. Used by tests.
	SystemServers []string
	// RootCAs overrides the certificate authorities trusted for DNS over
	// TLS, HTTPS and QUIC. Nil means the system's. Used by tests.
	RootCAs *x509.CertPool
	// DNSPort overrides port 53 for servers found by name, such as a zone's
	// authoritative nameservers. Used by tests.
	DNSPort string
	// AddrMap, when set, rewrites the address a UDP, TCP or DNS over TLS
	// query is sent to, just before connecting. Results and the request log
	// still show the address asked for. Used by tests, so a made-up public
	// address in a referral can lead to a server on 127.0.0.1.
	AddrMap func(addr string) string
	// TrustAnchors overrides the DS records DNSSEC validation starts from.
	// Empty means RootAnchors. Used by tests, whose root has its own key.
	TrustAnchors []string
}

// Engine sends DNS queries. It is safe for concurrent use.
type Engine struct {
	// timeout, retries and sem can be changed while the engine runs; see
	// Configure.
	timeout atomic.Int64 // nanoseconds
	retries atomic.Int32
	sem     atomic.Pointer[chan struct{}]
	log     *RequestLog
	system  []string
	roots   *x509.CertPool
	dnsPort string
	addrMap func(string) string
	anchors []string
}

// New returns an Engine.
func New(o Options) *Engine {
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	if o.Retries == 0 {
		o.Retries = DefaultRetries
	}
	if o.Retries < 0 {
		o.Retries = 0
	}
	if o.Concurrency <= 0 {
		o.Concurrency = DefaultConcurrency
	}
	if o.Log == nil {
		o.Log = NewRequestLog(0)
	}
	if o.DNSPort == "" {
		o.DNSPort = "53"
	}
	e := &Engine{
		log:     o.Log,
		system:  o.SystemServers,
		roots:   o.RootCAs,
		dnsPort: o.DNSPort,
		addrMap: o.AddrMap,
		anchors: o.TrustAnchors,
	}
	e.Configure(o.Timeout, o.Retries, o.Concurrency)
	return e
}

// Configure changes the per-query timeout, the number of retries and how
// many queries may be in flight at once. Queries already running finish
// under the old values.
func (e *Engine) Configure(timeout time.Duration, retries, concurrency int) {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if retries < 0 {
		retries = 0
	}
	if concurrency <= 0 {
		concurrency = DefaultConcurrency
	}
	e.timeout.Store(int64(timeout))
	e.retries.Store(int32(retries))
	if cur := e.sem.Load(); cur == nil || cap(*cur) != concurrency {
		sem := make(chan struct{}, concurrency)
		e.sem.Store(&sem)
	}
}

// Timeout is how long one query may wait for an answer.
func (e *Engine) Timeout() time.Duration { return time.Duration(e.timeout.Load()) }

// Log returns the engine's request log.
func (e *Engine) Log() *RequestLog { return e.log }

// TrustAnchors returns the DS records of the root keys DNSSEC validation
// trusts, one per line.
func (e *Engine) TrustAnchors() []string {
	if len(e.anchors) > 0 {
		return e.anchors
	}
	return RootAnchors
}

// DNSPort is the port used for servers found by name; "53" outside tests.
func (e *Engine) DNSPort() string { return e.dnsPort }

// Upstream is one server reached one way.
type Upstream struct {
	// Transport is "udp", "tcp", "dot" (DNS over TLS), "doh" (DNS over
	// HTTPS) or "doq" (DNS over QUIC).
	Transport string
	// Addr is the IP address and port to connect to.
	Addr string
	// TLSName is the name the server's certificate must match, for the
	// encrypted transports. Empty means the IP address in Addr.
	TLSName string
	// Path is the DNS over HTTPS path. Empty means /dns-query.
	Path string
}

// Display describes the upstream for logs and results: the address, with
// the certificate name or URL where there is one.
func (u Upstream) Display() string {
	switch {
	case u.Transport == "doh":
		return fmt.Sprintf("%s (%s)", u.url(), u.Addr)
	case u.TLSName != "":
		return fmt.Sprintf("%s (%s)", u.Addr, u.TLSName)
	}
	return u.Addr
}

func (u Upstream) tlsName() string {
	if u.TLSName != "" {
		return u.TLSName
	}
	host, _, err := net.SplitHostPort(u.Addr)
	if err != nil {
		return u.Addr
	}
	return host
}

func (u Upstream) url() string {
	path := u.Path
	if path == "" {
		path = "/dns-query"
	}
	host := u.tlsName()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if _, port, err := net.SplitHostPort(u.Addr); err == nil && port != "443" {
		host += ":" + port
	}
	return "https://" + host + path
}

// Request is one question for one server.
type Request struct {
	Name string // fully qualified
	Type uint16
	Upstream
	// NoRecursion clears the RD flag, as needed when asking authoritative servers.
	NoRecursion bool
	// DNSSEC sets the DO flag so signatures are returned.
	DNSSEC bool
	// Subnet, when valid, is sent as the EDNS Client Subnet option: the
	// network the server should answer for instead of this Mac's own.
	Subnet netip.Prefix
	// NoRetry sends the question once only, whatever the engine's retry
	// setting, so a benchmark counts a timeout as a timeout.
	NoRetry bool
	// Session, when set, keeps the connection open between questions for
	// the transports that have one. See NewSession.
	Session *Session
}

// Exchange sends one question and returns what came back. It never returns a
// Go error: a failure is reported in Query.Error so results always have the
// same shape. A truncated UDP response is retried over TCP.
func (e *Engine) Exchange(ctx context.Context, req Request) Query {
	if req.Transport == "" {
		req.Transport = "udp"
	}
	q := Query{
		Server:     req.Addr,
		ServerName: req.TLSName,
		Transport:  req.Transport,
		Question:   displayName(req.Name) + " " + TypeName(req.Type),
		Answers:    []Record{},
		Authority:  []Record{},
		Additional: []Record{},
		Flags:      []string{},
	}

	sem := *e.sem.Load()
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		q.Error = "cancelled before the query was sent"
		return q
	}

	r, rtt, err := e.send(ctx, req, &q)
	if err == nil && r.Truncated && req.Transport == "udp" {
		q.Truncated = true
		fill(&q, r, rtt)
		tcp := req
		tcp.Transport = "tcp"
		rt, rttT, errT := e.send(ctx, tcp, &q)
		if errT != nil {
			q.Error = "the UDP answer was truncated and the TCP retry failed: " + explain(errT, tcp.Upstream, e.Timeout())
			return q
		}
		q.Transport = "tcp"
		r, rtt = rt, rttT
	}
	if err != nil {
		q.Error = explain(err, req.Upstream, e.Timeout())
		if q.Attempts > 1 {
			q.Error += fmt.Sprintf(" (%d attempts)", q.Attempts)
		}
		return q
	}
	fill(&q, r, rtt)
	if req.Subnet.IsValid() {
		q.Subnet = &Subnet{Sent: req.Subnet.Masked().String(), Scope: -1}
		for _, o := range r.Pseudo {
			if sn, ok := o.(*dns.SUBNET); ok {
				q.Subnet.Scope = int(sn.Scope)
			}
		}
	}
	return q
}

// send makes up to 1+retries attempts over one transport, logging each.
func (e *Engine) send(ctx context.Context, req Request, q *Query) (*dns.Msg, time.Duration, error) {
	var lastErr error
	retries := int(e.retries.Load())
	if req.NoRetry {
		retries = 0
	}
	for attempt := 0; attempt <= retries; attempt++ {
		if err := ctx.Err(); err != nil {
			if lastErr == nil {
				lastErr = err
			}
			break
		}
		q.Attempts++
		e.log.Add(LogEntry{Time: time.Now().UTC(), Destination: req.Display(), Transport: req.Transport, Question: q.Question})
		r, rtt, err := e.attempt(ctx, req)
		if err == nil {
			return r, rtt, nil
		}
		lastErr = err
		if !retryable(err) {
			break
		}
	}
	return nil, 0, lastErr
}

// attempt sends the question once over the request's transport, bounded by
// the per-query timeout and the caller's context.
func (e *Engine) attempt(ctx context.Context, req Request) (*dns.Msg, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, e.Timeout())
	defer cancel()

	var (
		r   *dns.Msg
		rtt time.Duration
		err error
	)
	switch req.Transport {
	case "udp", "tcp", "dot":
		r, rtt, err = e.attemptClassic(ctx, req)
	case "doh":
		r, rtt, err = e.attemptDoH(ctx, req)
	case "doq":
		r, rtt, err = e.attemptDoQ(ctx, req)
	default:
		return nil, 0, fmt.Errorf("unknown transport %q", req.Transport)
	}
	if err != nil {
		// A connection closed by the context reports "use of closed
		// connection"; the context's own error says what really happened.
		if cerr := ctx.Err(); cerr != nil {
			return nil, rtt, cerr
		}
		return nil, rtt, err
	}
	return r, rtt, nil
}

func buildMsg(req Request) *dns.Msg {
	m := dns.NewMsg(req.Name, req.Type)
	if m == nil {
		// A type the library has no struct for: ask for it by number.
		m = new(dns.Msg)
		m.ID = dns.ID()
		m.Question = []dns.RR{&dns.RFC3597{
			Hdr:     dns.Header{Name: req.Name, Class: dns.ClassINET},
			RFC3597: rdata.RFC3597{RRType: req.Type},
		}}
	}
	m.RecursionDesired = !req.NoRecursion
	m.UDPSize = udpSize
	m.Security = req.DNSSEC
	if req.Subnet.IsValid() {
		family := uint16(1)
		if req.Subnet.Addr().Is6() {
			family = 2
		}
		m.Pseudo = append(m.Pseudo, &dns.SUBNET{Family: family, Netmask: uint8(req.Subnet.Bits()), Address: req.Subnet.Masked().Addr()})
	}
	return m
}

func fill(q *Query, r *dns.Msg, rtt time.Duration) {
	q.Rcode = rcodeName(r.Rcode)
	q.RTTMS = math.Round(float64(rtt.Microseconds())/100) / 10
	q.Size = len(r.Data)
	q.Flags = flags(r)
	q.Answers = records(r.Answer)
	q.Authority = records(r.Ns)
	q.Additional = records(r.Extra)
	q.Raw = rawText(r, rtt, q.Server, q.Transport, q.Size)
	q.msg = r
}

func rcodeName(rc uint16) string {
	if s, ok := dns.RcodeToString[rc]; ok {
		return s
	}
	return fmt.Sprintf("RCODE%d", rc)
}

func flags(r *dns.Msg) []string {
	f := []string{}
	for _, x := range []struct {
		on   bool
		name string
	}{
		{r.Response, "qr"}, {r.Authoritative, "aa"}, {r.Truncated, "tc"},
		{r.RecursionDesired, "rd"}, {r.RecursionAvailable, "ra"},
		{r.AuthenticatedData, "ad"}, {r.CheckingDisabled, "cd"},
	} {
		if x.on {
			f = append(f, x.name)
		}
	}
	return f
}

func records(rrs []dns.RR) []Record {
	out := make([]Record, 0, len(rrs))
	for _, rr := range rrs {
		h := rr.Header()
		class := dns.ClassToString[h.Class]
		if class == "" {
			class = fmt.Sprintf("CLASS%d", h.Class)
		}
		data := ""
		if d := rr.Data(); d != nil {
			data = d.String()
		}
		out = append(out, Record{
			Name:  h.Name,
			TTL:   h.TTL,
			Class: class,
			Type:  TypeName(dns.RRToType(rr)),
			Data:  data,
		})
	}
	return out
}

// rawText renders a response in dig style: the library's text form followed
// by dig's timing, server and size footer.
func rawText(r *dns.Msg, rtt time.Duration, server, transport string, size int) string {
	var sb strings.Builder
	sb.WriteString(strings.TrimRight(r.String(), "\n"))
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		host, port = server, "53"
	}
	fmt.Fprintf(&sb, "\n\n;; Query time: %d msec\n", rtt.Milliseconds())
	fmt.Fprintf(&sb, ";; SERVER: %s#%s (%s)\n", host, port, strings.ToUpper(transport))
	fmt.Fprintf(&sb, ";; MSG SIZE  rcvd: %d\n", size)
	return sb.String()
}

func displayName(fqdn string) string {
	if fqdn == "." {
		return "."
	}
	return strings.TrimSuffix(fqdn, ".")
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) ||
		(errors.As(err, &ne) && ne.Timeout())
}

// retryable reports whether sending again could help. A machine with no
// route to the server will not gain one in the next three seconds, and a
// certificate that fails to verify will fail again.
func retryable(err error) bool {
	if errors.Is(err, context.Canceled) || isCertError(err) {
		return false
	}
	var he *httpStatusError
	if errors.As(err, &he) {
		return false
	}
	for _, e := range []error{syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ENETDOWN, syscall.EADDRNOTAVAIL} {
		if errors.Is(err, e) {
			return false
		}
	}
	return true
}

func isCertError(err error) bool {
	var (
		a x509.UnknownAuthorityError
		b x509.HostnameError
		c x509.CertificateInvalidError
		d *x509.UnknownAuthorityError
		f *x509.HostnameError
		g *x509.CertificateInvalidError
	)
	return errors.As(err, &a) || errors.As(err, &b) || errors.As(err, &c) ||
		errors.As(err, &d) || errors.As(err, &f) || errors.As(err, &g) ||
		strings.Contains(err.Error(), "x509:") || strings.Contains(err.Error(), "certificate")
}

// TransportLabel is the name of a transport as shown to people.
func TransportLabel(t string) string {
	switch t {
	case "dot":
		return "DNS over TLS"
	case "doh":
		return "DNS over HTTPS"
	case "doq":
		return "DNS over QUIC"
	}
	return strings.ToUpper(t)
}

// explain turns a network error into one clear sentence.
func explain(err error, u Upstream, timeout time.Duration) string {
	server, how := u.Addr, TransportLabel(u.Transport)
	var he *httpStatusError
	switch {
	case errors.Is(err, context.Canceled):
		return "the query was cancelled"
	case errors.As(err, &he):
		return fmt.Sprintf("%s answered HTTP %d instead of a DNS response; it may not offer DNS over HTTPS at that address", u.url(), he.status)
	case isCertError(err):
		return fmt.Sprintf("the certificate from %s could not be verified for %q: %v", server, u.tlsName(), rootCause(err))
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.ENETDOWN), errors.Is(err, syscall.EADDRNOTAVAIL):
		return fmt.Sprintf("cannot reach %s: the network is unreachable; check that this Mac is online", server)
	case errors.Is(err, syscall.EHOSTUNREACH):
		return fmt.Sprintf("cannot reach %s: there is no route to that host", server)
	case errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Sprintf("%s refused the connection: nothing is answering %s there", server, how)
	case isTimeout(err):
		return fmt.Sprintf("no response from %s over %s within %s", server, how, timeout)
	}
	return fmt.Sprintf("query to %s over %s failed: %v", server, how, err)
}

func rootCause(err error) error {
	for {
		next := errors.Unwrap(err)
		if next == nil {
			return err
		}
		err = next
	}
}
