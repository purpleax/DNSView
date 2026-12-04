package engine

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"strings"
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
}

// Engine sends DNS queries. It is safe for concurrent use.
type Engine struct {
	timeout time.Duration
	retries int
	sem     chan struct{}
	log     *RequestLog
	system  []string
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
	return &Engine{
		timeout: o.Timeout,
		retries: o.Retries,
		sem:     make(chan struct{}, o.Concurrency),
		log:     o.Log,
		system:  o.SystemServers,
	}
}

// Log returns the engine's request log.
func (e *Engine) Log() *RequestLog { return e.log }

// Request is one question for one server.
type Request struct {
	Name      string // fully qualified
	Type      uint16
	Server    string // host:port
	Transport string // "udp" or "tcp"
	// NoRecursion clears the RD flag, as needed when asking authoritative servers.
	NoRecursion bool
	// DNSSEC sets the DO flag so signatures are returned.
	DNSSEC bool
}

// Exchange sends one question and returns what came back. It never returns a
// Go error: a failure is reported in Query.Error so results always have the
// same shape. A truncated UDP response is retried over TCP.
func (e *Engine) Exchange(ctx context.Context, req Request) Query {
	q := Query{
		Server:     req.Server,
		Transport:  req.Transport,
		Question:   displayName(req.Name) + " " + TypeName(req.Type),
		Answers:    []Record{},
		Authority:  []Record{},
		Additional: []Record{},
		Flags:      []string{},
	}

	select {
	case e.sem <- struct{}{}:
		defer func() { <-e.sem }()
	case <-ctx.Done():
		q.Error = "cancelled before the query was sent"
		return q
	}

	r, rtt, err := e.send(ctx, req, req.Transport, &q)
	if err == nil && r.Truncated && req.Transport == "udp" {
		q.Truncated = true
		fill(&q, r, rtt)
		rt, rttT, errT := e.send(ctx, req, "tcp", &q)
		if errT != nil {
			q.Error = "the UDP answer was truncated and the TCP retry failed: " + explain(errT, req.Server, "tcp", e.timeout)
			return q
		}
		q.Transport = "tcp"
		r, rtt = rt, rttT
	}
	if err != nil {
		q.Error = explain(err, req.Server, req.Transport, e.timeout)
		if q.Attempts > 1 {
			q.Error += fmt.Sprintf(" (%d attempts)", q.Attempts)
		}
		return q
	}
	fill(&q, r, rtt)
	return q
}

// send makes up to 1+retries attempts over one transport, logging each.
func (e *Engine) send(ctx context.Context, req Request, transport string, q *Query) (*dns.Msg, time.Duration, error) {
	var lastErr error
	for attempt := 0; attempt <= e.retries; attempt++ {
		if err := ctx.Err(); err != nil {
			if lastErr == nil {
				lastErr = err
			}
			break
		}
		q.Attempts++
		e.log.Add(LogEntry{Time: time.Now().UTC(), Destination: req.Server, Transport: transport, Question: q.Question})
		r, rtt, err := e.attempt(ctx, req, transport)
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

// attempt sends the question once. The library's client waits out its read
// timeout whatever happens to the context, so the connection is dialled here
// and closed when the context ends; that is what makes cancelling prompt.
func (e *Engine) attempt(ctx context.Context, req Request, transport string) (*dns.Msg, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()

	d := &net.Dialer{Timeout: e.timeout, KeepAlive: -1}
	conn, err := d.DialContext(ctx, transport, req.Server)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	c := &dns.Client{Transport: &dns.Transport{Dialer: d, ReadTimeout: e.timeout, WriteTimeout: e.timeout}}
	r, rtt, err := c.ExchangeWithConn(ctx, buildMsg(req), conn)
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
// route to the server will not gain one in the next three seconds.
func retryable(err error) bool {
	if errors.Is(err, context.Canceled) {
		return false
	}
	for _, e := range []error{syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ENETDOWN, syscall.EADDRNOTAVAIL} {
		if errors.Is(err, e) {
			return false
		}
	}
	return true
}

// explain turns a network error into one clear sentence.
func explain(err error, server, transport string, timeout time.Duration) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "the query was cancelled"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.ENETDOWN), errors.Is(err, syscall.EADDRNOTAVAIL):
		return fmt.Sprintf("cannot reach %s: the network is unreachable; check that this Mac is online", server)
	case errors.Is(err, syscall.EHOSTUNREACH):
		return fmt.Sprintf("cannot reach %s: there is no route to that host", server)
	case errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Sprintf("%s refused the connection: nothing is answering DNS over %s there", server, strings.ToUpper(transport))
	case isTimeout(err):
		return fmt.Sprintf("no response from %s over %s within %s", server, strings.ToUpper(transport), timeout)
	}
	return fmt.Sprintf("query to %s over %s failed: %v", server, strings.ToUpper(transport), err)
}
