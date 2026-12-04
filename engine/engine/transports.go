package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/quic-go/quic-go"
)

// maxResponse bounds how much of a DoH or DoQ response is read; a DNS
// message cannot be larger.
const maxResponse = 65535

func (e *Engine) tlsConfig(u Upstream, alpn ...string) *tls.Config {
	return &tls.Config{
		ServerName: u.tlsName(),
		RootCAs:    e.roots,
		NextProtos: alpn,
		MinVersion: tls.VersionTLS12,
	}
}

// attemptClassic covers UDP, TCP and DNS over TLS, which share the DNS
// library's client. The library's client waits out its read timeout whatever
// happens to the context, so the connection is dialled here and closed when
// the context ends; that is what makes cancelling prompt.
func (e *Engine) attemptClassic(ctx context.Context, req Request) (*dns.Msg, time.Duration, error) {
	start := time.Now()
	if req.Session != nil && req.Transport != "udp" {
		return req.Session.classic(ctx, req)
	}
	conn, err := e.dialClassic(ctx, req)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	r, rtt, err := e.dnsClient().ExchangeWithConn(ctx, buildMsg(req), conn)
	if req.Transport == "dot" {
		// Include the TLS handshake, as the other encrypted transports do.
		rtt = time.Since(start)
	}
	return r, rtt, err
}

func (e *Engine) dnsClient() *dns.Client {
	d := &net.Dialer{Timeout: e.Timeout(), KeepAlive: -1}
	return &dns.Client{Transport: &dns.Transport{Dialer: d, ReadTimeout: e.Timeout(), WriteTimeout: e.Timeout()}}
}

func (e *Engine) dialClassic(ctx context.Context, req Request) (net.Conn, error) {
	d := &net.Dialer{Timeout: e.Timeout(), KeepAlive: -1}
	addr := req.Addr
	if e.addrMap != nil {
		addr = e.addrMap(addr)
	}
	if req.Transport == "dot" {
		td := &tls.Dialer{NetDialer: d, Config: e.tlsConfig(req.Upstream, "dot")}
		return td.DialContext(ctx, "tcp", addr)
	}
	return d.DialContext(ctx, req.Transport, addr)
}

// httpStatusError is a DNS over HTTPS reply that was not a DNS message.
type httpStatusError struct{ status int }

func (e *httpStatusError) Error() string { return fmt.Sprintf("HTTP status %d", e.status) }

// attemptDoH sends the question as an RFC 8484 POST. The connection goes to
// the upstream's IP address whatever the URL's host, so no other lookup is
// needed to find the server.
func (e *Engine) attemptDoH(ctx context.Context, req Request) (*dns.Msg, time.Duration, error) {
	m := buildMsg(req)
	m.ID = 0 // RFC 8484: zero, so HTTP caches see identical requests as identical
	if err := m.Pack(); err != nil {
		return nil, 0, err
	}
	var tr *http.Transport
	if req.Session != nil {
		tr = req.Session.doh(req)
	} else {
		tr = e.dohTransport(req.Upstream, false)
		defer tr.CloseIdleConnections()
	}

	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, req.url(), bytes.NewReader(m.Data))
	if err != nil {
		return nil, 0, err
	}
	hreq.Header.Set("Content-Type", "application/dns-message")
	hreq.Header.Set("Accept", "application/dns-message")
	hreq.Header.Set("User-Agent", "")

	start := time.Now()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(hreq)
	if err != nil {
		return nil, time.Since(start), err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, time.Since(start), &httpStatusError{res.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	rtt := time.Since(start)
	if err != nil {
		return nil, rtt, err
	}
	r, err := unpack(body)
	return r, rtt, err
}

func (e *Engine) dohTransport(u Upstream, keep bool) *http.Transport {
	d := &net.Dialer{Timeout: e.Timeout(), KeepAlive: -1}
	return &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, u.Addr)
		},
		TLSClientConfig:   e.tlsConfig(u),
		ForceAttemptHTTP2: true,
		DisableKeepAlives: !keep,
		Proxy:             nil, // never through a proxy: the log must show where it went
	}
}

// attemptDoQ sends the question over QUIC as RFC 9250 describes: one
// stream per query, a two-byte length before the message, and message ID 0.
func (e *Engine) attemptDoQ(ctx context.Context, req Request) (*dns.Msg, time.Duration, error) {
	m := buildMsg(req)
	m.ID = 0
	if err := m.Pack(); err != nil {
		return nil, 0, err
	}
	start := time.Now()
	if req.Session != nil {
		k := req.Session.get(req.Upstream)
		k.mu.Lock()
		defer k.mu.Unlock()
		for {
			reused := k.quic != nil
			if !reused {
				conn, err := e.dialDoQ(ctx, req.Upstream, 30*time.Second)
				if err != nil {
					return nil, time.Since(start), err
				}
				k.quic = conn
			}
			r, err := e.doqExchange(ctx, k.quic, m)
			if err != nil {
				k.quic.CloseWithError(0, "")
				k.quic = nil
				if reused && ctx.Err() == nil && !isTimeout(err) {
					// The server closed the kept connection; open another.
					start = time.Now()
					continue
				}
			}
			return r, time.Since(start), err
		}
	}
	conn, err := e.dialDoQ(ctx, req.Upstream, e.Timeout())
	if err != nil {
		return nil, time.Since(start), err
	}
	defer conn.CloseWithError(0, "")
	r, err := e.doqExchange(ctx, conn, m)
	return r, time.Since(start), err
}

func (e *Engine) dialDoQ(ctx context.Context, u Upstream, idle time.Duration) (*quic.Conn, error) {
	return quic.DialAddr(ctx, u.Addr, e.tlsConfig(u, "doq"), &quic.Config{
		HandshakeIdleTimeout: e.Timeout(),
		MaxIdleTimeout:       idle,
	})
}

func (e *Engine) doqExchange(ctx context.Context, conn *quic.Conn, m *dns.Msg) (*dns.Msg, error) {
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	stream.SetDeadline(time.Now().Add(e.Timeout()))
	out := make([]byte, 2+len(m.Data))
	binary.BigEndian.PutUint16(out, uint16(len(m.Data)))
	copy(out[2:], m.Data)
	if _, err := stream.Write(out); err != nil {
		return nil, err
	}
	// Closing the send side tells the server the query is complete.
	if err := stream.Close(); err != nil {
		return nil, err
	}

	var size [2]byte
	if _, err := io.ReadFull(stream, size[:]); err != nil {
		return nil, err
	}
	body := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(stream, body); err != nil {
		return nil, err
	}
	return unpack(body)
}

func unpack(body []byte) (*dns.Msg, error) {
	if len(body) > maxResponse {
		return nil, fmt.Errorf("response is larger than a DNS message can be")
	}
	r := &dns.Msg{Data: body}
	if err := r.Unpack(); err != nil {
		return nil, fmt.Errorf("the reply was not a valid DNS message: %v", err)
	}
	if !r.Response {
		return nil, fmt.Errorf("the reply was not a DNS response")
	}
	return r, nil
}
