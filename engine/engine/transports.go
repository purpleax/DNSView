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
	d := &net.Dialer{Timeout: e.timeout, KeepAlive: -1}
	start := time.Now()
	var (
		conn net.Conn
		err  error
	)
	addr := req.Addr
	if e.addrMap != nil {
		addr = e.addrMap(addr)
	}
	if req.Transport == "dot" {
		td := &tls.Dialer{NetDialer: d, Config: e.tlsConfig(req.Upstream, "dot")}
		conn, err = td.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, req.Transport, addr)
	}
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	c := &dns.Client{Transport: &dns.Transport{Dialer: d, ReadTimeout: e.timeout, WriteTimeout: e.timeout}}
	r, rtt, err := c.ExchangeWithConn(ctx, buildMsg(req), conn)
	if req.Transport == "dot" {
		// Include the TLS handshake, as the other encrypted transports do.
		rtt = time.Since(start)
	}
	return r, rtt, err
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
	d := &net.Dialer{Timeout: e.timeout, KeepAlive: -1}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, req.Addr)
		},
		TLSClientConfig:   e.tlsConfig(req.Upstream),
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
		Proxy:             nil, // never through a proxy: the log must show where it went
	}
	defer tr.CloseIdleConnections()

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

// attemptDoQ sends the question over QUIC as RFC 9250 describes: one
// stream per query, a two-byte length before the message, and message ID 0.
func (e *Engine) attemptDoQ(ctx context.Context, req Request) (*dns.Msg, time.Duration, error) {
	m := buildMsg(req)
	m.ID = 0
	if err := m.Pack(); err != nil {
		return nil, 0, err
	}
	start := time.Now()
	conn, err := quic.DialAddr(ctx, req.Addr, e.tlsConfig(req.Upstream, "doq"), &quic.Config{
		HandshakeIdleTimeout: e.timeout,
		MaxIdleTimeout:       e.timeout,
	})
	if err != nil {
		return nil, time.Since(start), err
	}
	defer conn.CloseWithError(0, "")

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, time.Since(start), err
	}
	stream.SetDeadline(time.Now().Add(e.timeout))
	out := make([]byte, 2+len(m.Data))
	binary.BigEndian.PutUint16(out, uint16(len(m.Data)))
	copy(out[2:], m.Data)
	if _, err := stream.Write(out); err != nil {
		return nil, time.Since(start), err
	}
	// Closing the send side tells the server the query is complete.
	if err := stream.Close(); err != nil {
		return nil, time.Since(start), err
	}

	var size [2]byte
	if _, err := io.ReadFull(stream, size[:]); err != nil {
		return nil, time.Since(start), err
	}
	body := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(stream, body); err != nil {
		return nil, time.Since(start), err
	}
	rtt := time.Since(start)
	r, err := unpack(body)
	return r, rtt, err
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
