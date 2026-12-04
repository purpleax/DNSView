package engine

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/quic-go/quic-go"
)

// Session keeps one connection open to each server it is used with, so a
// run of questions over TCP, DNS over TLS, HTTPS or QUIC pays for the
// connection once, as a real client does. UDP has no connection to keep.
// Put it in Request.Session, and Close it when the run is over.
type Session struct {
	e    *Engine
	mu   sync.Mutex
	kept map[Upstream]*kept
}

// kept is the open connection to one upstream; mu makes its questions go
// one at a time.
type kept struct {
	mu   sync.Mutex
	conn net.Conn
	http *http.Transport
	quic *quic.Conn
}

// NewSession returns an empty session.
func (e *Engine) NewSession() *Session {
	return &Session{e: e, kept: map[Upstream]*kept{}}
}

func (s *Session) get(u Upstream) *kept {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.kept[u]
	if k == nil {
		k = &kept{}
		s.kept[u] = k
	}
	return k
}

// Close closes every connection the session holds.
func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for u, k := range s.kept {
		k.mu.Lock()
		if k.conn != nil {
			k.conn.Close()
		}
		if k.http != nil {
			k.http.CloseIdleConnections()
		}
		if k.quic != nil {
			k.quic.CloseWithError(0, "")
		}
		k.mu.Unlock()
		delete(s.kept, u)
	}
}

// classic sends one question over the kept TCP or TLS connection, opening
// it first if need be. The time returned includes that. A kept connection
// the server has since closed is replaced once, without counting as a
// failure; any other failure drops the connection so the next question
// opens a new one.
func (s *Session) classic(ctx context.Context, req Request) (*dns.Msg, time.Duration, error) {
	k := s.get(req.Upstream)
	k.mu.Lock()
	defer k.mu.Unlock()
	start := time.Now()
	for {
		reused := k.conn != nil
		if !reused {
			conn, err := s.e.dialClassic(ctx, req)
			if err != nil {
				return nil, time.Since(start), err
			}
			k.conn = conn
		}
		conn := k.conn
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		r, _, err := s.e.dnsClient().ExchangeWithConn(ctx, buildMsg(req), conn)
		if !stop() || err != nil {
			conn.Close()
			k.conn = nil
		}
		if err != nil && reused && ctx.Err() == nil && !isTimeout(err) {
			start = time.Now()
			continue
		}
		return r, time.Since(start), err
	}
}

func (s *Session) doh(req Request) *http.Transport {
	k := s.get(req.Upstream)
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.http == nil {
		k.http = s.e.dohTransport(req.Upstream, true)
	}
	return k.http
}
