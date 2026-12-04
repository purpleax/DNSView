package testdns

import (
	"crypto"
	"fmt"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

// Ways to break a signed zone, for Break.
const (
	BreakExpired = "expired" // signatures ran out yesterday
	BreakNoSigs  = "nosigs"  // answers carry no signatures at all
	BreakBadSigs = "badsigs" // signatures do not match the records
	BreakNoKeys  = "nokeys"  // the zone returns no DNSKEY records
)

// signer holds a zone's key. One key does both jobs (signing the keys and
// signing the records), as many small zones do.
type signer struct {
	zone string
	key  *dns.DNSKEY
	priv crypto.Signer
}

// Sign makes the server sign its answers for zone with a new key, whenever
// a question asks for DNSSEC records.
func (s *Server) Sign(t testing.TB, zone string) {
	t.Helper()
	zone = strings.ToLower(strings.TrimSuffix(zone, ".")) + "."
	k := &dns.DNSKEY{}
	k.Hdr = dns.Header{Name: zone, Class: dns.ClassINET, TTL: 300}
	k.Flags, k.Protocol, k.Algorithm = 257, 3, dns.ECDSAP256SHA256
	priv, err := k.Generate(256)
	if err != nil {
		t.Fatalf("testdns: key: %v", err)
	}
	// KeyTag works the tag out once and stores it in the key; do that here,
	// before the key is shared between the goroutines that sign answers.
	k.KeyTag()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sign = &signer{zone: zone, key: k, priv: priv.(crypto.Signer)}
}

// SignLike makes the server sign with the same key as another server of the
// same zone.
func (s *Server) SignLike(other *Server) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sign = other.sign
}

// DS returns the DS record that belongs in the parent zone for the server's
// key, as one line.
func (s *Server) DS() string {
	return s.sign.key.ToDS(dns.SHA256).String()
}

// Break makes the server's DNSSEC answers wrong in one of the Break ways;
// "" mends it. With answersOnly the zone's own DNSKEY set stays sound, so
// only the records below it fail.
func (s *Server) Break(mode string, answersOnly bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.broken = mode
	if answersOnly && mode != "" {
		s.broken = mode + "+answers"
	}
}

// signReply adds signatures to an authoritative reply, and for an empty one
// the NSEC record that proves there is nothing there.
func (s *Server) signReply(m *dns.Msg, qname string) {
	mode, answersOnly := strings.CutSuffix(s.broken, "+answers")
	if len(m.Answer) == 0 && len(m.Ns) > 0 {
		types := []uint16{dns.TypeRRSIG, dns.TypeNSEC}
		if s.isCut(qname) {
			types = []uint16{dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC}
		}
		nsec := &dns.NSEC{}
		nsec.Hdr = dns.Header{Name: qname, Class: dns.ClassINET, TTL: 300}
		nsec.NextDomain, nsec.TypeBitMap = "0."+qname, types
		m.Ns = append(m.Ns, nsec)
	}
	sign := func(section []dns.RR) []dns.RR {
		type k struct {
			name string
			t    uint16
		}
		sets := map[k][]dns.RR{}
		var order []k
		for _, rr := range section {
			id := k{strings.ToLower(rr.Header().Name), dns.RRToType(rr)}
			if _, ok := sets[id]; !ok {
				order = append(order, id)
			}
			sets[id] = append(sets[id], rr)
		}
		out := section
		for _, id := range order {
			isKeys := id.t == dns.TypeDNSKEY
			how := mode
			if answersOnly && isKeys {
				how = ""
			}
			if how == BreakNoSigs {
				continue
			}
			now := time.Now()
			incep, exp := now.Add(-time.Hour), now.Add(14*24*time.Hour)
			if how == BreakExpired {
				incep, exp = now.Add(-15*24*time.Hour), now.Add(-24*time.Hour)
			}
			sig := dns.NewRRSIG(s.sign.zone, s.sign.key.Algorithm, s.sign.key.KeyTag(), uint32(incep.Unix()), uint32(exp.Unix()))
			set := make([]dns.RR, len(sets[id]))
			for i, rr := range sets[id] {
				set[i] = rr.Clone()
			}
			if err := sig.Sign(s.sign.priv, set, &dns.SignOption{}); err != nil {
				panic(fmt.Sprintf("testdns: sign %v: %v", id, err))
			}
			if how == BreakBadSigs {
				// A signature made over different records than the ones sent.
				other := dns.NewRRSIG(s.sign.zone, s.sign.key.Algorithm, s.sign.key.KeyTag(), uint32(incep.Unix()), uint32(exp.Unix()))
				decoy := mustRR(id.name + " 300 IN TXT \"not what was asked\"")
				if err := other.Sign(s.sign.priv, []dns.RR{decoy}, &dns.SignOption{}); err != nil {
					panic(err)
				}
				sig.Signature = other.Signature
			}
			out = append(out, sig)
		}
		return out
	}
	m.Answer = sign(m.Answer)
	m.Ns = sign(m.Ns)
}
