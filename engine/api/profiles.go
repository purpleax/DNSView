package api

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"sync"

	"dnsview/engine"
)

// maxProfiles bounds the profile list.
const maxProfiles = 60

var profileID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// profileStore holds the resolver profiles in memory: the built-in ones plus
// any the user adds. Edits last until the engine stops; the SQLite store
// takes this over in a later checkpoint.
type profileStore struct {
	mu   sync.Mutex
	list []engine.Profile
}

func newProfileStore() *profileStore { return &profileStore{list: engine.Builtins()} }

func (s *profileStore) all() []engine.Profile {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]engine.Profile(nil), s.list...)
}

func (s *profileStore) get(id string) (engine.Profile, bool) {
	for _, p := range s.all() {
		if p.ID == id {
			return p, true
		}
	}
	return engine.Profile{}, false
}

func (s *profileStore) defaults() []engine.Profile {
	var out []engine.Profile
	for _, p := range s.all() {
		if p.Default {
			out = append(out, p)
		}
	}
	return out
}

// replace takes the list as edited by the user. Built-in profiles always
// stay: only their place in the default set can change, plus the address of
// Home. Everything else in the list replaces the user's own profiles.
func (s *profileStore) replace(in []engine.Profile) ([]engine.Profile, error) {
	if len(in) > maxProfiles {
		return nil, fmt.Errorf("too many resolvers (%d); the limit is %d", len(in), maxProfiles)
	}
	builtin := map[string]engine.Profile{}
	out := engine.Builtins()
	for _, b := range out {
		builtin[b.ID] = b
	}
	edits := map[string]engine.Profile{}
	seen := map[string]bool{}
	var custom []engine.Profile
	for _, p := range in {
		if p.ID != "" && seen[p.ID] {
			return nil, fmt.Errorf("resolver ID %q appears twice", p.ID)
		}
		seen[p.ID] = p.ID != ""
		if _, ok := builtin[p.ID]; ok {
			edits[p.ID] = p
			continue
		}
		p.Builtin, p.Operator, p.Kind = false, "", engine.KindServer
		v, err := engine.ValidateProfile(p)
		if err != nil {
			return nil, err
		}
		if len(v.Addresses) == 0 {
			return nil, fmt.Errorf("resolver %q needs an address", v.Name)
		}
		if !profileID.MatchString(v.ID) {
			b := make([]byte, 6)
			rand.Read(b)
			v.ID = "custom-" + hex.EncodeToString(b)
		}
		custom = append(custom, v)
	}
	for i, b := range out {
		e, ok := edits[b.ID]
		if !ok {
			continue
		}
		out[i].Default = e.Default
		if b.ID == "home" {
			h := b
			h.Default, h.Transport, h.Addresses, h.ServerName, h.Path = e.Default, e.Transport, e.Addresses, e.ServerName, e.Path
			v, err := engine.ValidateProfile(h)
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
	}
	out = append(out, custom...)
	s.mu.Lock()
	s.list = out
	s.mu.Unlock()
	return append([]engine.Profile(nil), out...), nil
}
