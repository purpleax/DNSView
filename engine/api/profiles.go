package api

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"sync"

	"dnsview/engine"
	"dnsview/store"
)

// maxProfiles bounds the profile list.
const maxProfiles = 60

var profileID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// profileStore holds the resolver profiles: the built-in ones plus any the
// user adds. Edits are saved to the database, so they survive a restart.
type profileStore struct {
	mu   sync.Mutex
	list []engine.Profile
	db   *store.Store
}

// newProfileStore loads the saved profiles. They are passed through the
// same checks as an edit, so the built-in profiles are always present and
// a row that no longer validates cannot break the list.
func newProfileStore(db *store.Store) *profileStore {
	s := &profileStore{list: engine.Builtins()}
	if saved, ok, err := db.Profiles(); err == nil && ok {
		s.replace(saved)
	}
	s.db = db
	return s
}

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
	if s.db != nil {
		if err := s.db.SaveProfiles(out); err != nil {
			return nil, fmt.Errorf("cannot save the resolvers: %v", err)
		}
	}
	s.mu.Lock()
	s.list = out
	s.mu.Unlock()
	return append([]engine.Profile(nil), out...), nil
}
