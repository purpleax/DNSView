package store

import (
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode"

	"dnsview/engine"

	"golang.org/x/net/publicsuffix"
)

// Domain is a local bookmark. Its lifetime is independent of watches and runs.
type Domain struct {
	Name      string   `json:"name"`
	Favourite bool     `json:"favourite"`
	Group     string   `json:"group"`
	Tags      []string `json:"tags"`
	Notes     string   `json:"notes"`
}

// DomainChange updates only supplied fields. In particular, starring a name
// never overwrites notes edited in another client.
type DomainChange struct {
	Action    string   `json:"action"`
	Name      string   `json:"name"`
	Favourite *bool    `json:"favourite,omitempty"`
	Group     *string  `json:"group,omitempty"`
	Tags      []string `json:"tags"`
	Notes     *string  `json:"notes,omitempty"`
}

var (
	ErrDuplicateDomain = errors.New("domain already saved. Edit the existing entry to make changes")
	ErrInvalidDomain   = errors.New("invalid saved domain")
)

func (s *Store) Domains() ([]Domain, error) {
	rows, err := s.db.Query("SELECT name, favourite, group_name, tags, notes FROM domains ORDER BY favourite DESC, name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	domains := []Domain{}
	for rows.Next() {
		var d Domain
		var tags string
		if err := rows.Scan(&d.Name, &d.Favourite, &d.Group, &tags, &d.Notes); err != nil {
			return nil, err
		}
		d.Tags = list(tags)
		domains = append(domains, d)
	}
	return domains, rows.Err()
}

// DomainName returns the local bookmark key without resolving the input.
func DomainName(input string) (string, error) {
	target, err := engine.ParseTarget(input)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidDomain, err)
	}
	name := strings.TrimSuffix(target.Name, ".")
	if _, err := netip.ParseAddr(name); target.IsIP || name == "" || err == nil {
		return "", fmt.Errorf("%w: enter a hostname such as example.com", ErrInvalidDomain)
	}
	return name, nil
}

// DomainRoot uses the embedded public suffix list (including private suffixes)
// on a canonical bookmark key. Single labels and suffixes stand alone.
func DomainRoot(name string) string {
	root, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return name
	}
	return root
}

func addRoot(tx *sql.Tx, name string) error {
	root := DomainRoot(name)
	if root == name {
		return nil
	}
	_, err := tx.Exec("INSERT INTO domains (name) VALUES (?) ON CONFLICT(name) DO NOTHING", root)
	return err
}

func (s *Store) ChangeDomain(c DomainChange) error {
	name, err := DomainName(c.Name)
	if err != nil {
		return err
	}
	var group, tags any
	if c.Group != nil {
		label := strings.TrimSpace(*c.Group)
		if strings.ContainsFunc(label, unicode.IsControl) {
			return fmt.Errorf("%w: use a single line for the group", ErrInvalidDomain)
		}
		group = label
	}
	if c.Tags != nil {
		seen := map[string]bool{}
		var clean []string
		for _, raw := range c.Tags {
			tag := strings.TrimSpace(raw)
			key := strings.ToLower(tag)
			if tag == "" || seen[key] {
				continue
			}
			if strings.Contains(tag, ",") || strings.ContainsFunc(tag, unicode.IsControl) {
				return fmt.Errorf("%w: separate tags with commas and keep each tag on one line", ErrInvalidDomain)
			}
			clean = append(clean, tag)
			seen[key] = true
		}
		tags = unlist(clean)
	}
	var result sql.Result
	switch c.Action {
	case "add":
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		result, err := tx.Exec(`INSERT INTO domains (name, favourite, group_name, tags, notes)
   VALUES (?, COALESCE(?,0), COALESCE(?,''), COALESCE(?,'[]'), COALESCE(?,''))
   ON CONFLICT(name) DO NOTHING`, name, c.Favourite, group, tags, c.Notes)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrDuplicateDomain
		}
		if err := addRoot(tx, name); err != nil {
			return err
		}
		return tx.Commit()
	case "edit":
		result, err = s.db.Exec(`UPDATE domains SET favourite=COALESCE(?,favourite), group_name=COALESCE(?,group_name),
   tags=COALESCE(?,tags), notes=COALESCE(?,notes) WHERE name=?`, c.Favourite, group, tags, c.Notes, name)
	case "remove_family":
		return s.removeDomainFamily(name)
	case "remove":
		result, err = s.db.Exec("DELETE FROM domains WHERE name=?", name)
	default:
		return fmt.Errorf("%w: choose add, edit or remove", ErrInvalidDomain)
	}
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// savedNames reads and closes the cursor before the transaction writes.
func savedNames(tx *sql.Tx) ([]string, error) {
	rows, err := tx.Query("SELECT name FROM domains")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

// Backfill only once. Reopening the app must respect a later decision to
// remove a root while retaining its children.
func (s *Store) backfillDomainRoots() error {
	var done bool
	if err := s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM meta WHERE key='domain_roots')").Scan(&done); err != nil || done {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec("INSERT INTO meta(key,value) VALUES('domain_roots','1') ON CONFLICT(key) DO NOTHING")
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return err
	}
	names, err := savedNames(tx)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := addRoot(tx, name); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) removeDomainFamily(root string) error {
	if DomainRoot(root) != root {
		return fmt.Errorf("%w: choose a root domain", ErrInvalidDomain)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec("DELETE FROM domains WHERE name=?", root)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	names, err := savedNames(tx)
	if err != nil {
		return err
	}
	for _, name := range names {
		if DomainRoot(name) == root {
			if _, err := tx.Exec("DELETE FROM domains WHERE name=?", name); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}
