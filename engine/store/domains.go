package store

import (
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode"

	"dnsview/engine"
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
		result, err = s.db.Exec(`INSERT INTO domains (name, favourite, group_name, tags, notes)
   VALUES (?, COALESCE(?,0), COALESCE(?,''), COALESCE(?,'[]'), COALESCE(?,''))
   ON CONFLICT(name) DO NOTHING`, name, c.Favourite, group, tags, c.Notes)
	case "edit":
		result, err = s.db.Exec(`UPDATE domains SET favourite=COALESCE(?,favourite), group_name=COALESCE(?,group_name),
   tags=COALESCE(?,tags), notes=COALESCE(?,notes) WHERE name=?`, c.Favourite, group, tags, c.Notes, name)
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
		if c.Action == "add" {
			return ErrDuplicateDomain
		}
		return ErrNotFound
	}
	return nil
}
