package store

import (
	"context"
	"net/url"
)

// DomainRuns returns matching history references in observation order. Select
// metadata first so unrelated result blobs never have to be decoded. A web
// target can contain a path, query and port. DNS targets retain original input.
func (s *Store) DomainRuns(ctx context.Context, name, registered string) ([]HistoryItem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, feature, target FROM history
		WHERE feature IN ('lookup','health','email','web','registration','vendors','snapshot','report')
		ORDER BY started DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HistoryItem
	for rows.Next() {
		var item HistoryItem
		if err := rows.Scan(&item.ID, &item.Feature, &item.Target); err != nil {
			return nil, err
		}
		raw := item.Target
		if item.Feature == "web" {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				raw = u.Hostname()
			}
		}
		host, err := DomainName(raw)
		if err != nil {
			continue
		}
		if host == name || (item.Feature == "registration" && host == registered) {
			out = append(out, item)
		}
	}
	return out, rows.Err()
}
