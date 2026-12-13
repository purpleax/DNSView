package store

import (
	"context"
	"strings"
	"time"
)

// InfrastructureRuns lists observations for this domain and its descendants.
// Read only metadata here so single-run mode need only decode one result.
func (s *Store) InfrastructureRuns(ctx context.Context, name string) ([]HistoryItem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, feature, target, started FROM history
		WHERE feature IN ('lookup','compare','health','email','vendors','snapshot','report','edge','subdomains','dnssec','trace')
		ORDER BY started DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []HistoryItem{}
	for rows.Next() {
		var item HistoryItem
		var started int64
		if err := rows.Scan(&item.ID, &item.Feature, &item.Target, &started); err != nil {
			return nil, err
		}
		host, err := DomainName(item.Target)
		if err != nil || host != name && !strings.HasSuffix(host, "."+name) {
			continue
		}
		item.Target = host
		item.Started = time.UnixMilli(started).UTC()
		items = append(items, item)
	}
	return items, rows.Err()
}
