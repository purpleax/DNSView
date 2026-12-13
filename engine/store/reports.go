package store

import (
	"context"
	"time"
)

// ReportRun is the small amount of history needed to select a pair. Read
// full evidence only for the two selected runs, even with a long history.
type ReportRun struct {
	ID      int64     `json:"id"`
	Target  string    `json:"target"`
	Started time.Time `json:"started"`
}

func (s *Store) ReportRuns(ctx context.Context) ([]ReportRun, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, target, started FROM history
		WHERE feature = 'report' ORDER BY started DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ReportRun{}
	for rows.Next() {
		var run ReportRun
		var ms int64
		if err := rows.Scan(&run.ID, &run.Target, &ms); err != nil {
			return nil, err
		}
		name, err := DomainName(run.Target)
		if err != nil {
			continue
		}
		run.Target = name
		run.Started = time.UnixMilli(ms).UTC()
		out = append(out, run)
	}
	return out, rows.Err()
}
