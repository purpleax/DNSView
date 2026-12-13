package checks

import (
	"strings"
	"testing"
	"time"
)

func TestSnapshotDisjointReads(t *testing.T) {
	before := snapshotData{Unread: []string{"A"}}
	now := snapshotData{Unread: []string{"AAAA", "CNAME", "MX", "TXT", "NS", "CAA", "HTTPS", "SOA"}}
	head := compareSnapshots("example.test", time.Now(), before, now, nil)[0]
	if head.Severity != SevError || !strings.Contains(head.Title, "Unable to compare") {
		t.Errorf("no shared types: %s", head.Title)
	}
}
