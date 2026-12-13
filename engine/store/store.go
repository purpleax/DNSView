// Package store keeps dnsview's saved data in one SQLite file: resolver
// profiles, settings, domains, the history of runs, the watch list and its change
// log. Credentials are never stored here; they stay in the Keychain.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	_ "modernc.org/sqlite" // the SQLite driver, registered as "sqlite"
)

// EnvPath names the environment variable that overrides where the database
// is kept.
const EnvPath = "DNSVIEW_DB"

// ErrNotFound is returned when a row asked for by ID does not exist.
var ErrNotFound = errors.New("not found")

// Store is the open database. It is safe for concurrent use.
type Store struct {
	db   *sql.DB
	path string
	// mu serialises writes that read first, such as recording a change.
	mu sync.Mutex
}

// DefaultPath is where the database lives: DNSVIEW_DB when set, otherwise
// ~/Library/Application Support/dnsview/dnsview.db.
func DefaultPath() (string, error) {
	if p := os.Getenv(EnvPath); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("cannot find the folder for dnsview's data: %v", err)
	}
	return filepath.Join(dir, "dnsview", "dnsview.db"), nil
}

const schema = `
CREATE TABLE IF NOT EXISTS meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS profiles (
	id   TEXT PRIMARY KEY,
	pos  INTEGER NOT NULL,
	data TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS settings (
	key   TEXT PRIMARY KEY,
	value INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS domains (
	name        TEXT PRIMARY KEY,
	favourite   INTEGER NOT NULL DEFAULT 0,
	group_name  TEXT NOT NULL DEFAULT '',
	tags        TEXT NOT NULL DEFAULT '[]',
	notes       TEXT NOT NULL DEFAULT ''
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS history (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	feature     TEXT NOT NULL,
	target      TEXT NOT NULL,
	started     INTEGER NOT NULL,
	duration_ms INTEGER NOT NULL,
	severity    TEXT NOT NULL,
	summary     TEXT NOT NULL,
	search      TEXT NOT NULL,
	result      BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS history_observations ON history (started DESC, id DESC, feature, target);
CREATE INDEX IF NOT EXISTS history_feature ON history (feature, id);
CREATE INDEX IF NOT EXISTS history_snapshot_target ON history (target, id) WHERE feature = 'snapshot';

CREATE TABLE IF NOT EXISTS watch (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	name         TEXT NOT NULL,
	type         TEXT NOT NULL,
	source       TEXT NOT NULL,
	paused       INTEGER NOT NULL DEFAULT 0,
	created      INTEGER NOT NULL,
	last_checked INTEGER NOT NULL DEFAULT 0,
	last_changed INTEGER NOT NULL DEFAULT 0,
	status       TEXT NOT NULL DEFAULT '',
	error        TEXT NOT NULL DEFAULT '',
	"values"     TEXT NOT NULL DEFAULT '[]',
	has_state    INTEGER NOT NULL DEFAULT 0,
	UNIQUE (name, type, source)
);

CREATE TABLE IF NOT EXISTS changes (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	watch_id      INTEGER NOT NULL,
	at            INTEGER NOT NULL,
	name          TEXT NOT NULL,
	type          TEXT NOT NULL,
	source        TEXT NOT NULL,
	before_status TEXT NOT NULL,
	before_values TEXT NOT NULL,
	after_status  TEXT NOT NULL,
	after_values  TEXT NOT NULL,
	seen          INTEGER NOT NULL DEFAULT 0,
	notified      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS changes_observations ON changes (at DESC, id DESC);
CREATE INDEX IF NOT EXISTS changes_watch ON changes (watch_id, id);
`

// schemaVersion is bumped when the tables change shape.
const schemaVersion = "1"

// Open opens the database at path, creating it and its folder if needed.
// The file and folder are readable by the current user only.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("no database path given")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("cannot create the folder for dnsview's data: %v", err)
	}
	// Create the file first so it never exists with wider permissions.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("cannot open dnsview's database at %s: %v", path, err)
	}
	f.Close()

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("cannot open dnsview's database at %s: %v", path, err)
	}
	// One connection: SQLite allows one writer anyway, and settings made
	// with PRAGMA then hold for every statement.
	db.SetMaxOpenConns(1)
	s := &Store{db: db, path: path}
	for _, stmt := range []string{
		"PRAGMA busy_timeout = 5000",
		"PRAGMA journal_mode = WAL",
		"PRAGMA synchronous = NORMAL",
		"PRAGMA foreign_keys = ON",
		schema,
	} {
		if _, err := db.Exec(stmt); err != nil {
			db.Close()
			return nil, fmt.Errorf("cannot prepare dnsview's database at %s: %v", path, err)
		}
	}
	var v string
	err = db.QueryRow("SELECT value FROM meta WHERE key = 'schema'").Scan(&v)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = db.Exec("INSERT INTO meta (key, value) VALUES ('schema', ?)", schemaVersion)
	case err == nil && v != schemaVersion:
		err = fmt.Errorf("it was written by a different version of dnsview (schema %s, this version uses %s)", v, schemaVersion)
	}
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("cannot use dnsview's database at %s: %v", path, err)
	}
	if err := s.backfillDomainRoots(); err != nil {
		db.Close()
		return nil, fmt.Errorf("cannot group saved domains: %w", err)
	}
	return s, nil
}

// Path returns where the database file is.
func (s *Store) Path() string { return s.path }

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }
