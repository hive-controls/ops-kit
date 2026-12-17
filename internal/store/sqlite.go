// Package store implements vendor-neutral SQLite v2 persistence for ops-kit
// memory entries, threads, checkpoints, and the Bus v2 coordination ledger using
// pure-Go modernc.org/sqlite with WAL concurrency and Go-side scoring.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"modernc.org/sqlite" // Also registers the pure-Go "sqlite" database/sql driver.
	sqlite3 "modernc.org/sqlite/lib"
)

// busyTimeout is how long a statement waits for another session's lock on the same database.
const busyTimeout = 10 * time.Second

var (
	// ErrNotFound indicates the requested ID or prefix matched zero rows.
	ErrNotFound = errors.New("record not found")
	// ErrAmbiguousPrefix indicates an ID prefix matched multiple rows.
	ErrAmbiguousPrefix = errors.New("ambiguous id prefix")
	// ErrAlreadyClaimed indicates a Bus v2 CAS claim failed because the row is not unread.
	ErrAlreadyClaimed = errors.New("message already claimed or closed")
	// ErrWrongRecipient indicates an addressed message belongs to another agent.
	ErrWrongRecipient = errors.New("message addressed to a different agent")
	// ErrNotClaimant indicates a claimant-fenced transition was attempted by another agent.
	ErrNotClaimant = errors.New("agent is not the active claimant")
)

// OpenDB opens or initializes an ops-kit SQLite database with WAL mode,
// busy_timeout=10000, foreign_keys=ON, and single-writer serialization.
func OpenDB(path string) (*sql.DB, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("open sqlite db: empty path")
	}
	if path != ":memory:" && !strings.HasPrefix(path, "file::memory:") {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create sqlite dir %s: %w", dir, err)
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", path, err)
	}
	// Single open connection per handle serializes writes cleanly alongside SQLite busy_timeout.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		fmt.Sprintf("PRAGMA busy_timeout = %d;", busyTimeout.Milliseconds()),
		"PRAGMA foreign_keys = ON;",
		"PRAGMA synchronous = NORMAL;",
	}
	for _, stmt := range pragmas {
		if _, err := db.Exec(stmt); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply %q on %s: %w", stmt, path, err)
		}
	}
	if path != ":memory:" && !strings.HasPrefix(path, "file::memory:") {
		if err := switchToWAL(db); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("switch %s to WAL: %w", path, err)
		}
	}
	return db, nil
}

// switchToWAL waits for another opener of a new database itself: SQLite answers SQLITE_BUSY to this switch at
// once, without the wait busy_timeout gives every other statement.
func switchToWAL(db *sql.DB) error {
	deadline := time.Now().Add(busyTimeout)
	for {
		_, err := db.Exec("PRAGMA journal_mode = WAL;")
		var sqliteErr *sqlite.Error
		if err == nil || !errors.As(err, &sqliteErr) || sqliteErr.Code()&0xff != sqlite3.SQLITE_BUSY || time.Now().After(deadline) {
			return err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// OpenReadOnly opens an existing SQLite database strictly in read-only mode.
func OpenReadOnly(path string) (*sql.DB, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat readonly sqlite %s: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("open readonly sqlite %s: path is a directory", path)
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("abs readonly sqlite %s: %w", path, err)
	}
	u := sqliteFileURI(absPath, "mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(ON)")
	db, err := sql.Open("sqlite", u)
	if err != nil {
		return nil, fmt.Errorf("open readonly sqlite %s: %w", path, err)
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		// Fallback with immutable=1 when the directory holding a read-only WAL DB cannot create -shm,
		// strictly when no active non-empty -wal file sits beside the database.
		walInfo, walErr := os.Stat(absPath + "-wal")
		if walErr != nil || walInfo.Size() == 0 {
			immURI := sqliteFileURI(absPath, "mode=ro&immutable=1&_pragma=query_only(ON)")
			if immDB, immErr := sql.Open("sqlite", immURI); immErr == nil {
				immDB.SetMaxOpenConns(1)
				if immDB.Ping() == nil {
					return immDB, nil
				}
				_ = immDB.Close()
			}
		}
		return nil, fmt.Errorf("ping readonly sqlite %s: %w", path, err)
	}
	return db, nil
}

func sqliteFileURI(absPath, rawQuery string) string {
	slashed := filepath.ToSlash(absPath)
	if strings.HasPrefix(slashed, "//") {
		rest := strings.TrimPrefix(slashed, "//")
		host, p, _ := strings.Cut(rest, "/")
		return (&url.URL{
			Scheme:   "file",
			Host:     host,
			Path:     "/" + p,
			RawQuery: rawQuery,
		}).String()
	}
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	return (&url.URL{
		Scheme:   "file",
		Path:     slashed,
		RawQuery: rawQuery,
	}).String()
}

// CanonicalEntryHash computes the LF-normalized SHA-256 integrity digest for a memory entry.
func CanonicalEntryHash(title, summary, body string) string {
	normTitle := strings.ReplaceAll(title, "\r\n", "\n")
	normSummary := strings.ReplaceAll(summary, "\r\n", "\n")
	normBody := strings.ReplaceAll(body, "\r\n", "\n")
	sum := sha256.Sum256([]byte(normTitle + "\x00" + normSummary + "\x00" + normBody))
	return hex.EncodeToString(sum[:])
}

func nowUTC() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func parseTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("id-%d", time.Now().UTC().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

type sqlQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func resolvePrefixID(ctx context.Context, q sqlQuerier, table, idOrPrefix string, extraWhere ...string) (string, error) {
	needle := strings.TrimSpace(idOrPrefix)
	if needle == "" {
		return "", fmt.Errorf("%w: empty id", ErrNotFound)
	}

	cond := ""
	for _, w := range extraWhere {
		if strings.TrimSpace(w) != "" {
			cond += " AND (" + w + ")"
		}
	}

	var exact string
	err := q.QueryRowContext(ctx, fmt.Sprintf("SELECT id FROM %s WHERE id = ?%s LIMIT 1;", table, cond), needle).Scan(&exact)
	if err == nil {
		return exact, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}

	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(needle)
	rows, err := q.QueryContext(ctx, fmt.Sprintf(`SELECT id FROM %s WHERE id LIKE ? ESCAPE '\'%s ORDER BY id ASC LIMIT 5;`, table, cond), escaped+"%")
	if err != nil {
		return "", err
	}
	defer rows.Close()

	var matches []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return "", err
		}
		matches = append(matches, id)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if len(matches) == 0 {
		return "", fmt.Errorf("%w: %s", ErrNotFound, needle)
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("%w: %q matched (%s)", ErrAmbiguousPrefix, needle, strings.Join(matches, ", "))
	}
	return matches[0], nil
}

func recordMigration(db *sql.DB, version int, name string) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);`); err != nil {
		return fmt.Errorf("ensure schema_migrations: %w", err)
	}
	_, err := db.Exec(`INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?);`, version, name, nowUTC())
	return err
}

// addMissingColumns adds each named column (name -> its ALTER TABLE column
// definition) to table when table_info does not list it, so a migration is safe
// to run on every open and on a database that already has the column. Sessions
// that start together may all see a column missing, so it is added under the
// write lock, after a second look.
func addMissingColumns(db *sql.DB, table string, defs []columnDef) error {
	ctx := context.Background()
	missing, err := missingColumns(ctx, db, table, defs)
	if err != nil || len(missing) == 0 {
		return err
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE;`); err != nil {
		return err
	}
	missing, err = missingColumns(ctx, conn, table, defs)
	for i := 0; err == nil && i < len(missing); i++ {
		_, err = conn.ExecContext(ctx, `ALTER TABLE `+table+` ADD COLUMN `+missing[i].name+` `+missing[i].def+`;`)
	}
	if err == nil {
		_, err = conn.ExecContext(ctx, `COMMIT;`)
	}
	if err != nil {
		_, _ = conn.ExecContext(ctx, `ROLLBACK;`)
	}
	return err
}

func missingColumns(ctx context.Context, q sqlQuerier, table string, defs []columnDef) ([]columnDef, error) {
	rows, err := q.QueryContext(ctx, `PRAGMA table_info(`+table+`);`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	have := make(map[string]bool)
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		have[strings.ToLower(strings.TrimSpace(name))] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var missing []columnDef
	for _, d := range defs {
		if !have[d.name] {
			missing = append(missing, d)
		}
	}
	return missing, nil
}

type columnDef struct{ name, def string }

// refusalColumns are the terminal "refused" state of a row the Cockpit will not
// take: when it was refused, the HTTP status (0 when the kit itself would not
// send it, a contract limit) and a short reason.
var refusalColumns = []columnDef{
	{"refused_at", "TEXT"},
	{"refused_status", "INTEGER NOT NULL DEFAULT 0"},
	{"refused_reason", "TEXT NOT NULL DEFAULT ''"},
}

// DeliverySummary is what the local queues toward the Cockpit hold, read
// without writing either database.
type DeliverySummary struct {
	// Refused counts rows in the terminal refused state; RefusedRecent those
	// refused at or after the window start given to ReadDeliverySummary.
	RefusedMessages, RefusedMemory             int
	RefusedMessagesRecent, RefusedMemoryRecent int
	// Pending counts rows still waiting to be delivered (not synced, not refused)
	// and the creation time of the oldest.
	PendingMessages, PendingMemory int
	OldestMessage, OldestMemory    time.Time
	// Sample is up to three short "<kind> <id>: reason" lines per queue, newest
	// refusal first.
	Sample []string
}

// ReadDeliverySummary reads messages.db and memory.db read-only: a missing file
// counts as empty, and a database that predates the refused state counts its
// unsynced rows as waiting without migrating it. recentSince is
// the start of the window RefusedRecent counts.
func ReadDeliverySummary(messagesPath, memoryPath string, recentSince time.Time) DeliverySummary {
	var out DeliverySummary
	since := recentSince.UTC().Format(time.RFC3339)
	read := func(path, table, extra, label string, refused, recent, pending *int, oldest *time.Time) {
		db, err := OpenReadOnly(path)
		if err != nil {
			return
		}
		defer db.Close()
		// A store that predates the refused state (not yet migrated; this reader never
		// migrates) has no refused rows, and every unsynced row is waiting.
		waiting := `synced_at IS NULL`
		if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table + ` WHERE refused_at IS NOT NULL AND synced_at IS NULL` + extra).Scan(refused); err == nil {
			waiting = `refused_at IS NULL AND synced_at IS NULL`
			_ = db.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE refused_at IS NOT NULL AND synced_at IS NULL AND refused_at >= ?`+extra, since).Scan(recent)
		}
		var oldestRaw string
		if err := db.QueryRow(`SELECT COUNT(*), COALESCE(MIN(created_at),'') FROM `+table+` WHERE `+waiting+extra).Scan(pending, &oldestRaw); err == nil {
			if t, perr := time.Parse(time.RFC3339, oldestRaw); perr == nil {
				*oldest = t
			}
		}
		if waiting == `synced_at IS NULL` {
			return
		}
		rows, err := db.Query(`SELECT id, refused_reason FROM ` + table + ` WHERE refused_at IS NOT NULL AND synced_at IS NULL` + extra + ` ORDER BY refused_at DESC, id LIMIT 3`)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var id, reason string
			if rows.Scan(&id, &reason) == nil {
				out.Sample = append(out.Sample, fmt.Sprintf("%s %.8s: %s", label, id, reason))
			}
		}
	}
	read(messagesPath, "messages", "", "message", &out.RefusedMessages, &out.RefusedMessagesRecent, &out.PendingMessages, &out.OldestMessage)
	read(memoryPath, "entries", " AND deleted_at IS NULL", "entry", &out.RefusedMemory, &out.RefusedMemoryRecent, &out.PendingMemory, &out.OldestMemory)
	return out
}
