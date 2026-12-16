package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode"
)

const memorySchemaDDL = `
CREATE TABLE IF NOT EXISTS entries (
	id             TEXT PRIMARY KEY,
	project        TEXT NOT NULL DEFAULT '',
	scope          TEXT NOT NULL DEFAULT 'project',
	runtime        TEXT NOT NULL DEFAULT 'unknown',
	origin_machine TEXT NOT NULL DEFAULT '',
	kind           TEXT NOT NULL DEFAULT 'note',
	title          TEXT NOT NULL,
	summary        TEXT NOT NULL DEFAULT '',
	body           TEXT NOT NULL DEFAULT '',
	tags_json      TEXT NOT NULL DEFAULT '[]',
	thread_id      TEXT,
	score          REAL NOT NULL DEFAULT 1.0,
	content_hash   TEXT NOT NULL,
	promoted_to    TEXT,
	promoted_at    TEXT,
	synced_at      TEXT,
	created_at     TEXT NOT NULL,
	updated_at     TEXT NOT NULL,
	deleted_at     TEXT
);

CREATE INDEX IF NOT EXISTS idx_entries_project  ON entries(project, created_at);
CREATE INDEX IF NOT EXISTS idx_entries_thread   ON entries(thread_id);
CREATE INDEX IF NOT EXISTS idx_entries_scope    ON entries(scope, kind);
CREATE INDEX IF NOT EXISTS idx_entries_unsynced ON entries(created_at) WHERE synced_at IS NULL AND deleted_at IS NULL;

CREATE VIRTUAL TABLE IF NOT EXISTS entries_fts USING fts5(
	entry_id UNINDEXED,
	title,
	summary,
	body,
	tags_text
);

CREATE TABLE IF NOT EXISTS threads (
	id         TEXT PRIMARY KEY,
	name       TEXT NOT NULL,
	project    TEXT NOT NULL DEFAULT '',
	scope      TEXT NOT NULL DEFAULT 'project',
	status     TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'closed')),
	summary    TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	closed_at  TEXT
);

CREATE INDEX IF NOT EXISTS idx_threads_status ON threads(status, updated_at);

CREATE TABLE IF NOT EXISTS checkpoints (
	id                TEXT PRIMARY KEY,
	project           TEXT NOT NULL,
	branch            TEXT NOT NULL DEFAULT '',
	summary           TEXT NOT NULL,
	body              TEXT NOT NULL DEFAULT '',
	next_actions_json TEXT NOT NULL DEFAULT '[]',
	thread_id         TEXT,
	origin_machine    TEXT NOT NULL DEFAULT '',
	created_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_checkpoints_proj_branch ON checkpoints(project, branch, created_at);
`

// Entry represents a curated memory entry in v2 memory.db.
type Entry struct {
	ID            string   `json:"id"`
	Project       string   `json:"project,omitempty"`
	Scope         string   `json:"scope"`
	Runtime       string   `json:"runtime"`
	OriginMachine string   `json:"origin_machine,omitempty"`
	Kind          string   `json:"kind"`
	Title         string   `json:"title"`
	Summary       string   `json:"summary,omitempty"`
	Body          string   `json:"body"`
	Tags          []string `json:"tags,omitempty"`
	ThreadID      string   `json:"thread_id,omitempty"`
	Score         float64  `json:"score"`
	ContentHash   string   `json:"content_hash"`
	PromotedTo    string   `json:"promoted_to,omitempty"`
	PromotedAt    string   `json:"promoted_at,omitempty"`
	SyncedAt      string   `json:"synced_at,omitempty"`
	CreatedAt     string   `json:"created_at"`
	UpdatedAt     string   `json:"updated_at"`
	DeletedAt     string   `json:"deleted_at,omitempty"`
	Tampered      bool     `json:"tampered,omitempty"`
}

// EntryIndex represents the cheap search index tier without body payloads.
type EntryIndex struct {
	ID             string   `json:"id"`
	Project        string   `json:"project,omitempty"`
	Scope          string   `json:"scope"`
	Runtime        string   `json:"runtime"`
	OriginMachine  string   `json:"origin_machine,omitempty"`
	Kind           string   `json:"kind"`
	Title          string   `json:"title"`
	Summary        string   `json:"summary,omitempty"`
	Tags           []string `json:"tags,omitempty"`
	ThreadID       string   `json:"thread_id,omitempty"`
	Score          float64  `json:"score"`
	EffectiveScore float64  `json:"effective_score"`
	PromotedTo     string   `json:"promoted_to,omitempty"`
	PromotedAt     string   `json:"promoted_at,omitempty"`
	CreatedAt      string   `json:"created_at"`
	Tampered       bool     `json:"tampered,omitempty"`
}

// SearchFilter narrows memory index search results.
type SearchFilter struct {
	Query    string
	Project  string
	Scope    string
	ThreadID string
	Tag      string
	Limit    int
}

// Thread represents a lightweight active/closed multi-session work arc.
type Thread struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Project   string `json:"project,omitempty"`
	Scope     string `json:"scope"`
	Status    string `json:"status"`
	Summary   string `json:"summary,omitempty"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
	ClosedAt  string `json:"closed_at,omitempty"`
}

// Checkpoint captures structured session continuity state for opskit context.
type Checkpoint struct {
	ID            string   `json:"id"`
	Project       string   `json:"project"`
	Branch        string   `json:"branch,omitempty"`
	Summary       string   `json:"summary"`
	Body          string   `json:"body,omitempty"`
	NextActions   []string `json:"next_actions,omitempty"`
	ThreadID      string   `json:"thread_id,omitempty"`
	OriginMachine string   `json:"origin_machine,omitempty"`
	CreatedAt     string   `json:"created_at"`
}

// MemoryStore provides thread-safe access to v2 memory.db.
type MemoryStore struct {
	db  *sql.DB
	now func() time.Time
}

// OpenMemoryStore opens and migrates memory.db at dbPath.
func OpenMemoryStore(dbPath string) (*MemoryStore, error) {
	db, err := OpenDB(dbPath)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(memorySchemaDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init memory schema %s: %w", dbPath, err)
	}
	if err := recordMigration(db, 1, "v2_initial_memory"); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := ensureMemoryPromotionColumns(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate memory promotion columns %s: %w", dbPath, err)
	}
	if err := recordMigration(db, 2, "v2_memory_promotion"); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := addMissingColumns(db, "entries", refusalColumns); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate memory refusal columns %s: %w", dbPath, err)
	}
	if err := recordMigration(db, 3, "v2_memory_refusal"); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &MemoryStore{
		db:  db,
		now: func() time.Time { return time.Now().UTC() },
	}, nil
}

// Close closes the underlying SQLite connection.
func (s *MemoryStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DB exposes the underlying *sql.DB handle for package-internal testing or diagnostics.
func (s *MemoryStore) DB() *sql.DB { return s.db }

// WriteEntry persists or updates a memory entry atomically alongside its FTS5 mirror.
func (s *MemoryStore) WriteEntry(ctx context.Context, e Entry) (Entry, error) {
	if strings.TrimSpace(e.Title) == "" {
		return Entry{}, fmt.Errorf("write memory: title is required")
	}
	if strings.TrimSpace(e.ID) == "" {
		e.ID = newUUID()
	}
	if strings.TrimSpace(e.Scope) == "" {
		e.Scope = "project"
	}
	if strings.TrimSpace(e.Runtime) == "" {
		e.Runtime = "unknown"
	}
	if strings.TrimSpace(e.Kind) == "" {
		e.Kind = "note"
	}
	if e.Score <= 0 {
		e.Score = 1.0
	}
	nowStr := s.now().UTC().Format(time.RFC3339)
	if strings.TrimSpace(e.CreatedAt) == "" {
		e.CreatedAt = nowStr
	}
	if strings.TrimSpace(e.UpdatedAt) == "" {
		e.UpdatedAt = nowStr
	}
	e.Tags = normalizeTags(e.Tags)
	tagsJSONBytes, err := json.Marshal(e.Tags)
	if err != nil {
		return Entry{}, fmt.Errorf("marshal tags: %w", err)
	}
	e.ContentHash = CanonicalEntryHash(e.Title, e.Summary, e.Body)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Entry{}, err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO entries (
			id, project, scope, runtime, origin_machine, kind, title, summary, body,
			tags_json, thread_id, score, content_hash, promoted_to, promoted_at, synced_at, created_at, updated_at, deleted_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			project        = excluded.project,
			scope          = excluded.scope,
			runtime        = excluded.runtime,
			origin_machine = excluded.origin_machine,
			kind           = excluded.kind,
			title          = excluded.title,
			summary        = excluded.summary,
			body           = excluded.body,
			tags_json      = excluded.tags_json,
			thread_id      = excluded.thread_id,
			score          = excluded.score,
			content_hash   = excluded.content_hash,
			promoted_to    = COALESCE(excluded.promoted_to, entries.promoted_to),
			promoted_at    = COALESCE(excluded.promoted_at, entries.promoted_at),
			synced_at      = excluded.synced_at,
			refused_at     = NULL,
			refused_status = 0,
			refused_reason = '',
			updated_at     = excluded.updated_at,
			deleted_at     = excluded.deleted_at;`,
		e.ID, e.Project, e.Scope, e.Runtime, e.OriginMachine, e.Kind, e.Title, e.Summary, e.Body,
		string(tagsJSONBytes), nullIfEmpty(e.ThreadID), e.Score, e.ContentHash,
		nullIfEmpty(e.PromotedTo), nullIfEmpty(e.PromotedAt),
		nullIfEmpty(e.SyncedAt), e.CreatedAt, e.UpdatedAt, nullIfEmpty(e.DeletedAt),
	)
	if err != nil {
		return Entry{}, fmt.Errorf("upsert entry: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM entries_fts WHERE entry_id = ?;`, e.ID); err != nil {
		return Entry{}, fmt.Errorf("clear fts row: %w", err)
	}
	if e.DeletedAt == "" {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO entries_fts (entry_id, title, summary, body, tags_text) VALUES (?, ?, ?, ?, ?);`,
			e.ID, e.Title, e.Summary, e.Body, strings.Join(e.Tags, " "),
		); err != nil {
			return Entry{}, fmt.Errorf("insert fts row: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return Entry{}, err
	}
	return e, nil
}

// Search performs cheap index-tier search using FTS5 (when query has indexable tokens)
// and computes recency-decayed EffectiveScore strictly in Go.
func (s *MemoryStore) Search(ctx context.Context, filter SearchFilter) ([]EntryIndex, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 10
	}
	if limit > 100 {
		limit = 100
	}

	where := []string{"e.deleted_at IS NULL"}
	var args []any

	ftsQuery := sanitizeFTSQuery(filter.Query)
	useFTS := ftsQuery != ""

	var joinSQL string
	if useFTS {
		joinSQL = "JOIN entries_fts f ON f.entry_id = e.id"
		where = append(where, "entries_fts MATCH ?")
		args = append(args, ftsQuery)
	} else if raw := strings.TrimSpace(filter.Query); raw != "" {
		escaped := escapeLike(raw)
		where = append(where, `(e.title LIKE ? ESCAPE '\' OR e.summary LIKE ? ESCAPE '\' OR e.body LIKE ? ESCAPE '\')`)
		pat := "%" + escaped + "%"
		args = append(args, pat, pat, pat)
	}

	if p := strings.TrimSpace(filter.Project); p != "" {
		where = append(where, "e.project = ?")
		args = append(args, p)
	}
	if sc := strings.TrimSpace(filter.Scope); sc != "" {
		where = append(where, "e.scope = ?")
		args = append(args, sc)
	}
	if tid := strings.TrimSpace(filter.ThreadID); tid != "" {
		where = append(where, "e.thread_id = ?")
		args = append(args, tid)
	}
	if tag := strings.TrimSpace(filter.Tag); tag != "" {
		where = append(where, `e.tags_json LIKE ? ESCAPE '\'`)
		args = append(args, `%"`+escapeLike(tag)+`"%`)
	}

	// Fetch candidate set (bounded generously) so Go decay + FTS rank combine deterministically.
	candidateLimit := limit * 5
	if candidateLimit < 100 {
		candidateLimit = 100
	}
	args = append(args, candidateLimit)

	// e.id is the final tie-break: when more rows tie than the candidate cutoff
	// holds, which ones the LIMIT drops must not depend on the scan order, or the
	// final (score, created_at, id) order in Go ranks a different candidate set.
	orderSQL := "e.created_at DESC, e.id"
	scoreCol := "0.0"
	if useFTS {
		orderSQL = "bm25(entries_fts), e.created_at DESC, e.id"
		scoreCol = "bm25(entries_fts)"
	}

	querySQL := fmt.Sprintf(`
		SELECT e.id, e.project, e.scope, e.runtime, e.origin_machine, e.kind,
		       e.title, e.summary, e.body, e.tags_json, COALESCE(e.thread_id,''),
		       e.score, e.content_hash, COALESCE(e.promoted_to,''), COALESCE(e.promoted_at,''), e.created_at, %s
		FROM entries e
		%s
		WHERE %s
		ORDER BY %s
		LIMIT ?;`, scoreCol, joinSQL, strings.Join(where, " AND "), orderSQL)

	rows, err := s.db.QueryContext(ctx, querySQL, args...)
	if err != nil {
		return nil, fmt.Errorf("search memory: %w", err)
	}
	defer rows.Close()

	now := s.now().UTC()
	type scoredHit struct {
		idx      EntryIndex
		bm25Neg  float64 // higher = stronger lexical match (-bm25)
		combined float64
	}
	var hits []scoredHit
	minBM25, maxBM25 := math.Inf(1), math.Inf(-1)
	for rows.Next() {
		idx, rawBM25, err := scanEntryIndexRowWithBM25(rows, now)
		if err != nil {
			return nil, err
		}
		neg := -rawBM25
		if useFTS {
			if neg < minBM25 {
				minBM25 = neg
			}
			if neg > maxBM25 {
				maxBM25 = neg
			}
		}
		hits = append(hits, scoredHit{idx: idx, bm25Neg: neg})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	span := maxBM25 - minBM25
	for i := range hits {
		if useFTS && span > 1e-9 {
			norm := (hits[i].bm25Neg - minBM25) / span
			hits[i].combined = hits[i].idx.EffectiveScore * (0.7 + 0.3*norm)
		} else {
			hits[i].combined = hits[i].idx.EffectiveScore
		}
	}

	sort.SliceStable(hits, func(i, j int) bool {
		if math.Abs(hits[i].combined-hits[j].combined) > 1e-12 {
			return hits[i].combined > hits[j].combined
		}
		if hits[i].idx.CreatedAt != hits[j].idx.CreatedAt {
			return hits[i].idx.CreatedAt > hits[j].idx.CreatedAt
		}
		return hits[i].idx.ID < hits[j].idx.ID
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	results := make([]EntryIndex, len(hits))
	for i, h := range hits {
		results[i] = h.idx
	}
	return results, nil
}

// GetEntry hydrates one non-deleted entry by exact ID or unique prefix, flagging hash tamper.
func (s *MemoryStore) GetEntry(ctx context.Context, idOrPrefix string) (Entry, error) {
	resolved, err := resolvePrefixID(ctx, s.db, "entries", idOrPrefix, "deleted_at IS NULL")
	if err != nil {
		return Entry{}, err
	}

	var (
		e          Entry
		tagsJSON   string
		threadID   sql.NullString
		promotedTo sql.NullString
		promotedAt sql.NullString
		syncedAt   sql.NullString
		delAt      sql.NullString
	)
	err = s.db.QueryRowContext(ctx, `
		SELECT id, project, scope, runtime, origin_machine, kind, title, summary, body,
		       tags_json, thread_id, score, content_hash, promoted_to, promoted_at, synced_at, created_at, updated_at, deleted_at
		FROM entries
		WHERE id = ? AND deleted_at IS NULL;`, resolved).Scan(
		&e.ID, &e.Project, &e.Scope, &e.Runtime, &e.OriginMachine, &e.Kind,
		&e.Title, &e.Summary, &e.Body, &tagsJSON, &threadID, &e.Score, &e.ContentHash,
		&promotedTo, &promotedAt, &syncedAt, &e.CreatedAt, &e.UpdatedAt, &delAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Entry{}, fmt.Errorf("%w: %s", ErrNotFound, idOrPrefix)
	}
	if err != nil {
		return Entry{}, err
	}
	e.ThreadID = threadID.String
	e.PromotedTo = promotedTo.String
	e.PromotedAt = promotedAt.String
	e.SyncedAt = syncedAt.String
	e.DeletedAt = delAt.String
	e.Tags = decodeTagsJSON(tagsJSON)
	if e.ContentHash != "" && e.ContentHash != CanonicalEntryHash(e.Title, e.Summary, e.Body) {
		e.Tampered = true
	}
	return e, nil
}

// PromoteEntry records the target canonical doc that absorbed a curated memory entry
// without modifying title, summary, body, or content_hash.
func (s *MemoryStore) PromoteEntry(ctx context.Context, idOrPrefix, targetDoc string) (Entry, error) {
	target := strings.TrimSpace(targetDoc)
	if target == "" {
		return Entry{}, fmt.Errorf("promote memory: target_doc is required")
	}
	if strings.ContainsAny(target, "\x00\r\n") {
		return Entry{}, fmt.Errorf("promote memory: target_doc contains invalid control characters")
	}
	resolved, err := resolvePrefixID(ctx, s.db, "entries", idOrPrefix, "deleted_at IS NULL")
	if err != nil {
		return Entry{}, err
	}
	nowStr := s.now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx,
		`UPDATE entries SET promoted_to = ?, promoted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL;`,
		target, nowStr, nowStr, resolved,
	)
	if err != nil {
		return Entry{}, fmt.Errorf("promote memory: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Entry{}, fmt.Errorf("%w: %s", ErrNotFound, idOrPrefix)
	}
	return s.GetEntry(ctx, resolved)
}

// Summary returns top-N non-deleted entries ranked by Go-computed effective_score.
func (s *MemoryStore) Summary(ctx context.Context, project string, topN int) ([]EntryIndex, error) {
	if topN <= 0 {
		topN = 10
	}
	return s.Search(ctx, SearchFilter{
		Project: project,
		Limit:   topN,
	})
}

// UnsyncedEntries returns curated entries not yet pushed to Cockpit.
func (s *MemoryStore) UnsyncedEntries(ctx context.Context, limit int) ([]Entry, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, project, scope, runtime, origin_machine, kind, title, summary, body,
		       tags_json, COALESCE(thread_id,''), score, content_hash, COALESCE(promoted_to,''), COALESCE(promoted_at,''), created_at, updated_at
		FROM entries
		WHERE synced_at IS NULL AND deleted_at IS NULL AND refused_at IS NULL
		ORDER BY created_at ASC
		LIMIT ?;`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Entry
	for rows.Next() {
		var e Entry
		var tagsJSON string
		if err := rows.Scan(
			&e.ID, &e.Project, &e.Scope, &e.Runtime, &e.OriginMachine, &e.Kind,
			&e.Title, &e.Summary, &e.Body, &tagsJSON, &e.ThreadID, &e.Score, &e.ContentHash,
			&e.PromotedTo, &e.PromotedAt, &e.CreatedAt, &e.UpdatedAt,
		); err != nil {
			return nil, err
		}
		e.Tags = decodeTagsJSON(tagsJSON)
		out = append(out, e)
	}
	return out, rows.Err()
}

// MarkEntrySynced stamps synced_at after a confirmed Cockpit upload.
func (s *MemoryStore) MarkEntrySynced(ctx context.Context, id, syncedAt string) error {
	if strings.TrimSpace(syncedAt) == "" {
		syncedAt = s.now().UTC().Format(time.RFC3339)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE entries SET synced_at = ? WHERE id = ?;`, syncedAt, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	return nil
}

// MarkEntryRefused moves an unsynced entry to its terminal "refused" state: the
// Cockpit refused it for good (status is the HTTP status), or the kit will not
// send it because it is over a contract limit (status 0). It leaves the unsynced
// queue, is never deleted, and is listed by RefusedEntries. Writing the entry
// again clears the state, so a corrected entry is pushed afresh.
func (s *MemoryStore) MarkEntryRefused(ctx context.Context, id string, status int, reason string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE entries SET refused_at = ?, refused_status = ?, refused_reason = ? WHERE id = ? AND synced_at IS NULL;`,
		s.now().UTC().Format(time.RFC3339), status, reason, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	return nil
}

// RequeueEntry returns a refused entry to the push queue; ErrNotFound when no
// refused, unsynced entry has this exact id.
func (s *MemoryStore) RequeueEntry(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE entries SET refused_at = NULL, refused_status = 0, refused_reason = '' WHERE id = ? AND refused_at IS NOT NULL AND synced_at IS NULL AND deleted_at IS NULL;`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	return nil
}

// RequeueRefusedEntries requeues every refused entry and returns how many.
func (s *MemoryStore) RequeueRefusedEntries(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE entries SET refused_at = NULL, refused_status = 0, refused_reason = '' WHERE refused_at IS NOT NULL AND synced_at IS NULL AND deleted_at IS NULL;`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RefusedEntry is one entry in the terminal "refused" state.
type RefusedEntry struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	Reason    string `json:"reason"`
	RefusedAt string `json:"refused_at"`
}

// RefusedEntries lists entries in the refused state, newest refusal first, and
// the total count (limit caps the list, not the count).
func (s *MemoryStore) RefusedEntries(ctx context.Context, limit int) ([]RefusedEntry, int, error) {
	if limit <= 0 {
		limit = 50
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM entries WHERE refused_at IS NOT NULL AND synced_at IS NULL AND deleted_at IS NULL;`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, kind, title, refused_status, refused_reason, refused_at
		FROM entries
		WHERE refused_at IS NOT NULL AND synced_at IS NULL AND deleted_at IS NULL
		ORDER BY refused_at DESC, id ASC
		LIMIT ?;`, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []RefusedEntry
	for rows.Next() {
		var r RefusedEntry
		if err := rows.Scan(&r.ID, &r.Kind, &r.Title, &r.Status, &r.Reason, &r.RefusedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// PendingEntry is one memory entry waiting to be sent to the Cockpit.
type PendingEntry struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Title     string `json:"title"`
	CreatedAt string `json:"created_at"`
}

// PendingEntries lists entries waiting to be sent (not synced, not refused, not
// deleted), oldest first, and the total count (limit caps the list, not the
// count). It is the same predicate UnsyncedEntries delivers from.
func (s *MemoryStore) PendingEntries(ctx context.Context, limit int) ([]PendingEntry, int, error) {
	if limit <= 0 {
		limit = 50
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM entries WHERE synced_at IS NULL AND deleted_at IS NULL AND refused_at IS NULL;`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, kind, title, created_at
		FROM entries
		WHERE synced_at IS NULL AND deleted_at IS NULL AND refused_at IS NULL
		ORDER BY created_at ASC, id ASC
		LIMIT ?;`, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []PendingEntry
	for rows.Next() {
		var r PendingEntry
		if err := rows.Scan(&r.ID, &r.Kind, &r.Title, &r.CreatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// StartThread creates a new active work-arc thread.
func (s *MemoryStore) StartThread(ctx context.Context, th Thread) (Thread, error) {
	if strings.TrimSpace(th.Name) == "" {
		return Thread{}, fmt.Errorf("start thread: name is required")
	}
	if strings.TrimSpace(th.ID) == "" {
		th.ID = newUUID()
	}
	if strings.TrimSpace(th.Scope) == "" {
		th.Scope = "project"
	}
	if strings.TrimSpace(th.Status) == "" {
		th.Status = "active"
	}
	nowStr := s.now().UTC().Format(time.RFC3339)
	if strings.TrimSpace(th.CreatedAt) == "" {
		th.CreatedAt = nowStr
	}
	if strings.TrimSpace(th.UpdatedAt) == "" {
		th.UpdatedAt = nowStr
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO threads (id, name, project, scope, status, summary, created_at, updated_at, closed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name       = excluded.name,
			project    = excluded.project,
			scope      = excluded.scope,
			status     = excluded.status,
			summary    = excluded.summary,
			updated_at = excluded.updated_at,
			closed_at  = excluded.closed_at;`,
		th.ID, th.Name, th.Project, th.Scope, th.Status, th.Summary, th.CreatedAt, th.UpdatedAt, nullIfEmpty(th.ClosedAt),
	)
	if err != nil {
		return Thread{}, fmt.Errorf("upsert thread: %w", err)
	}
	return th, nil
}

// CloseThread marks a thread closed and records closed_at.
func (s *MemoryStore) CloseThread(ctx context.Context, idOrPrefix string) (Thread, error) {
	resolved, err := resolvePrefixID(ctx, s.db, "threads", idOrPrefix)
	if err != nil {
		return Thread{}, err
	}
	nowStr := s.now().UTC().Format(time.RFC3339)
	if _, err := s.db.ExecContext(ctx, `
		UPDATE threads SET status = 'closed', closed_at = ?, updated_at = ? WHERE id = ?;`,
		nowStr, nowStr, resolved,
	); err != nil {
		return Thread{}, err
	}
	return s.GetThread(ctx, resolved)
}

// ReopenThread marks a thread active again and clears closed_at.
func (s *MemoryStore) ReopenThread(ctx context.Context, idOrPrefix string) (Thread, error) {
	resolved, err := resolvePrefixID(ctx, s.db, "threads", idOrPrefix)
	if err != nil {
		return Thread{}, err
	}
	nowStr := s.now().UTC().Format(time.RFC3339)
	if _, err := s.db.ExecContext(ctx, `
		UPDATE threads SET status = 'active', closed_at = NULL, updated_at = ? WHERE id = ?;`,
		nowStr, resolved,
	); err != nil {
		return Thread{}, err
	}
	return s.GetThread(ctx, resolved)
}

// GetThread resolves a thread by exact ID or unique prefix.
func (s *MemoryStore) GetThread(ctx context.Context, idOrPrefix string) (Thread, error) {
	resolved, err := resolvePrefixID(ctx, s.db, "threads", idOrPrefix)
	if err != nil {
		return Thread{}, err
	}
	var th Thread
	var closedAt sql.NullString
	err = s.db.QueryRowContext(ctx, `
		SELECT id, name, project, scope, status, summary, created_at, updated_at, closed_at
		FROM threads WHERE id = ?;`, resolved,
	).Scan(&th.ID, &th.Name, &th.Project, &th.Scope, &th.Status, &th.Summary, &th.CreatedAt, &th.UpdatedAt, &closedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Thread{}, fmt.Errorf("%w: %s", ErrNotFound, idOrPrefix)
	}
	if err != nil {
		return Thread{}, err
	}
	th.ClosedAt = closedAt.String
	return th, nil
}

// ListThreads lists threads optionally filtered by status ("active"|"closed"|"all") and project.
func (s *MemoryStore) ListThreads(ctx context.Context, status, project string, limit int) ([]Thread, error) {
	if limit <= 0 {
		limit = 50
	}
	where := []string{"1=1"}
	var args []any
	switch strings.TrimSpace(status) {
	case "", "active":
		where = append(where, "status = 'active'")
	case "closed":
		where = append(where, "status = 'closed'")
	case "all":
	default:
		return nil, fmt.Errorf("list threads: unsupported status %q", status)
	}
	if p := strings.TrimSpace(project); p != "" {
		where = append(where, "(project = ? OR project = '')")
		args = append(args, p)
	}
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT id, name, project, scope, status, summary, created_at, updated_at, COALESCE(closed_at,'')
		FROM threads
		WHERE %s
		ORDER BY updated_at DESC
		LIMIT ?;`, strings.Join(where, " AND ")), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Thread
	for rows.Next() {
		var th Thread
		if err := rows.Scan(&th.ID, &th.Name, &th.Project, &th.Scope, &th.Status, &th.Summary, &th.CreatedAt, &th.UpdatedAt, &th.ClosedAt); err != nil {
			return nil, err
		}
		out = append(out, th)
	}
	return out, rows.Err()
}

// SaveCheckpoint records a session checkpoint for deterministic context hydration.
func (s *MemoryStore) SaveCheckpoint(ctx context.Context, cp Checkpoint) (Checkpoint, error) {
	if strings.TrimSpace(cp.Project) == "" || strings.TrimSpace(cp.Summary) == "" {
		return Checkpoint{}, fmt.Errorf("save checkpoint: project and summary are required")
	}
	if strings.TrimSpace(cp.ID) == "" {
		cp.ID = newUUID()
	}
	if strings.TrimSpace(cp.CreatedAt) == "" {
		cp.CreatedAt = s.now().UTC().Format(time.RFC3339)
	}
	nextBytes, err := json.Marshal(cp.NextActions)
	if err != nil {
		return Checkpoint{}, err
	}
	if cp.NextActions == nil {
		nextBytes = []byte("[]")
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO checkpoints (id, project, branch, summary, body, next_actions_json, thread_id, origin_machine, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			branch            = excluded.branch,
			summary           = excluded.summary,
			body              = excluded.body,
			next_actions_json = excluded.next_actions_json,
			thread_id         = excluded.thread_id,
			origin_machine    = excluded.origin_machine;`,
		cp.ID, cp.Project, cp.Branch, cp.Summary, cp.Body, string(nextBytes),
		nullIfEmpty(cp.ThreadID), cp.OriginMachine, cp.CreatedAt,
	)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("save checkpoint: %w", err)
	}
	return cp, nil
}

// LatestCheckpoint returns the newest checkpoint for project (preferring exact branch if present).
func (s *MemoryStore) LatestCheckpoint(ctx context.Context, project, branch string) (*Checkpoint, error) {
	if strings.TrimSpace(project) == "" {
		return nil, nil
	}
	var row *sql.Row
	if strings.TrimSpace(branch) != "" {
		row = s.db.QueryRowContext(ctx, `
			SELECT id, project, branch, summary, body, next_actions_json, COALESCE(thread_id,''), origin_machine, created_at
			FROM checkpoints
			WHERE project = ?
			ORDER BY (branch = ?) DESC, created_at DESC
			LIMIT 1;`, project, branch)
	} else {
		row = s.db.QueryRowContext(ctx, `
			SELECT id, project, branch, summary, body, next_actions_json, COALESCE(thread_id,''), origin_machine, created_at
			FROM checkpoints
			WHERE project = ?
			ORDER BY created_at DESC
			LIMIT 1;`, project)
	}
	var cp Checkpoint
	var nextJSON string
	err := row.Scan(&cp.ID, &cp.Project, &cp.Branch, &cp.Summary, &cp.Body, &nextJSON, &cp.ThreadID, &cp.OriginMachine, &cp.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	cp.NextActions = decodeTagsJSON(nextJSON)
	return &cp, nil
}

func scanEntryIndexRowWithBM25(rows *sql.Rows, now time.Time) (EntryIndex, float64, error) {
	var (
		idx      EntryIndex
		body     string
		tagsJSON string
		hash     string
		bm25Val  float64
	)
	if err := rows.Scan(
		&idx.ID, &idx.Project, &idx.Scope, &idx.Runtime, &idx.OriginMachine, &idx.Kind,
		&idx.Title, &idx.Summary, &body, &tagsJSON, &idx.ThreadID, &idx.Score, &hash, &idx.PromotedTo, &idx.PromotedAt, &idx.CreatedAt, &bm25Val,
	); err != nil {
		return EntryIndex{}, 0, err
	}
	idx.Tags = decodeTagsJSON(tagsJSON)
	if hash != "" && hash != CanonicalEntryHash(idx.Title, idx.Summary, body) {
		idx.Tampered = true
	}
	idx.EffectiveScore = computeEffectiveScore(idx.Score, idx.CreatedAt, now)
	return idx, bm25Val, nil
}

func computeEffectiveScore(base float64, createdAt string, now time.Time) float64 {
	if base <= 0 {
		base = 1.0
	}
	ts, ok := parseTimestamp(createdAt)
	if !ok {
		return base
	}
	ageDays := now.Sub(ts).Hours() / 24.0
	if ageDays < 0 {
		ageDays = 0
	}
	return base * (1.0 / (1.0 + ageDays/30.0))
}

func sanitizeFTSQuery(raw string) string {
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tok := cur.String()
			cur.Reset()
			switch tok {
			case "AND", "OR", "NOT", "NEAR":
				return
			}
			tokens = append(tokens, `"`+tok+`"`)
		}
	}
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return strings.Join(tokens, " ")
}

func normalizeTags(tags []string) []string {
	if len(tags) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(tags))
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		c := strings.TrimSpace(t)
		if c == "" {
			continue
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func decodeTagsJSON(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func nullIfEmpty(s string) sql.NullString {
	if strings.TrimSpace(s) == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

func ensureMemoryPromotionColumns(db *sql.DB) error {
	return addMissingColumns(db, "entries", []columnDef{{"promoted_to", "TEXT"}, {"promoted_at", "TEXT"}})
}
