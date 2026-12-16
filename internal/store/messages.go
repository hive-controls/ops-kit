package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// DefaultLeaseSeconds is the report-only claim lease duration when omitted.
	DefaultLeaseSeconds = 900
	// PoisonAttemptThreshold flags messages repeatedly released back to unread.
	PoisonAttemptThreshold = 3
	presenceReapSeconds    = 900
)

const messagesSchemaDDL = `
CREATE TABLE IF NOT EXISTS messages (
	id           TEXT PRIMARY KEY,
	from_project TEXT NOT NULL DEFAULT '',
	to_project   TEXT NOT NULL,
	from_session TEXT NOT NULL DEFAULT '',
	machine_id   TEXT NOT NULL DEFAULT '',
	kind         TEXT NOT NULL DEFAULT 'note',
	subject      TEXT NOT NULL,
	body         TEXT NOT NULL DEFAULT '',
	created_at   TEXT NOT NULL,
	read_at      TEXT,
	synced_at    TEXT,
	status       TEXT NOT NULL DEFAULT 'unread' CHECK (status IN ('unread', 'in_progress', 'done', 'failed')),
	to_agent     TEXT NOT NULL DEFAULT '',
	from_agent   TEXT NOT NULL DEFAULT '',
	claimed_by   TEXT NOT NULL DEFAULT '',
	claimed_at   TEXT,
	lease_until  TEXT,
	completed_at TEXT,
	attempts     INTEGER NOT NULL DEFAULT 0,
	last_error   TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_messages_open ON messages(to_project, status, created_at);
CREATE INDEX IF NOT EXISTS idx_messages_sync ON messages(synced_at, created_at);

CREATE TABLE IF NOT EXISTS presence (
	session_id TEXT PRIMARY KEY,
	project    TEXT NOT NULL DEFAULT '',
	cwd        TEXT NOT NULL DEFAULT '',
	git_branch TEXT NOT NULL DEFAULT '',
	machine_id TEXT NOT NULL DEFAULT '',
	runtime    TEXT NOT NULL DEFAULT '',
	agent_name TEXT NOT NULL DEFAULT '',
	started_at TEXT NOT NULL,
	last_seen  TEXT NOT NULL
);
`

// Message represents one Bus v2 coordination envelope in messages.db.
type Message struct {
	ID          string `json:"id"`
	FromProject string `json:"from_project,omitempty"`
	ToProject   string `json:"to_project"`
	FromSession string `json:"from_session,omitempty"`
	MachineID   string `json:"machine_id,omitempty"`
	Kind        string `json:"kind"`
	Subject     string `json:"subject"`
	Body        string `json:"body,omitempty"`
	CreatedAt   string `json:"created_at"`
	ReadAt      string `json:"read_at,omitempty"`
	SyncedAt    string `json:"synced_at,omitempty"`
	Status      string `json:"status"`
	ToAgent     string `json:"to_agent,omitempty"`
	FromAgent   string `json:"from_agent,omitempty"`
	ClaimedBy   string `json:"claimed_by,omitempty"`
	ClaimedAt   string `json:"claimed_at,omitempty"`
	LeaseUntil  string `json:"lease_until,omitempty"`
	CompletedAt string `json:"completed_at,omitempty"`
	Attempts    int    `json:"attempts"`
	LastError   string `json:"last_error,omitempty"`
	StaleLease  bool   `json:"stale_lease,omitempty"`
	Poison      bool   `json:"poison,omitempty"`
}

// MessageHeader omits the body payload for check_messages / context summaries.
type MessageHeader struct {
	ID          string `json:"id"`
	FromProject string `json:"from_project,omitempty"`
	ToProject   string `json:"to_project"`
	MachineID   string `json:"machine_id,omitempty"`
	Kind        string `json:"kind"`
	Subject     string `json:"subject"`
	CreatedAt   string `json:"created_at"`
	ReadAt      string `json:"read_at,omitempty"`
	SyncedAt    string `json:"synced_at,omitempty"`
	Status      string `json:"status"`
	ToAgent     string `json:"to_agent,omitempty"`
	FromAgent   string `json:"from_agent,omitempty"`
	ClaimedBy   string `json:"claimed_by,omitempty"`
	LeaseUntil  string `json:"lease_until,omitempty"`
	Attempts    int    `json:"attempts"`
	StaleLease  bool   `json:"stale_lease,omitempty"`
	Poison      bool   `json:"poison,omitempty"`
	// RefusedAt is set when the Cockpit refused this message for good (or the kit
	// would not send it, status 0): it is out of the outbox and will not be
	// retried. RefusedStatus is the HTTP status and RefusedReason a short reason.
	RefusedAt     string `json:"refused_at,omitempty"`
	RefusedStatus int    `json:"refused_status,omitempty"`
	RefusedReason string `json:"refused_reason,omitempty"`
}

// InboxFilter scopes check_messages queries.
type InboxFilter struct {
	Project     string
	IncludeRead bool
	Status      string
	Agent       string
	Limit       int
}

// Presence records one active local session on this machine.
type Presence struct {
	SessionID string `json:"session_id"`
	Project   string `json:"project,omitempty"`
	CWD       string `json:"cwd,omitempty"`
	GitBranch string `json:"git_branch,omitempty"`
	MachineID string `json:"machine_id,omitempty"`
	Runtime   string `json:"runtime,omitempty"`
	AgentName string `json:"agent_name,omitempty"`
	StartedAt string `json:"started_at"`
	LastSeen  string `json:"last_seen"`
}

// MessageStore provides Bus v2 CAS persistence in messages.db.
type MessageStore struct {
	db  *sql.DB
	now func() time.Time
}

// OpenMessageStore opens and migrates messages.db at dbPath.
func OpenMessageStore(dbPath string) (*MessageStore, error) {
	db, err := OpenDB(dbPath)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(messagesSchemaDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init messages schema %s: %w", dbPath, err)
	}
	if err := recordMigration(db, 1, "v2_initial_messages"); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := addMissingColumns(db, "messages", refusalColumns); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate messages refusal columns %s: %w", dbPath, err)
	}
	if err := recordMigration(db, 2, "v2_messages_refusal"); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &MessageStore{
		db:  db,
		now: func() time.Time { return time.Now().UTC() },
	}, nil
}

// Close closes the underlying SQLite connection.
func (s *MessageStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DB exposes the underlying *sql.DB handle.
func (s *MessageStore) DB() *sql.DB { return s.db }

// Send inserts a Bus v2 message row (idempotent if explicit ID already exists).
func (s *MessageStore) Send(ctx context.Context, msg Message) (Message, error) {
	if strings.TrimSpace(msg.ToProject) == "" || strings.TrimSpace(msg.Subject) == "" {
		return Message{}, fmt.Errorf("send message: to_project and subject are required")
	}
	if strings.TrimSpace(msg.ID) == "" {
		msg.ID = newUUID()
	}
	if strings.TrimSpace(msg.Kind) == "" {
		msg.Kind = "note"
	}
	if strings.TrimSpace(msg.Status) == "" {
		msg.Status = "unread"
	}
	if strings.TrimSpace(msg.CreatedAt) == "" {
		msg.CreatedAt = s.now().UTC().Format(time.RFC3339)
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO messages (
			id, from_project, to_project, from_session, machine_id, kind, subject, body,
			created_at, read_at, synced_at, status, to_agent, from_agent, claimed_by,
			claimed_at, lease_until, completed_at, attempts, last_error
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);`,
		msg.ID, msg.FromProject, msg.ToProject, msg.FromSession, msg.MachineID,
		msg.Kind, msg.Subject, msg.Body, msg.CreatedAt, nullIfEmpty(msg.ReadAt),
		nullIfEmpty(msg.SyncedAt), msg.Status, msg.ToAgent, msg.FromAgent, msg.ClaimedBy,
		nullIfEmpty(msg.ClaimedAt), nullIfEmpty(msg.LeaseUntil), nullIfEmpty(msg.CompletedAt),
		msg.Attempts, msg.LastError,
	)
	if err != nil {
		return Message{}, fmt.Errorf("insert message: %w", err)
	}
	return msg, nil
}

// Inbox lists message headers without mutating status or read_at.
func (s *MessageStore) Inbox(ctx context.Context, filter InboxFilter) ([]MessageHeader, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	where := []string{"1=1"}
	var args []any

	if p := strings.TrimSpace(filter.Project); p != "" {
		where = append(where, "to_project = ?")
		args = append(args, p)
	}
	status := strings.TrimSpace(filter.Status)
	switch status {
	case "":
		if !filter.IncludeRead {
			where = append(where, "status IN ('unread', 'in_progress') AND read_at IS NULL")
		}
	case "all":
	case "open":
		if !filter.IncludeRead {
			where = append(where, "status IN ('unread', 'in_progress') AND read_at IS NULL")
		} else {
			where = append(where, "status IN ('unread', 'in_progress')")
		}
	case "unread":
		if !filter.IncludeRead {
			where = append(where, "status = 'unread' AND read_at IS NULL")
		} else {
			where = append(where, "status = 'unread'")
		}
	case "in_progress", "done", "failed":
		where = append(where, "status = ?")
		args = append(args, status)
	default:
		return nil, fmt.Errorf("inbox: unsupported status filter %q", filter.Status)
	}
	if ag := strings.TrimSpace(filter.Agent); ag != "" {
		where = append(where, "(to_agent = '' OR to_agent = ?)")
		args = append(args, ag)
	}
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT id, from_project, to_project, machine_id, kind, subject, created_at,
		       COALESCE(read_at,''), COALESCE(synced_at,''), status, to_agent, from_agent,
		       claimed_by, COALESCE(lease_until,''), attempts,
		       COALESCE(refused_at,''), refused_status, refused_reason
		FROM messages
		WHERE %s
		ORDER BY created_at DESC
		LIMIT ?;`, strings.Join(where, " AND ")), args...)
	if err != nil {
		return nil, fmt.Errorf("query inbox: %w", err)
	}
	defer rows.Close()

	now := s.now().UTC()
	var out []MessageHeader
	for rows.Next() {
		var h MessageHeader
		if err := rows.Scan(
			&h.ID, &h.FromProject, &h.ToProject, &h.MachineID, &h.Kind, &h.Subject,
			&h.CreatedAt, &h.ReadAt, &h.SyncedAt, &h.Status, &h.ToAgent, &h.FromAgent,
			&h.ClaimedBy, &h.LeaseUntil, &h.Attempts,
			&h.RefusedAt, &h.RefusedStatus, &h.RefusedReason,
		); err != nil {
			return nil, err
		}
		h.StaleLease = isStaleLease(h.Status, h.LeaseUntil, now)
		h.Poison = h.Attempts >= PoisonAttemptThreshold
		out = append(out, h)
	}
	return out, rows.Err()
}

// Get returns the full message for an exact ID or unique prefix (read-only).
func (s *MessageStore) Get(ctx context.Context, idOrPrefix string) (Message, error) {
	resolved, err := resolvePrefixID(ctx, s.db, "messages", idOrPrefix)
	if err != nil {
		return Message{}, err
	}
	return s.scanOne(ctx, resolved)
}

func (s *MessageStore) scanOne(ctx context.Context, id string) (Message, error) {
	var (
		m                                          Message
		readAt, syncedAt, claimedAt, lease, compAt sql.NullString
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT id, from_project, to_project, from_session, machine_id, kind, subject, body,
		       created_at, read_at, synced_at, status, to_agent, from_agent, claimed_by,
		       claimed_at, lease_until, completed_at, attempts, last_error
		FROM messages WHERE id = ?;`, id).Scan(
		&m.ID, &m.FromProject, &m.ToProject, &m.FromSession, &m.MachineID, &m.Kind,
		&m.Subject, &m.Body, &m.CreatedAt, &readAt, &syncedAt, &m.Status, &m.ToAgent,
		&m.FromAgent, &m.ClaimedBy, &claimedAt, &lease, &compAt, &m.Attempts, &m.LastError,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Message{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	if err != nil {
		return Message{}, err
	}
	m.ReadAt = readAt.String
	m.SyncedAt = syncedAt.String
	m.ClaimedAt = claimedAt.String
	m.LeaseUntil = lease.String
	m.CompletedAt = compAt.String
	m.StaleLease = isStaleLease(m.Status, m.LeaseUntil, s.now().UTC())
	m.Poison = m.Attempts >= PoisonAttemptThreshold
	return m, nil
}

// Claim performs an atomic CAS transition unread -> in_progress for agent.
func (s *MessageStore) Claim(ctx context.Context, idOrPrefix, agent string, leaseSeconds int) (Message, error) {
	agent = strings.TrimSpace(agent)
	if agent == "" {
		return Message{}, fmt.Errorf("claim message: agent is required")
	}
	if leaseSeconds <= 0 {
		leaseSeconds = DefaultLeaseSeconds
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Message{}, err
	}
	defer func() { _ = tx.Rollback() }()

	resolved, err := resolvePrefixID(ctx, tx, "messages", idOrPrefix)
	if err != nil {
		return Message{}, err
	}

	var status, toAgent, claimedBy string
	if err := tx.QueryRowContext(ctx, `SELECT status, to_agent, claimed_by FROM messages WHERE id = ?;`, resolved).Scan(&status, &toAgent, &claimedBy); err != nil {
		return Message{}, err
	}
	if toAgent != "" && toAgent != agent {
		return Message{}, fmt.Errorf("%w: addressed to %q, caller %q", ErrWrongRecipient, toAgent, agent)
	}
	if status != "unread" {
		return Message{}, fmt.Errorf("%w: status=%s claimed_by=%s", ErrAlreadyClaimed, status, claimedBy)
	}

	now := s.now().UTC()
	claimedAt := now.Format(time.RFC3339)
	leaseUntil := now.Add(time.Duration(leaseSeconds) * time.Second).Format(time.RFC3339)
	res, err := tx.ExecContext(ctx, `
		UPDATE messages
		SET status = 'in_progress', claimed_by = ?, claimed_at = ?, lease_until = ?
		WHERE id = ? AND status = 'unread' AND (to_agent = '' OR to_agent = ?);`,
		agent, claimedAt, leaseUntil, resolved, agent,
	)
	if err != nil {
		return Message{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Message{}, ErrAlreadyClaimed
	}
	if err := tx.Commit(); err != nil {
		return Message{}, err
	}
	return s.scanOne(ctx, resolved)
}

// Complete marks a message done, enforcing the claimant fence when already claimed.
func (s *MessageStore) Complete(ctx context.Context, idOrPrefix, agent, note string) (Message, error) {
	return s.finish(ctx, idOrPrefix, agent, "done", note)
}

// Fail marks a message failed, enforcing the claimant fence when already claimed.
func (s *MessageStore) Fail(ctx context.Context, idOrPrefix, agent, reason string) (Message, error) {
	return s.finish(ctx, idOrPrefix, agent, "failed", reason)
}

func (s *MessageStore) finish(ctx context.Context, idOrPrefix, agent, outcome, note string) (Message, error) {
	agent = strings.TrimSpace(agent)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Message{}, err
	}
	defer func() { _ = tx.Rollback() }()

	resolved, err := resolvePrefixID(ctx, tx, "messages", idOrPrefix)
	if err != nil {
		return Message{}, err
	}
	var claimedBy string
	if err := tx.QueryRowContext(ctx, `SELECT claimed_by FROM messages WHERE id = ?;`, resolved).Scan(&claimedBy); err != nil {
		return Message{}, err
	}
	if claimedBy != "" && claimedBy != agent {
		return Message{}, fmt.Errorf("%w: claimed_by=%q caller=%q", ErrNotClaimant, claimedBy, agent)
	}

	nowStr := s.now().UTC().Format(time.RFC3339)
	if _, err := tx.ExecContext(ctx, `
		UPDATE messages
		SET status = ?,
		    completed_at = ?,
		    read_at = COALESCE(read_at, ?),
		    last_error = CASE WHEN ? = 'failed' THEN ? ELSE last_error END
		WHERE id = ?;`, outcome, nowStr, nowStr, outcome, note, resolved,
	); err != nil {
		return Message{}, err
	}
	if err := tx.Commit(); err != nil {
		return Message{}, err
	}
	return s.scanOne(ctx, resolved)
}

// Release abandons an in-progress claim (or replays stale-lease / terminal row) back to unread and increments attempts.
func (s *MessageStore) Release(ctx context.Context, idOrPrefix, agent string) (Message, error) {
	agent = strings.TrimSpace(agent)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Message{}, err
	}
	defer func() { _ = tx.Rollback() }()

	resolved, err := resolvePrefixID(ctx, tx, "messages", idOrPrefix)
	if err != nil {
		return Message{}, err
	}
	var status, claimedBy string
	var leaseUntil sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT status, claimed_by, lease_until FROM messages WHERE id = ?;`, resolved).Scan(&status, &claimedBy, &leaseUntil); err != nil {
		return Message{}, err
	}
	stale := isStaleLease(status, leaseUntil.String, s.now().UTC())
	terminal := status == "done" || status == "failed"
	if claimedBy != "" && claimedBy != agent && !stale && !terminal {
		return Message{}, fmt.Errorf("%w: claimed_by=%q caller=%q", ErrNotClaimant, claimedBy, agent)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE messages
		SET status = 'unread', claimed_by = '', claimed_at = NULL, lease_until = NULL, completed_at = NULL, read_at = NULL, attempts = attempts + 1
		WHERE id = ?;`, resolved,
	); err != nil {
		return Message{}, err
	}
	if err := tx.Commit(); err != nil {
		return Message{}, err
	}
	return s.scanOne(ctx, resolved)
}

// MarkRead sets the legacy read_at timestamp without changing Bus v2 status.
func (s *MessageStore) MarkRead(ctx context.Context, idOrPrefix string) (Message, error) {
	resolved, err := resolvePrefixID(ctx, s.db, "messages", idOrPrefix)
	if err != nil {
		return Message{}, err
	}
	nowStr := s.now().UTC().Format(time.RFC3339)
	if _, err := s.db.ExecContext(ctx, `UPDATE messages SET read_at = COALESCE(read_at, ?) WHERE id = ?;`, nowStr, resolved); err != nil {
		return Message{}, err
	}
	return s.scanOne(ctx, resolved)
}

// UpsertPresence registers or refreshes one local session peer row.
func (s *MessageStore) UpsertPresence(ctx context.Context, p Presence) error {
	if strings.TrimSpace(p.SessionID) == "" {
		return fmt.Errorf("upsert presence: session_id is required")
	}
	nowStr := s.now().UTC().Format(time.RFC3339)
	if strings.TrimSpace(p.StartedAt) == "" {
		p.StartedAt = nowStr
	}
	if strings.TrimSpace(p.LastSeen) == "" {
		p.LastSeen = nowStr
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO presence (session_id, project, cwd, git_branch, machine_id, runtime, agent_name, started_at, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(session_id) DO UPDATE SET
			project    = excluded.project,
			cwd        = excluded.cwd,
			git_branch = excluded.git_branch,
			machine_id = excluded.machine_id,
			runtime    = excluded.runtime,
			agent_name = CASE WHEN excluded.agent_name != '' THEN excluded.agent_name ELSE presence.agent_name END,
			last_seen  = excluded.last_seen;`,
		p.SessionID, p.Project, p.CWD, p.GitBranch, p.MachineID, p.Runtime, p.AgentName, p.StartedAt, p.LastSeen,
	)
	return err
}

// ListPeers reaps expired presence rows and returns recently active sessions.
func (s *MessageStore) ListPeers(ctx context.Context, windowSeconds int, excludeSession string) ([]Presence, error) {
	if windowSeconds <= 0 {
		windowSeconds = 120
	}
	now := s.now().UTC()
	reapCutoff := now.Add(-time.Duration(presenceReapSeconds) * time.Second).Format(time.RFC3339)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM presence WHERE last_seen < ?;`, reapCutoff)

	cutoff := now.Add(-time.Duration(windowSeconds) * time.Second).Format(time.RFC3339)
	rows, err := s.db.QueryContext(ctx, `
		SELECT session_id, project, cwd, git_branch, machine_id, runtime, agent_name, started_at, last_seen
		FROM presence
		WHERE last_seen >= ? AND (? = '' OR session_id != ?)
		ORDER BY last_seen DESC;`, cutoff, excludeSession, excludeSession)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Presence
	for rows.Next() {
		var p Presence
		if err := rows.Scan(&p.SessionID, &p.Project, &p.CWD, &p.GitBranch, &p.MachineID, &p.Runtime, &p.AgentName, &p.StartedAt, &p.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UnsyncedOutbox returns local-only messages pending redelivery to Cockpit.
func (s *MessageStore) UnsyncedOutbox(ctx context.Context, limit int) ([]Message, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, from_project, to_project, from_session, machine_id, kind, subject, body,
		       created_at, COALESCE(read_at,''), COALESCE(synced_at,''), status, to_agent, from_agent,
		       claimed_by, COALESCE(claimed_at,''), COALESCE(lease_until,''), COALESCE(completed_at,''),
		       attempts, last_error
		FROM messages
		WHERE synced_at IS NULL AND refused_at IS NULL
		ORDER BY created_at ASC
		LIMIT ?;`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Message
	for rows.Next() {
		var m Message
		if err := rows.Scan(
			&m.ID, &m.FromProject, &m.ToProject, &m.FromSession, &m.MachineID, &m.Kind, &m.Subject, &m.Body,
			&m.CreatedAt, &m.ReadAt, &m.SyncedAt, &m.Status, &m.ToAgent, &m.FromAgent,
			&m.ClaimedBy, &m.ClaimedAt, &m.LeaseUntil, &m.CompletedAt, &m.Attempts, &m.LastError,
		); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// MarkRefused moves an unsynced message to its terminal "refused" state: the
// Cockpit refused it for good (status is the HTTP status), or the kit will not
// send it because it is over a contract limit (status 0). It leaves the outbox,
// is never deleted or purged, and is listed by Refused and flagged in the inbox.
func (s *MessageStore) MarkRefused(ctx context.Context, id string, status int, reason string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE messages SET refused_at = ?, refused_status = ?, refused_reason = ? WHERE id = ? AND synced_at IS NULL;`,
		s.now().UTC().Format(time.RFC3339), status, reason, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	return nil
}

// Requeue returns a refused message to the outbox: the refused state is cleared
// and the row is delivered again on the next pass. It reports ErrNotFound when no
// refused, undelivered message has this exact id.
func (s *MessageStore) Requeue(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE messages SET refused_at = NULL, refused_status = 0, refused_reason = '' WHERE id = ? AND refused_at IS NOT NULL AND synced_at IS NULL;`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	return nil
}

// RequeueRefused requeues every refused message and returns how many.
func (s *MessageStore) RequeueRefused(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE messages SET refused_at = NULL, refused_status = 0, refused_reason = '' WHERE refused_at IS NOT NULL AND synced_at IS NULL;`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RefusedMessage is one message in the terminal "refused" state.
type RefusedMessage struct {
	ID        string `json:"id"`
	ToProject string `json:"to_project"`
	Kind      string `json:"kind"`
	Subject   string `json:"subject"`
	Status    int    `json:"status"`
	Reason    string `json:"reason"`
	RefusedAt string `json:"refused_at"`
}

// Refused lists messages in the refused state, newest refusal first, and the
// total count (limit caps the list, not the count).
func (s *MessageStore) Refused(ctx context.Context, limit int) ([]RefusedMessage, int, error) {
	if limit <= 0 {
		limit = 50
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages WHERE refused_at IS NOT NULL AND synced_at IS NULL;`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, to_project, kind, subject, refused_status, refused_reason, refused_at
		FROM messages
		WHERE refused_at IS NOT NULL AND synced_at IS NULL
		ORDER BY refused_at DESC, id ASC
		LIMIT ?;`, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []RefusedMessage
	for rows.Next() {
		var r RefusedMessage
		if err := rows.Scan(&r.ID, &r.ToProject, &r.Kind, &r.Subject, &r.Status, &r.Reason, &r.RefusedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// PendingMessage is one message waiting to be sent to the Cockpit.
type PendingMessage struct {
	ID        string `json:"id"`
	ToProject string `json:"to_project"`
	Kind      string `json:"kind"`
	Subject   string `json:"subject"`
	CreatedAt string `json:"created_at"`
}

// Pending lists messages waiting to be sent (not synced, not refused), oldest
// first, and the total count (limit caps the list, not the count). It is the same
// predicate UnsyncedOutbox delivers from and ReadDeliverySummary counts.
func (s *MessageStore) Pending(ctx context.Context, limit int) ([]PendingMessage, int, error) {
	if limit <= 0 {
		limit = 50
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages WHERE synced_at IS NULL AND refused_at IS NULL;`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, to_project, kind, subject, created_at
		FROM messages
		WHERE synced_at IS NULL AND refused_at IS NULL
		ORDER BY created_at ASC, id ASC
		LIMIT ?;`, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []PendingMessage
	for rows.Next() {
		var r PendingMessage
		if err := rows.Scan(&r.ID, &r.ToProject, &r.Kind, &r.Subject, &r.CreatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// MarkSynced records synced_at once a message and its terminal state are confirmed on Cockpit.
func (s *MessageStore) MarkSynced(ctx context.Context, id, syncedAt string) error {
	if strings.TrimSpace(syncedAt) == "" {
		syncedAt = s.now().UTC().Format(time.RFC3339)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE messages SET synced_at = ? WHERE id = ?;`, syncedAt, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	return nil
}

// PurgeExpired removes aged terminal messages older than olderThan.
func (s *MessageStore) PurgeExpired(ctx context.Context, olderThan time.Time, includeUnsynced bool) (int64, error) {
	cutoff := olderThan.UTC().Format(time.RFC3339)
	query := `DELETE FROM messages WHERE status IN ('done','failed') AND completed_at IS NOT NULL AND completed_at < ?`
	if !includeUnsynced {
		query += ` AND synced_at IS NOT NULL`
	}
	res, err := s.db.ExecContext(ctx, query+`;`, cutoff)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func isStaleLease(status, leaseUntil string, now time.Time) bool {
	if status != "in_progress" || strings.TrimSpace(leaseUntil) == "" {
		return false
	}
	t, ok := parseTimestamp(leaseUntil)
	if !ok {
		return false
	}
	return t.Before(now)
}
