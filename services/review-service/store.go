package main

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	StatusPending  = "PENDING_REVIEW"
	StatusApproved = "APPROVED"
	StatusRejected = "REJECTED"
)

var (
	ErrNotFound   = errors.New("report not found")
	ErrNotPending = errors.New("report already decided")
)

const schema = `
CREATE TABLE IF NOT EXISTS reports (
	id            bigserial PRIMARY KEY,
	sha256        text NOT NULL,
	sat_id        text NOT NULL,
	seq           bigint NOT NULL,
	captured_at   timestamptz NOT NULL,
	object_uri    text NOT NULL,
	model         text NOT NULL,
	summary       text NOT NULL,
	detections    jsonb NOT NULL,
	status        text NOT NULL DEFAULT 'PENDING_REVIEW',
	created_at    timestamptz NOT NULL DEFAULT now(),
	decided_at    timestamptz,
	decided_by    text,
	note          text,
	alert_sent_at timestamptz
);
-- One report per frame. Older databases had the image hash as the unique key.
ALTER TABLE reports DROP CONSTRAINT IF EXISTS reports_sha256_key;
CREATE UNIQUE INDEX IF NOT EXISTS reports_frame ON reports (sat_id, seq);
ALTER TABLE reports ADD COLUMN IF NOT EXISTS uncertain jsonb NOT NULL DEFAULT '[]';
CREATE INDEX IF NOT EXISTS reports_status ON reports (status, created_at);
CREATE INDEX IF NOT EXISTS reports_unsent ON reports (id) WHERE status = 'APPROVED' AND alert_sent_at IS NULL;

CREATE TABLE IF NOT EXISTS audit_log (
	id        bigserial PRIMARY KEY,
	report_id bigint NOT NULL REFERENCES reports(id),
	action    text NOT NULL,
	actor     text NOT NULL,
	note      text,
	at        timestamptz NOT NULL DEFAULT now()
);
`

type Report struct {
	ID          int64           `json:"id"`
	SHA256      string          `json:"sha256"`
	SatID       string          `json:"sat_id"`
	Seq         int64           `json:"seq"`
	CapturedAt  time.Time       `json:"captured_at"`
	ObjectURI   string          `json:"object_uri"`
	Model       string          `json:"model"`
	Summary     string          `json:"summary"`
	Detections  json.RawMessage `json:"detections"`
	Uncertain   json.RawMessage `json:"uncertain"`
	Status      string          `json:"status"`
	CreatedAt   time.Time       `json:"created_at"`
	DecidedAt   *time.Time      `json:"decided_at,omitempty"`
	DecidedBy   *string         `json:"decided_by,omitempty"`
	Note        *string         `json:"note,omitempty"`
	AlertSentAt *time.Time      `json:"alert_sent_at,omitempty"`
	Audit       []AuditEntry    `json:"audit,omitempty"`
}

type AuditEntry struct {
	Action string    `json:"action"`
	Actor  string    `json:"actor"`
	Note   *string   `json:"note,omitempty"`
	At     time.Time `json:"at"`
}

type Store struct{ db *pgxpool.Pool }

func OpenStore(ctx context.Context, url string) (*Store, error) {
	db, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(ctx, schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() { s.db.Close() }

// Create is idempotent on (sat_id, seq), so a redelivered detection event does
// not create a second report, but the same picture sent again in a new frame
// does. It returns 0 if the report already existed.
func (s *Store) Create(ctx context.Context, ev *DetectionEvent, summary string, hits, uncertain []Detection) (int64, error) {
	dets, err := json.Marshal(hits)
	if err != nil {
		return 0, err
	}
	if uncertain == nil {
		uncertain = []Detection{}
	}
	unc, err := json.Marshal(uncertain)
	if err != nil {
		return 0, err
	}
	var id int64
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO reports (sha256, sat_id, seq, captured_at, object_uri, model, summary, detections, uncertain)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			ON CONFLICT (sat_id, seq) DO NOTHING RETURNING id`,
			ev.SHA256, ev.SatID, int64(ev.Seq), time.UnixMilli(ev.CaptureTsMs), ev.ObjectURI, ev.Model, summary, dets, unc,
		).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO audit_log (report_id, action, actor) VALUES ($1, 'created', 'review-service')`, id)
		return err
	})
	return id, err
}

const reportCols = `id, sha256, sat_id, seq, captured_at, object_uri, model, summary, detections, uncertain,
	status, created_at, decided_at, decided_by, note, alert_sent_at`

func scanReport(row pgx.Row) (*Report, error) {
	var r Report
	err := row.Scan(&r.ID, &r.SHA256, &r.SatID, &r.Seq, &r.CapturedAt, &r.ObjectURI, &r.Model, &r.Summary,
		&r.Detections, &r.Uncertain, &r.Status, &r.CreatedAt, &r.DecidedAt, &r.DecidedBy, &r.Note, &r.AlertSentAt)
	return &r, err
}

func (s *Store) List(ctx context.Context, status string, limit int) ([]*Report, error) {
	rows, err := s.db.Query(ctx, `SELECT `+reportCols+` FROM reports
		WHERE $1 = '' OR status = $1 ORDER BY created_at DESC LIMIT $2`, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Report{}
	for rows.Next() {
		r, err := scanReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) Get(ctx context.Context, id int64) (*Report, error) {
	r, err := scanReport(s.db.QueryRow(ctx, `SELECT `+reportCols+` FROM reports WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(ctx, `SELECT action, actor, note, at FROM audit_log WHERE report_id = $1 ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	r.Audit, err = pgx.CollectRows(rows, pgx.RowToStructByPos[AuditEntry])
	return r, err
}

// Decide moves a pending report to APPROVED or REJECTED and writes the audit
// entry in the same transaction. A report can only be decided once.
func (s *Store) Decide(ctx context.Context, id int64, status, actor, note string) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE reports SET status = $2, decided_at = now(), decided_by = $3, note = NULLIF($4, '')
			WHERE id = $1 AND status = 'PENDING_REVIEW'`, id, status, actor, note)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM reports WHERE id = $1)`, id).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrNotFound
			}
			return ErrNotPending
		}
		action := map[string]string{StatusApproved: "approved", StatusRejected: "rejected"}[status]
		_, err = tx.Exec(ctx, `INSERT INTO audit_log (report_id, action, actor, note) VALUES ($1, $2, $3, NULLIF($4, ''))`,
			id, action, actor, note)
		return err
	})
}

// UnsentAlerts returns approved reports whose alert has not been published yet.
func (s *Store) UnsentAlerts(ctx context.Context) ([]*Report, error) {
	rows, err := s.db.Query(ctx, `SELECT `+reportCols+` FROM reports
		WHERE status = 'APPROVED' AND alert_sent_at IS NULL ORDER BY id LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Report
	for rows.Next() {
		r, err := scanReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) MarkAlertSent(ctx context.Context, id int64) error {
	_, err := s.db.Exec(ctx, `UPDATE reports SET alert_sent_at = now() WHERE id = $1`, id)
	return err
}

func (s *Store) CountByStatus(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.Query(ctx, `SELECT status, count(*) FROM reports GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}
