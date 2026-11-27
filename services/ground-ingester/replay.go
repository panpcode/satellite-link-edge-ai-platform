package main

import (
	"context"
	"errors"
	"math"
	"net/http"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Replay remembers the last accepted seq per satellite. Check runs before the
// body is read, Commit after the image is stored.
type Replay interface {
	Check(ctx context.Context, f *Frame) error
	Commit(ctx context.Context, f *Frame) error
}

var ErrDuplicate = errors.New("duplicate of last accepted frame")

func compare(f *Frame, lastSeq uint64, lastSHA string, seen bool) error {
	switch {
	case !seen || f.Seq > lastSeq:
		return nil
	case f.Seq == lastSeq && f.SHA256 == lastSHA:
		return ErrDuplicate
	default:
		return reject(http.StatusConflict, "seq %d not after last accepted %d for %s", f.Seq, lastSeq, f.SatID)
	}
}

func lostRace(f *Frame) error {
	return reject(http.StatusConflict, "seq %d lost a race for %s", f.Seq, f.SatID)
}

type ReplayGuard struct {
	mu   sync.Mutex
	last map[string]lastFrame
}

type lastFrame struct {
	seq uint64
	sha string
}

func NewReplayGuard() *ReplayGuard { return &ReplayGuard{last: map[string]lastFrame{}} }

func (g *ReplayGuard) Check(_ context.Context, f *Frame) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	l, seen := g.last[f.SatID]
	return compare(f, l.seq, l.sha, seen)
}

func (g *ReplayGuard) Commit(_ context.Context, f *Frame) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if l, seen := g.last[f.SatID]; seen && f.Seq <= l.seq {
		return lostRace(f)
	}
	g.last[f.SatID] = lastFrame{seq: f.Seq, sha: f.SHA256}
	return nil
}

type PGReplay struct{ db *pgxpool.Pool }

const replaySchema = `CREATE TABLE IF NOT EXISTS satellite_seq (
	sat_id      text PRIMARY KEY,
	last_seq    bigint NOT NULL,
	last_sha256 text NOT NULL,
	updated_at  timestamptz NOT NULL DEFAULT now()
)`

func NewPGReplay(ctx context.Context, url string) (*PGReplay, error) {
	db, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(ctx, replaySchema); err != nil {
		db.Close()
		return nil, err
	}
	return &PGReplay{db: db}, nil
}

func (p *PGReplay) Close() { p.db.Close() }

func (p *PGReplay) Check(ctx context.Context, f *Frame) error {
	if f.Seq > math.MaxInt64 {
		return reject(http.StatusBadRequest, "seq too large")
	}
	var seq int64
	var sha string
	err := p.db.QueryRow(ctx, `SELECT last_seq, last_sha256 FROM satellite_seq WHERE sat_id = $1`, f.SatID).Scan(&seq, &sha)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return compare(f, uint64(seq), sha, true)
}

// The WHERE on the upsert makes the update conditional, so two requests racing
// with the same seq cannot both win.
func (p *PGReplay) Commit(ctx context.Context, f *Frame) error {
	tag, err := p.db.Exec(ctx, `
		INSERT INTO satellite_seq (sat_id, last_seq, last_sha256) VALUES ($1, $2, $3)
		ON CONFLICT (sat_id) DO UPDATE
		SET last_seq = EXCLUDED.last_seq, last_sha256 = EXCLUDED.last_sha256, updated_at = now()
		WHERE satellite_seq.last_seq < EXCLUDED.last_seq`,
		f.SatID, int64(f.Seq), f.SHA256)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return lostRace(f)
	}
	return nil
}
