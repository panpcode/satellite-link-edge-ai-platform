package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/klauspost/compress/zstd"
)

const ProtocolVersion = "SLEP/1"

type Frame struct {
	SatID       string
	Seq         uint64
	CaptureTsMs int64
	SHA256      string
	Signature   []byte
}

// Must match edge-satellite-tx/src/frame.rs
func CanonicalMessage(satID string, seq uint64, captureTsMs int64, sha256Hex string) []byte {
	return []byte(fmt.Sprintf("%s\n%s\n%d\n%d\n%s", ProtocolVersion, satID, seq, captureTsMs, sha256Hex))
}

var (
	satIDRe = regexp.MustCompile(`^[A-Z0-9][A-Z0-9-]{0,31}$`)
	shaRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Rejection struct {
	Status int
	Reason string
}

func (r *Rejection) Error() string { return r.Reason }

func reject(status int, format string, a ...any) *Rejection {
	return &Rejection{Status: status, Reason: fmt.Sprintf(format, a...)}
}

func ParseFrame(h http.Header) (*Frame, error) {
	f := &Frame{SatID: h.Get("X-Sat-Id"), SHA256: strings.ToLower(h.Get("X-Payload-Sha256"))}
	if !satIDRe.MatchString(f.SatID) {
		return nil, reject(http.StatusBadRequest, "bad X-Sat-Id")
	}
	var err error
	if f.Seq, err = strconv.ParseUint(h.Get("X-Seq"), 10, 64); err != nil || f.Seq == 0 {
		return nil, reject(http.StatusBadRequest, "bad X-Seq")
	}
	if f.CaptureTsMs, err = strconv.ParseInt(h.Get("X-Capture-Ts"), 10, 64); err != nil || f.CaptureTsMs <= 0 {
		return nil, reject(http.StatusBadRequest, "bad X-Capture-Ts")
	}
	if !shaRe.MatchString(f.SHA256) {
		return nil, reject(http.StatusBadRequest, "bad X-Payload-Sha256")
	}
	if f.Signature, err = base64.StdEncoding.DecodeString(h.Get("X-Signature")); err != nil || len(f.Signature) != ed25519.SignatureSize {
		return nil, reject(http.StatusBadRequest, "bad X-Signature")
	}
	if enc := h.Get("Content-Encoding"); enc != "zstd" {
		return nil, reject(http.StatusUnsupportedMediaType, "Content-Encoding must be zstd, got %q", enc)
	}
	return f, nil
}

type KeyRegistry map[string]ed25519.PublicKey

// Reads <dir>/<SAT-ID>.pub (base64, 32 bytes)
func LoadKeys(dir string) (KeyRegistry, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.pub"))
	if err != nil {
		return nil, err
	}
	reg := KeyRegistry{}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%s: not a base64 Ed25519 public key", p)
		}
		reg[strings.TrimSuffix(filepath.Base(p), ".pub")] = ed25519.PublicKey(key)
	}
	if len(reg) == 0 {
		return nil, fmt.Errorf("no *.pub keys in %s", dir)
	}
	return reg, nil
}

func (r KeyRegistry) VerifySignature(f *Frame) error {
	pub, ok := r[f.SatID]
	if !ok {
		return reject(http.StatusForbidden, "unknown satellite %s", f.SatID)
	}
	if !ed25519.Verify(pub, CanonicalMessage(f.SatID, f.Seq, f.CaptureTsMs, f.SHA256), f.Signature) {
		return reject(http.StatusUnauthorized, "signature does not verify for %s", f.SatID)
	}
	return nil
}

// Seq must increase per satellite. Resending the last frame (same seq and
// hash) is a duplicate, not a replay, so the edge can retry after a lost response.
type ReplayGuard struct {
	mu   sync.Mutex
	last map[string]lastFrame
}

type lastFrame struct {
	seq uint64
	sha string
}

var ErrDuplicate = errors.New("duplicate of last accepted frame")

func NewReplayGuard() *ReplayGuard { return &ReplayGuard{last: map[string]lastFrame{}} }

func (g *ReplayGuard) Check(f *Frame) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	l, seen := g.last[f.SatID]
	switch {
	case !seen || f.Seq > l.seq:
		return nil
	case f.Seq == l.seq && f.SHA256 == l.sha:
		return ErrDuplicate
	default:
		return reject(http.StatusConflict, "seq %d not after last accepted %d for %s", f.Seq, l.seq, f.SatID)
	}
}

func (g *ReplayGuard) Commit(f *Frame) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if l, seen := g.last[f.SatID]; seen && f.Seq <= l.seq {
		return reject(http.StatusConflict, "seq %d lost a race to %d for %s", f.Seq, l.seq, f.SatID)
	}
	g.last[f.SatID] = lastFrame{seq: f.Seq, sha: f.SHA256}
	return nil
}

func Decompress(body io.Reader, maxBytes int64) ([]byte, error) {
	dec, err := zstd.NewReader(body, zstd.WithDecoderMaxMemory(uint64(maxBytes)), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	out, err := io.ReadAll(io.LimitReader(dec, maxBytes+1))
	if errors.Is(err, zstd.ErrDecoderSizeExceeded) || int64(len(out)) > maxBytes {
		return nil, reject(http.StatusRequestEntityTooLarge, "image larger than %d bytes", maxBytes)
	}
	if err != nil {
		return nil, reject(http.StatusBadRequest, "zstd: %v", err)
	}
	return out, nil
}

func CheckIntegrity(f *Frame, image []byte) error {
	sum := sha256.Sum256(image)
	if got := hex.EncodeToString(sum[:]); got != f.SHA256 {
		return reject(http.StatusUnprocessableEntity, "payload hash %s does not match signed hash %s", got, f.SHA256)
	}
	return nil
}
