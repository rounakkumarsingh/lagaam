package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"
)

// Genesis is the "prev" of the first entry in a log.
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// Limits that keep a single entry small, so the last line can always be read back.
const (
	maxField    = 256
	maxResource = 1024
	maxLastLine = 1 << 20
)

// Entry is one audited call.
type Entry struct {
	Time       time.Time `json:"time"`
	Session    string    `json:"session"`
	Agent      string    `json:"agent"`
	Action     string    `json:"action"` // "service:Operation"
	Region     string    `json:"region"`
	Resource   string    `json:"resource,omitempty"`
	Decision   string    `json:"decision"` // allow, deny, ask, unauthenticated, rejected, ...
	PolicyIDs  []string  `json:"policy_ids,omitempty"`
	ApprovalID string    `json:"approval_id,omitempty"`
	RequestID  string    `json:"request_id,omitempty"` // the id the agent saw in the response
	Forwarded  bool      `json:"forwarded"`            // the request was sent to AWS
	Status     int       `json:"status"`               // HTTP status the agent received
	LatencyMS  int64     `json:"latency_ms"`           // time to finish the request
	Prev       string    `json:"prev"`                 // set by Append
}

// Log appends entries to one file. It is safe for concurrent use, and several processes may
// share the file: each append takes an exclusive file lock and reads the last line under it.
type Log struct {
	path string
	mu   sync.Mutex
}

// DefaultPath is $XDG_STATE_HOME/lagaam/audit.jsonl, or ~/.local/state/lagaam/audit.jsonl.
func DefaultPath() (string, error) {
	if dir := os.Getenv("XDG_STATE_HOME"); dir != "" && filepath.IsAbs(dir) {
		return filepath.Join(dir, "lagaam", "audit.jsonl"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find the audit log directory: %w", err)
	}
	return filepath.Join(home, ".local", "state", "lagaam", "audit.jsonl"), nil
}

// Open prepares the log at path: it creates the directory (0700) and the file (0600) and
// checks that the file can be locked and its last entry read, so a broken log fails at
// startup instead of on the first call.
func Open(path string) (*Log, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create audit log directory: %w", err)
	}
	l := &Log{path: path}
	f, err := l.lockedFile()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := lastHash(f); err != nil {
		return nil, fmt.Errorf("audit log %s: %w", path, err)
	}
	return l, nil
}

// Path returns the log file's path.
func (l *Log) Path() string { return l.path }

// Append chains e to the last entry and writes it durably. On error nothing was written
// (or, after a crash mid-write, a partial line that Verify reports as torn).
func (l *Log) Append(e Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := l.lockedFile()
	if err != nil {
		return err
	}
	defer f.Close() // also releases the lock

	prev, err := lastHash(f)
	if err != nil {
		return fmt.Errorf("audit log %s: %w", l.path, err)
	}
	e = clip(e)
	e.Prev = prev
	e.Time = e.Time.UTC()
	line, err := json.Marshal(e)
	if err != nil { // not reachable for these field types, but never panic on a request path
		return fmt.Errorf("encode audit entry: %w", err)
	}
	line = append(line, '\n')
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("write audit entry: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync audit log: %w", err)
	}
	return nil
}

func (l *Log) lockedFile() (*os.File, error) {
	f, err := os.OpenFile(l.path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	if err := lockFile(f); err != nil {
		_ = f.Close() // the earlier error is the one to report
		return nil, fmt.Errorf("lock audit log: %w", err)
	}
	return f, nil
}

func hashLine(line []byte) string {
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:])
}

// lastHash returns the hash of the file's last line (without its newline), or Genesis for
// an empty file. A last line without a newline (a torn write) still counts as the last line,
// so appending continues the chain and Verify reports the torn line.
func lastHash(f *os.File) (string, error) {
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	size := st.Size()
	if size == 0 {
		return Genesis, nil
	}
	// Read backwards in growing windows: entries are a few hundred bytes, so the first
	// window almost always holds the last line, however large the file is.
	for window := int64(4096); ; window *= 4 {
		n := min(window, size, maxLastLine)
		buf := make([]byte, n)
		if _, err := f.ReadAt(buf, size-n); err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		buf = bytes.TrimSuffix(buf, []byte("\n"))
		if i := bytes.LastIndexByte(buf, '\n'); i >= 0 {
			return hashLine(buf[i+1:]), nil
		}
		if n == size {
			return hashLine(buf), nil
		}
		if n == maxLastLine {
			return "", errors.New("last entry is larger than the 1 MiB limit")
		}
	}
}

func clip(e Entry) Entry {
	e.Session = clipString(e.Session, maxField)
	e.Agent = clipString(e.Agent, maxField)
	e.Action = clipString(e.Action, maxField)
	e.Region = clipString(e.Region, maxField)
	e.Decision = clipString(e.Decision, maxField)
	e.ApprovalID = clipString(e.ApprovalID, maxField)
	e.RequestID = clipString(e.RequestID, maxField)
	e.Resource = clipString(e.Resource, maxResource)
	if len(e.PolicyIDs) > 0 {
		ids := make([]string, 0, min(len(e.PolicyIDs), 16))
		for _, id := range e.PolicyIDs {
			if len(ids) == 16 {
				break
			}
			ids = append(ids, clipString(id, maxField))
		}
		e.PolicyIDs = ids
	}
	return e
}

func clipString(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	s = s[:limit]
	for len(s) > 0 && !utf8.ValidString(s) { // do not cut a multi-byte character in half
		s = s[:len(s)-1]
	}
	return s + "…"
}

// Decode parses one log line.
func Decode(line []byte) (Entry, error) {
	var e Entry
	if err := json.Unmarshal(line, &e); err != nil {
		return Entry{}, err
	}
	return e, nil
}

// Report is the result of a successful Verify.
type Report struct {
	Entries int
	Head    string // hash of the last line; Genesis for an empty log
}

// ChainError says where and why a log failed verification.
type ChainError struct {
	Line   int // 1-based
	Reason string
}

func (e *ChainError) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Reason) }

// Verify reads a whole log and checks every entry's link to the one before it.
func Verify(r io.Reader) (Report, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	rep := Report{Head: Genesis}
	for line := 1; ; line++ {
		raw, err := br.ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return rep, err
		}
		if len(raw) == 0 {
			return rep, nil
		}
		terminated := bytes.HasSuffix(raw, []byte("\n"))
		raw = bytes.TrimSuffix(raw, []byte("\n"))
		if !terminated {
			return rep, &ChainError{line, "the last line is not terminated (torn write)"}
		}
		e, derr := Decode(raw)
		if derr != nil {
			return rep, &ChainError{line, "not a valid entry: " + derr.Error()}
		}
		if e.Prev != rep.Head {
			return rep, &ChainError{line, fmt.Sprintf("prev is %s, but the previous line hashes to %s (entry edited, removed, inserted or reordered)", short(e.Prev), short(rep.Head))}
		}
		rep.Entries++
		rep.Head = hashLine(raw)
	}
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12] + "…"
	}
	return h
}
