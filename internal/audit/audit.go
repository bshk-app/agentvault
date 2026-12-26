// Package audit is AgentVault's append-only audit log of dangerous touches: every
// issuance, unlock, lock, rate-limit alert, and denied access produces ONE JSONL
// entry. SECURITY (structural): an Event carries names/tiers/profiles/reasons ONLY —
// there is NO value field, so a secret value can never be written here by construction.
package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// Event is one audit entry. The fields are metadata ONLY (names, tiers, profiles,
// reasons). There is DELIBERATELY no value field: the no-secret guarantee is
// structural, not just convention, so no caller can ever record a secret value.
type Event struct {
	Time    string `json:"time"`
	Kind    string `json:"kind"`              // issue | unlock | lock | alert | denied | add | rm | sops_unwrap | sops_keygen | sops_put | sops_rm
	Name    string `json:"name,omitempty"`    // logical secret name (never the value)
	Tier    string `json:"tier,omitempty"`    // normal | dangerous
	Profile string `json:"profile,omitempty"` // av run profile
	Detail  string `json:"detail,omitempty"`  // secret-free reason (e.g. rate-limit text)
}

// Logger is the audit sink the daemon injects. Tests use a buffer-backed logger; the
// real daemon uses a FileLogger. The default is NopLogger so existing behavior is
// unchanged until a real logger is wired.
type Logger interface {
	Log(Event)
}

// NopLogger discards every event. It is the default sink (audit off) so existing
// tests and call sites need no change.
type NopLogger struct{}

// Log discards the event.
func (NopLogger) Log(Event) {}

// The log is kept in files of at most MaxFileBytes. A full file becomes path.1, the
// earlier path.1 becomes path.2, and so on; the file that would become
// path.(KeptFiles+1) is deleted. At the measured rate (about 40 KB a day, 100 KB on a
// busy day) one file holds several months, and the whole set more than a year.
const (
	MaxFileBytes = 10 << 20
	KeptFiles    = 5
)

// FileLogger appends audit events to a file, one JSON object per line, and rotates the
// file by size. Safe for concurrent use. Each event goes to the file that is at path and
// counts that file's size, so two daemons that share a log keep its limit. They do not
// lock the log: two rotations at the same instant are not made safe against each other.
type FileLogger struct {
	mu     sync.Mutex
	f      *os.File
	path   string
	size   int64 // bytes in f
	closed bool
	max    int64
	keep   int
	now    func() time.Time            // injectable clock for deterministic tests
	rename func(from, to string) error // os.Rename; tests make it fail
}

// NewFileLogger opens (or creates) the audit log at path in append mode, mode 0600.
func NewFileLogger(path string) (*FileLogger, error) {
	return newFileLogger(path, MaxFileBytes, KeptFiles)
}

func newFileLogger(path string, max int64, keep int) (*FileLogger, error) {
	l := &FileLogger{path: path, max: max, keep: keep, now: time.Now, rename: os.Rename}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *FileLogger) open() error {
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.f, l.size = f, st.Size()
	return nil
}

// Log appends one event. A write error is dropped: auditing never blocks brokering.
func (l *FileLogger) Log(e Event) {
	if e.Time == "" {
		e.Time = l.now().UTC().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	line = append(line, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	// No file to write to (open fails): this event is dropped, the next one tries again.
	if l.f != nil && !l.atPath() {
		_ = l.f.Close() // another daemon rotated the log, or the file was removed
		l.f = nil
	}
	if l.f == nil && l.open() != nil {
		return
	}
	if l.size > 0 && l.size+int64(len(line)) > l.max {
		l.rotate()
		if l.open() != nil {
			return
		}
	}
	n, _ := l.f.Write(line)
	l.size += int64(n)
}

// atPath reports whether the open file is the one that is at path now. It also reads
// the size of the file: another daemon can write to the same log.
func (l *FileLogger) atPath() bool {
	open, err := l.f.Stat()
	if err != nil {
		return false
	}
	l.size = open.Size()
	now, err := os.Stat(l.path)
	return err == nil && os.SameFile(open, now)
}

// rotate makes the full file path.1; Log then opens an empty one. If the renames fail,
// the log goes on in the file that is at path and the next event tries again. Caller
// must hold l.mu.
func (l *FileLogger) rotate() {
	_ = l.f.Close() // before the rename: Windows does not rename an open file
	l.f = nil
	l.shift()
}

// shift makes path.1 free and renames path to it. The files path.1 … move up one number
// only as far as the first free number, so a rotation that is tried again (the last
// rename failed) drops nothing. With no free number the move replaces path.(keep): that
// file is the one that is dropped. It stops at the first error.
func (l *FileLogger) shift() {
	numbered := func(n int) string { return fmt.Sprintf("%s.%d", l.path, n) }
	top := l.keep
	for n := 1; n < l.keep; n++ {
		if _, err := os.Lstat(numbered(n)); os.IsNotExist(err) {
			top = n
			break
		}
	}
	for n := top - 1; n >= 1; n-- {
		if err := l.rename(numbered(n), numbered(n+1)); err != nil {
			return
		}
	}
	_ = l.rename(l.path, numbered(1))
}

// Close closes the file. Later events are dropped.
func (l *FileLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}
