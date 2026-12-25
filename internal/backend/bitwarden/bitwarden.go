// Package bitwarden implements a read-only Backend for Bitwarden and Vaultwarden.
//
// With the Bitwarden Desktop app on the machine, avd reads the vault Desktop keeps on
// disk (vault.go) and decrypts it with the user key Desktop returns after Touch ID
// (desktop.go). Nothing else is installed or signed in. The key stays in memory until
// Lock, which avd calls when its own session ends.
//
// Without Desktop, the backend shells out to the Bitwarden Password Manager CLI:
// `bw get <object> <id-or-search> --raw --nointeraction`, with the user's own bw
// server/login/unlock state.
//
// SECURITY: AgentVault never handles the master password. A resolved value is returned
// only in Secret.Value. Errors carry the locator, the account email, and diagnostics,
// never a value, a key, or ciphertext.
package bitwarden

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/beshkenadze/agentvault/internal/backend"
)

// runner runs the `bw` CLI with args and returns its stdout (or an error). It is
// injected so tests can mock bw without the binary; production uses bwExec.
type runner func(args ...string) ([]byte, error)

// KeyStore keeps the vault key for as long as avd's session is open, and no longer.
// avd's Session provides it (daemon.KeySlot).
type KeyStore interface {
	// Get returns a copy of the kept key, or nil when none is kept, and the number of
	// avd's open session. 0 means avd is locked.
	Get() (key []byte, session uint64)
	// Put keeps a copy of key if session is still avd's open session. Otherwise it keeps
	// nothing and reports false.
	Put(session uint64, key []byte) bool
	// Drop forgets the kept key if it is still key and session is still avd's open session.
	Drop(session uint64, key []byte)
}

var errSessionClosed = errors.New("avd is locked: run `av unlock`, then retry")

// Backend resolves secrets from Bitwarden Desktop's vault, or through the bw runner
// when Desktop is not on the machine.
type Backend struct {
	run runner

	// The Desktop path. A nil load turns it off, so bw is always used.
	load   func() (desktopState, error)        // Desktop's data.json; errNoDesktop when absent
	unlock func(userID string) ([]byte, error) // the user key, after Touch ID
	keys   KeyStore

	opMu sync.Mutex // serializes unlocks so concurrent resolves share one Touch ID
}

// New returns a Backend that reads Bitwarden Desktop's vault, keeping its key in keys,
// and falls back to the real `bw` binary.
func New(keys KeyStore) *Backend {
	b := &Backend{run: bwExec}
	// BW_SESSION in avd's environment is the user's own bw setup: keep using it.
	if os.Getenv("BW_SESSION") == "" {
		b.load = func() (desktopState, error) { return loadDesktopState(desktopDataPaths()) }
		b.unlock = desktopUnlock
		b.keys = keys
	}
	return b
}

// NewWithRunner returns a bw-only Backend driven by the injected runner (for tests).
func NewWithRunner(run runner) *Backend {
	return &Backend{run: run}
}

// bwExec is the production runner: it runs `bw <args...>` via os/exec and returns
// stdout with the trailing newline trimmed. exec.Command(...).Output() captures stderr
// in *exec.ExitError.Stderr, which Resolve inspects to classify not-found.
func bwExec(args ...string) ([]byte, error) {
	out, err := exec.Command("bw", args...).Output()
	if err != nil {
		return nil, err
	}
	return []byte(strings.TrimRight(string(out), "\n")), nil
}

// Resolve maps the av:// locator (everything after "av://bw/") to a `bw get` call.
// The locator is "<object>/<id-or-search>", where object is one of password, username,
// uri, totp, or notes. The id/search portion is the verbatim remainder and may contain
// slashes. Full `item` JSON is deliberately unsupported in v1 because partial values
// inside the returned JSON would not be guaranteed to exact-match-redact if printed
// separately by a child process.
func (b *Backend) Resolve(locator string) (backend.Secret, error) {
	object, target, ok := strings.Cut(locator, "/")
	if !ok || object == "" || target == "" {
		return backend.Secret{}, fmt.Errorf("bitwarden: malformed locator %q (want <object>/<id-or-search>)", locator)
	}
	if !allowedObject(object) {
		return backend.Secret{}, fmt.Errorf("bitwarden: unsupported object %q (want password|username|uri|totp|notes)", object)
	}

	if b.load != nil {
		st, err := b.load()
		switch {
		case err == nil:
			val, err := b.resolveDesktop(st, object, target)
			if err != nil {
				return backend.Secret{}, fmt.Errorf("bitwarden %s %s: %w", object, target, err)
			}
			return backend.Secret{Value: val}, nil
		case !errors.Is(err, errNoDesktop):
			return backend.Secret{}, fmt.Errorf("bitwarden: %w", err)
		}
	}

	out, err := b.run("get", object, target, "--raw", "--nointeraction")
	if err != nil {
		if isNotFound(err) {
			return backend.Secret{}, fmt.Errorf("bw get %s %s: %w", object, target, backend.ErrNotFound)
		}
		return backend.Secret{}, fmt.Errorf("bw get %s %s: %w", object, target, redactExec(err))
	}
	return backend.Secret{Value: strings.TrimRight(string(out), "\n")}, nil
}

// resolveDesktop reads one field of one item from the vault Desktop keeps for its
// active account.
func (b *Backend) resolveDesktop(st desktopState, object, target string) (string, error) {
	userID, email, err := st.activeAccount()
	if err != nil {
		return "", err
	}
	key, session, err := b.userKey(userID)
	if err != nil {
		return "", err
	}
	defer clear(key)
	// Getting the key can take a minute (a Touch ID prompt, this resolve's or another's),
	// and Desktop can sync meanwhile: read the vault as it is now.
	if st, err = b.load(); err != nil {
		return "", err
	}
	if now, _, err := st.activeAccount(); err != nil || now != userID {
		b.dropKey(session, userID, key)
		return "", errors.New("the Bitwarden app switched accounts during the unlock: try again")
	}
	v := &vault{st: st, userID: userID, account: email, userKey: key}
	defer v.close()
	it, err := v.find(target)
	if err == nil {
		var val string
		if val, err = v.field(it, object); err == nil {
			return val, nil
		}
	}
	if errors.Is(err, errIntegrity) {
		b.dropKey(session, userID, key) // it no longer opens this vault: ask Desktop again next time
	}
	return "", err
}

// keyEntry is what the key store keeps: "<userID>\x00<key>", so that a key of another
// account is not reused.
func keyEntry(userID string, key []byte) []byte {
	return append([]byte(userID+"\x00"), key...)
}

// dropKey forgets key if it is still the kept one. A resolve that failed with an old
// key must not drop the key that another resolve got from Desktop since.
func (b *Backend) dropKey(session uint64, userID string, key []byte) {
	entry := keyEntry(userID, key)
	defer clear(entry)
	b.keys.Drop(session, entry)
}

// userKey returns a copy of the account's user key and the number of avd's session it
// belongs to, asking Desktop for a Touch ID unlock when the session holds no key. The
// caller must zero the copy.
func (b *Backend) userKey(userID string) (key []byte, session uint64, err error) {
	// The resolve belongs to the session that is open now. It can wait behind another
	// resolve's Touch ID prompt; if avd locked meanwhile it must not prompt, also when
	// a new session is open by then.
	kept, began := b.keys.Get()
	clear(kept)
	if began == 0 {
		return nil, 0, errSessionClosed
	}
	b.opMu.Lock()
	defer b.opMu.Unlock()

	prefix := keyEntry(userID, nil)
	kept, session = b.keys.Get()
	if session != began {
		clear(kept)
		return nil, 0, errSessionClosed
	}
	if key, ok := bytes.CutPrefix(kept, prefix); ok {
		return key, session, nil
	}
	clear(kept)

	key, err = b.unlock(userID)
	if err != nil {
		return nil, session, err
	}
	entry := keyEntry(userID, key)
	defer clear(entry)
	// The key belongs to the session the unlock began in: if avd locked during the
	// Touch ID prompt, it is thrown away, also when a new session is open by now.
	if !b.keys.Put(session, entry) {
		clear(key)
		return nil, session, errSessionClosed
	}
	return key, session, nil
}

// List is metadata-only and not load-bearing for resolve, so v1 returns an empty list.
func (b *Backend) List(prefix string) ([]backend.Meta, error) {
	return nil, nil
}

func allowedObject(object string) bool {
	switch object {
	case "password", "username", "uri", "totp", "notes":
		return true
	default:
		return false
	}
}

// isNotFound reports whether a bw failure means "no such item/field" (→ ErrNotFound)
// rather than auth, locked-vault, multiple-match, transport, or server errors.
func isNotFound(err error) bool {
	msgs := []string{err.Error()}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		msgs = append(msgs, string(ee.Stderr))
	}
	for _, msg := range msgs {
		for _, line := range strings.Split(msg, "\n") {
			if strings.ToLower(strings.TrimSpace(line)) == "not found." {
				return true
			}
		}
	}
	return false
}

// redactExec returns an error safe to wrap: for an *exec.ExitError it surfaces bw's
// stderr diagnostics instead of the bare "exit status N" while never reading stdout.
func redactExec(err error) error {
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(ee.Stderr)))
	}
	return err
}

// compile-time check that Backend satisfies the interface.
var _ backend.Backend = (*Backend)(nil)
