package daemon

import (
	"crypto/subtle"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"golang.org/x/sync/singleflight"

	"github.com/beshkenadze/agentvault/internal/redact"
)

// Session holds the secret values issued since unlock. It builds the redactor used by
// the scrub service and expires after a TTL. Safe for concurrent use.
//
// Phase 5: a session has an explicit unlock state. A fresh NewSession is LOCKED until
// Unlock is called; while locked (or once the unlock TTL elapses) the redactor/matcher
// mask nothing and the session is treated as closed. Unlock opens it for a TTL; Lock
// (av lock / auto-lock) and TTL expiry both re-lock and clear issued values.
//
// Phase 6 (memguard-style at-rest protection): issued values are held in lockedValue
// buffers — the bytes are mlocked (no swap) on Issue and ZEROIZED (overwritten with
// zeros, then munlocked) on Lock / expiry-driven clear / re-issue. This protects the
// canonical AT-REST stored value.
//
// DOCUMENTED LIMITATION (scope honesty): the redactor's Matcher needs CLEARTEXT to
// build its masking forms, so Redactor()/Matcher() read each buffer's String() into a
// transient normal-Go-memory copy while building redact.Secret. Those transient
// cleartext FORMS (and the derived encodings the matcher generates) are NOT protected —
// protecting every transient copy is out of scope because the masker fundamentally
// needs cleartext to match. memguard here protects the at-rest session values, not the
// matcher's transient working set.
//
// Phase 7 (Enclave-coupled vault key): the session can also hold the UNWRAPPED age
// identity that the file backend decrypts/encrypts the vault with. The unwrapper is the
// Secure-Enclave Unwrap (a Touch ID), so a single unlock prompt covers BOTH opening the
// session AND unwrapping the key — unwrap IS the presence proof. The identity lives as
// RAW BYTES in a lockedValue (mlock + zeroize) and is parsed to an age.Identity ON
// DEMAND. It is overwritten (not merely dropped) on every lock path via
// destroyIssuedLocked, so a daemon compromise AFTER lock cannot decrypt the vault: the
// key only exists in memory inside the unlocked window.
//
// DOCUMENTED LIMITATION (scope honesty, mirrors the issued-value matcher-forms note
// above): only the AT-REST raw bytes get mlock+zeroize. Identity() parses those bytes and
// RETURNS a live *age.X25519Identity to the agefile backend per operation — that parsed
// handle is normal GC-managed heap (swappable, NOT mlock'd, NOT zeroized). It is transient
// working memory for one decrypt/encrypt, never stored back; unlike issued values whose
// cleartext only appears transiently inside Redactor/Matcher and is never handed out, the
// parsed identity IS handed out, so the at-rest guarantee covers the stored bytes, not the
// per-call parsed key.
type Session struct {
	ttl time.Duration
	now func() time.Time

	unlocking singleflight.Group // the native approval in flight, shared by concurrent unlocks

	mu        sync.Mutex
	unlocked  bool // fresh sessions are locked until Unlock
	deadline  time.Time
	issued    map[string]*lockedValue             // logical name -> protected value (mlock + zeroize)
	det       redact.Detector                     // optional gitleaks detector for layer 2
	unwrapper func(reason string) ([]byte, error) // optional Enclave Unwrap (Touch ID) yielding raw identity bytes
	identity  *lockedValue                        // unwrapped age identity bytes (mlock + zeroize); nil while locked
	kept      map[string]*lockedValue             // key material a backend unlocked for this session (KeySlot)
	opens     uint64                              // sessions opened so far; tells a shared unlock whether one opened after it asked
	expiry    *time.Timer                         // ends the session at its deadline even when nobody asks (armExpiryLocked)
}

// NewSession returns a LOCKED session with the given default TTL. The session must be
// opened with Unlock before issued values are honored.
func NewSession(ttl time.Duration) *Session {
	return &Session{ttl: ttl, now: time.Now, issued: map[string]*lockedValue{}}
}

// WithDetector sets the gitleaks detector used by the scrub redactor.
func (s *Session) WithDetector(d redact.Detector) *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.det = d
	return s
}

// WithUnwrapper sets the Secure-Enclave Unwrap (a Touch ID) that yields the raw age
// identity bytes on unlock. Wiring an unwrapper makes unlock UNWRAP the vault key as its
// presence proof (see unlockWithUnwrapper); leaving it unset keeps the plain
// presence-prompt unlock. Mirrors WithDetector's lock + return-self style.
func (s *Session) WithUnwrapper(f func(reason string) ([]byte, error)) *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unwrapper = f
	return s
}

// HasUnwrapper reports whether an Enclave unwrapper is wired, so the server can choose
// the unwrap-as-presence unlock path over the plain presence prompt.
func (s *Session) HasUnwrapper() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unwrapper != nil
}

// destroyIssuedLocked zeroizes (and munlocks) every protected buffer, then resets the
// map. SSOT for every clear path (Unlock / Issue-into-closed / Lock): a value is never
// merely dropped, it is overwritten. Caller must hold s.mu.
//
// The unwrapped vault identity is cleared here too, so it rides the SAME SSOT as issued
// values: Lock, the Unlock stale-clear, and Issue-into-closed all ZEROIZE the key — it
// is overwritten, never merely dropped — so a daemon compromise after lock cannot
// decrypt the vault. (unlockWithUnwrapper repopulates it right after Unlock's clear.)
func (s *Session) destroyIssuedLocked() {
	for _, lv := range s.issued {
		lv.Destroy()
	}
	s.issued = map[string]*lockedValue{}
	if s.identity != nil {
		s.identity.Destroy()
		s.identity = nil
	}
	for name, lv := range s.kept {
		lv.Destroy()
		delete(s.kept, name)
	}
}

// KeySlot is a place in the session for key material a backend unlocked on its own
// (Bitwarden's vault key, after the Bitwarden app's Touch ID). The key lives and dies
// with the session: every lock path zeroizes it (destroyIssuedLocked), an expired
// session does not hand it out, and a new session starts without it. A backend key can
// so never be used outside the approval that opened the session.
type KeySlot struct {
	s    *Session
	name string
}

// KeySlot returns the slot called name.
func (s *Session) KeySlot(name string) *KeySlot { return &KeySlot{s: s, name: name} }

// Get returns a copy of the kept key, or nil when none is kept, and the Epoch of the
// open session. Epoch 0 is a closed session: nothing can be kept then, so the backend
// should not unlock.
func (k *KeySlot) Get() (key []byte, epoch uint64) {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	epoch = k.s.epochLocked()
	if epoch == 0 {
		return nil, 0
	}
	if lv := k.s.kept[k.name]; lv != nil {
		return []byte(lv.String()), epoch
	}
	return nil, epoch
}

// Put keeps a copy of key until the session ends, if the session numbered epoch is
// still the open one. Otherwise it keeps nothing and reports false: a key unlocked for
// one session never enters another.
func (k *KeySlot) Put(epoch uint64, key []byte) bool {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	if epoch == 0 || k.s.epochLocked() != epoch {
		return false
	}
	k.dropLocked()
	if k.s.kept == nil {
		k.s.kept = map[string]*lockedValue{}
	}
	k.s.kept[k.name] = newLockedValue(string(key))
	return true
}

// Drop zeroizes the kept key if it is still key and the session numbered epoch is still
// the open one. A request that failed with an old key so cannot drop the key that
// replaced it, in this session or a later one.
func (k *KeySlot) Drop(epoch uint64, key []byte) {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	if epoch == 0 || k.s.epochLocked() != epoch {
		return
	}
	if lv := k.s.kept[k.name]; lv != nil && subtle.ConstantTimeCompare([]byte(lv.String()), key) == 1 {
		k.dropLocked()
	}
}

func (k *KeySlot) dropLocked() {
	if lv := k.s.kept[k.name]; lv != nil {
		lv.Destroy()
		delete(k.s.kept, k.name)
	}
}

// Unlock opens the session for the given TTL: it marks the session unlocked, sets the
// deadline to now+ttl, and clears (zeroizing) any stale values left from a
// previously-expired window so they cannot resurface.
func (s *Session) Unlock(ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unlockLocked(ttl)
}

// unlockLocked is the body of Unlock for callers that already hold s.mu: it clears
// (zeroizing) any stale values, marks the session unlocked, and sets the deadline. It
// lets unlockWithUnwrapper fold open-and-store into ONE critical section. Caller must
// hold s.mu.
func (s *Session) unlockLocked(ttl time.Duration) {
	s.destroyIssuedLocked()
	s.unlocked = true
	s.deadline = s.now().Add(ttl)
	s.opens++
	s.armExpiryLocked()
}

// armExpiryLocked (re)starts the timer that ends the session at its deadline. Without
// it an expired session is closed only when somebody asks (lockedLocked), so an idle
// daemon would keep the vault identity, backend keys and issued values in memory after
// the window they were approved for. Caller must hold s.mu.
func (s *Session) armExpiryLocked() {
	d := s.deadline.Sub(s.now())
	if s.expiry == nil {
		s.expiry = time.AfterFunc(d, s.expire)
		return
	}
	s.expiry.Reset(d)
}

// expire is the timer's end of the session: the same zeroizing clear as Lock.
func (s *Session) expire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unlocked {
		return
	}
	if !s.expiredLocked() {
		s.armExpiryLocked() // the deadline moved: Issue refreshes it
		return
	}
	s.unlocked = false
	s.destroyIssuedLocked()
}

// Locked reports whether the session is closed: never unlocked, explicitly locked, or
// past its unlock deadline (expiry re-locks).
func (s *Session) Locked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lockedLocked()
}

func (s *Session) lockedLocked() bool { return !s.unlocked || s.expiredLocked() }

// Status reports whether the session is locked and, if unlocked and not expired, the
// time remaining until it re-locks. It NEVER returns issued values.
func (s *Session) Status() (locked bool, remaining time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lockedLocked() {
		return true, 0
	}
	return false, s.deadline.Sub(s.now())
}

// Issue records a name->value pair into an open session, refreshing the deadline.
//
// Defense-in-depth: a value is NEVER written into a locked or expired session, even if
// a caller forgets the Locked() guard. If the session is closed Issue is a no-op (and
// it clears any stale values from a just-expired window so they cannot resurface). This
// self-defense backstops the resolver's normal-tier guard and guarantees a locked
// session can hold no maskable secret.
func (s *Session) Issue(name, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.issueLocked(name, value)
}

// issueLocked is the body of Issue. It reports whether the value was recorded. Caller
// must hold s.mu.
func (s *Session) issueLocked(name, value string) bool {
	if s.lockedLocked() {
		s.destroyIssuedLocked() // zeroize+drop stale values; do not record into a closed session
		return false
	}
	if prior := s.issued[name]; prior != nil {
		prior.Destroy() // zeroize the buffer being replaced — never leak it
	}
	s.issued[name] = newLockedValue(value)
	s.deadline = s.now().Add(s.ttl) // the expiry timer sees the new deadline when it fires
	return true
}

// Epoch returns the number of the open session, or 0 while the session is closed. Every
// unlock opens a session with a new number, so two equal non-zero epochs mean that no
// lock and no new unlock happened in between.
func (s *Session) Epoch() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epochLocked()
}

func (s *Session) epochLocked() uint64 {
	if s.lockedLocked() {
		return 0
	}
	return s.opens
}

// IssueIn is Issue for a value that was requested in the session numbered epoch: it
// records the value only while that session is still the open one, and reports whether
// it did. A caller that gets false must not hand the value out: nothing would mask it.
func (s *Session) IssueIn(epoch uint64, name, value string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if epoch == 0 || s.epochLocked() != epoch {
		return false
	}
	return s.issueLocked(name, value)
}

// Expired reports whether the session's TTL has elapsed.
func (s *Session) Expired() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expiredLocked()
}

func (s *Session) expiredLocked() bool { return !s.now().Before(s.deadline) }

// Redactor returns a redactor over the currently-valid issued values (empty if the
// session is locked or expired, so a closed session masks nothing).
func (s *Session) Redactor() *redact.Redactor {
	s.mu.Lock()
	defer s.mu.Unlock()
	var secrets []redact.Secret
	if !s.lockedLocked() {
		for name, lv := range s.issued {
			// Transient cleartext: lv.String() copies into normal Go memory only for the
			// span of building the redact.Secret (the documented matcher-forms limitation).
			secrets = append(secrets, redact.Secret{Name: name, Value: lv.String()})
		}
	}
	return redact.NewRedactor(secrets, redact.Options{Detector: s.det})
}

// Matcher returns the exact-match matcher over the currently-valid issued values
// (empty if the session is locked or expired). It mirrors Redactor but returns the
// layer-2 streaming matcher for use with redact.NewStreamRedactor, so a secret split
// across scrub chunks is still masked. NOTE: the STREAMING tier masks by EXACT-MATCH
// over session values only (split-safe); the gitleaks Detector tier is layered on top
// per flushed region in the scrub handler (see Session.Detector + server.go).
func (s *Session) Matcher() *redact.Matcher {
	s.mu.Lock()
	defer s.mu.Unlock()
	var secrets []redact.Secret
	if !s.lockedLocked() {
		for name, lv := range s.issued {
			// Transient cleartext (documented matcher-forms limitation): see Redactor.
			secrets = append(secrets, redact.Secret{Name: name, Value: lv.String()})
		}
	}
	return redact.NewMatcher(secrets)
}

// Detector returns the session's layer-2 gitleaks detector for the scrub net, or nil
// when the session is locked/expired or no detector was wired. A nil return means the
// scrub path masks nothing via the detector tier — so a locked session masks nothing
// (neither exact-match issued values nor gitleaks findings).
func (s *Session) Detector() redact.Detector {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lockedLocked() {
		return nil
	}
	return s.det
}

// Lock re-locks the session and ZEROIZES + clears all issued values (used by av lock /
// TTL expiry / Phase 5 auto-lock / rate-limit force-relock). Each protected buffer is
// overwritten with zeros and munlocked — the secret is destroyed, not merely dropped.
// destroyIssuedLocked also zeroizes the unwrapped vault identity on this path.
func (s *Session) Lock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unlocked = false
	s.destroyIssuedLocked()
}

// Identity parses and returns the unwrapped age identity the file backend decrypts and
// encrypts the vault with. Structurally this satisfies agefile.IdentitySource (fetched
// per operation), so the key can live HERE and be zeroized on lock rather than held by
// the backend — we intentionally do NOT import agefile to keep the dependency one-way.
//
// It returns ErrLocked when the session is closed or holds no key, so a locked session
// cannot decrypt the vault. The identity is held as RAW BYTES and parsed ON DEMAND (not
// cached as a parsed age.Identity): the at-rest raw bytes get mlock+zeroize, but the
// parsed *age.X25519Identity returned here is NOT zeroized — it is transient working
// memory on normal GC-managed heap, handed to the agefile backend for one operation
// (documented limitation; the at-rest guarantee covers the stored bytes, not this
// per-call parsed handle).
func (s *Session) Identity() (age.Identity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lockedLocked() || s.identity == nil {
		return nil, ErrLocked
	}
	ids, err := age.ParseIdentities(strings.NewReader(s.identity.String()))
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, ErrLocked
	}
	return ids[0], nil
}

// setIdentityLocked stores the unwrapped identity bytes in a fresh protected buffer
// (mlock + zeroize), destroying any prior buffer first so a replaced key is overwritten,
// never leaked. Caller must hold s.mu.
func (s *Session) setIdentityLocked(b []byte) {
	if s.identity != nil {
		s.identity.Destroy()
	}
	s.identity = newLockedValue(string(b))
}

// unwrapAndOpen opens the session by UNWRAPPING the vault key — the unwrap (a
// Touch ID via the Secure Enclave) IS the presence proof, so one biometric covers both
// session-open and key material. The unwrap runs FIRST: if it errors (e.g. the user
// denied the prompt), the session stays LOCKED and we surface the error unchanged, so a
// denied unwrap is a denied unlock.
//
// Locking discipline (closes a TOCTOU): the slow unwrap (a Touch ID prompt) runs
// OUTSIDE s.mu — we deliberately do not hold the lock across a blocking biometric. But
// the open-then-store is ONE critical section: we take s.mu once, unlockLocked (clear
// stale + open), then setIdentityLocked (store the key), and release. Folding both under
// a single lock means a concurrent Lock() can never interleave between opening the
// session and storing the key — the prior code released s.mu between Unlock and the store,
// letting a Lock() in that window re-lock + nil the identity so the subsequent store
// stranded a LIVE mlock'd key in a session reporting LOCKED (never zeroized until a later
// lock). There is now no state where a locked session holds a live identity.
func (s *Session) unwrapAndOpen(ttl time.Duration, reason string) error {
	b, err := s.unwrapper(reason) // Touch ID — OUTSIDE the lock (do not hold s.mu during a slow prompt)
	if err != nil {
		return err // failed unwrap: session stays locked, nothing set
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unlockLocked(ttl)    // open + clear stale, atomically...
	s.setIdentityLocked(b) // ...then store the key — no concurrent Lock can interleave
	return nil
}

// unlockWithUnwrapper is unwrapAndOpen with one native approval shared by concurrent
// callers (shareUnlock). reason is the text of the approval prompt; callers that share
// an approval see the reason of the first one.
func (s *Session) unlockWithUnwrapper(ttl time.Duration, reason string) error {
	return s.shareUnlock(unlockByUnwrap, func() error { return s.unwrapAndOpen(ttl, reason) })
}

// The two ways to open a session. They never share an approval: only the unwrap stores
// the vault identity, so an unwrap that joined a presence-only unlock would report
// success for a session with no key.
const (
	unlockByUnwrap   = "unwrap"
	unlockByPresence = "presence"
)

// shareUnlock runs fn — a blocking native approval that, on success, opens the session
// through unlockLocked — unless one of the same kind is already in flight; then it waits
// for that one and returns its result. Two native prompts at once cancel each other
// ("Canceled by another authentication"), so agents that unlock at the same moment must
// share one prompt instead of all failing.
//
// A shared success counts only if the session opened AFTER this caller asked. A flight
// is still in flight for a moment after it opened the session, and a
// caller that joins it then — after a Lock that followed the open — would otherwise be
// told "unlocked" while the session is locked. That caller asks again.
func (s *Session) shareUnlock(kind string, fn func() error) error {
	for {
		before := s.openCount()
		_, err, _ := s.unlocking.Do(kind, func() (any, error) { return nil, fn() })
		if err != nil || s.openCount() != before {
			return err
		}
	}
}

func (s *Session) openCount() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opens
}
