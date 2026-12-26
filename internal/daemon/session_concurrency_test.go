package daemon

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
)

// TestUnlockLockNoStrandedKey is the regression guard for the unlock TOCTOU: under the
// OLD code, unlockWithUnwrapper released s.mu between opening the session (Unlock) and
// storing the key (setIdentityLocked). A concurrent Lock() in that window could set
// unlocked=false and nil the identity, after which setIdentityLocked stored a LIVE
// mlock'd key buffer into a session that reports LOCKED — a stranded, never-zeroized
// key. This test hammers unlock and lock from many goroutines and asserts the invariant:
//
//	if Locked() is true, then s.identity == nil (no live key in a locked session).
//
// Run under -race: it catches both the logical strand (invariant violation) and any data
// race on the s.identity field. With the one-lock unlock+store fix the invariant holds.
func TestUnlockLockNoStrandedKey(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	const ttl = 15 * time.Minute
	sess := NewSession(ttl).WithUnwrapper(stubUnwrapper(id))

	const (
		goroutines = 50
		iterations = 200
	)
	var wg sync.WaitGroup

	// Unlockers: repeatedly unwrap+unlock (the operation that stores the key).
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				_ = sess.unlockWithUnwrapper(ttl, "")
			}
		}()
	}
	// Lockers: repeatedly re-lock (the operation that nils + zeroizes the key).
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				sess.Lock()
			}
		}()
	}
	// Invariant checkers: under one lock, observe (locked, identity) atomically and assert
	// a locked session never holds a live key. Checking inside s.mu makes the observation
	// consistent — the fix guarantees the state pair is never torn.
	var violations int32
	var vmu sync.Mutex
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				sess.mu.Lock()
				strandedKey := sess.lockedLocked() && sess.identity != nil
				sess.mu.Unlock()
				if strandedKey {
					vmu.Lock()
					violations++
					vmu.Unlock()
				}
			}
		}()
	}
	wg.Wait()

	if violations != 0 {
		t.Fatalf("invariant violated: a locked session held a live identity (%d times) — unlock TOCTOU stranded a key", violations)
	}
}

// TestConcurrentUnlocksShareOneApproval: callers that unlock while a native approval is
// on screen must share it. Two prompts at once cancel each other on macOS ("Canceled by
// another authentication"), so without the sharing agents unlocking together all fail.
func TestConcurrentUnlocksShareOneApproval(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	const n = 4
	entered := make(chan struct{}, n)
	release := make(chan struct{})
	var approvals atomic.Int32
	sess := NewSession(time.Minute).WithUnwrapper(func(string) ([]byte, error) {
		approvals.Add(1)
		entered <- struct{}{}
		<-release
		return []byte(id.String() + "\n"), nil
	})

	errs := make(chan error, n)
	unlock := func() { errs <- sess.unlockWithUnwrapper(time.Minute, "") }
	go unlock()
	<-entered // the first approval is on screen
	for i := 1; i < n; i++ {
		go unlock()
	}
	select {
	case <-entered:
		t.Fatal("a second native approval started while one was in flight")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("a caller sharing the approval got %v, want nil", err)
		}
	}
	if sess.Locked() {
		t.Fatal("session must be unlocked after the shared approval")
	}
	// Shared, not merely serialized: callers that waited must not prompt afterwards.
	if got := approvals.Load(); got != 1 {
		t.Fatalf("%d callers caused %d native approvals, want 1", n, got)
	}
}

// TestUnwrapDoesNotJoinPresenceOnlyUnlock: a presence-only unlock opens the session
// WITHOUT the vault identity. An unwrap that shared its result would report success for
// a session whose file backend still has no key (`av setup` installing the unwrapper
// while a presence prompt is on screen).
func TestUnwrapDoesNotJoinPresenceOnlyUnlock(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	sess := NewSession(time.Minute).WithUnwrapper(stubUnwrapper(id))

	entered := make(chan struct{})
	release := make(chan struct{})
	presenceDone := make(chan error, 1)
	go func() {
		presenceDone <- sess.shareUnlock(unlockByPresence, func() error {
			close(entered)
			<-release
			sess.Unlock(time.Minute)
			return nil
		})
	}()
	<-entered // the presence-only prompt is on screen

	unwrapDone := make(chan error, 1)
	go func() { unwrapDone <- sess.unlockWithUnwrapper(time.Minute, "") }()
	select {
	case err := <-unwrapDone:
		if err != nil {
			t.Fatalf("unlockWithUnwrapper: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the unwrap waited for the presence-only unlock instead of unwrapping")
	}
	if _, err := sess.Identity(); err != nil {
		t.Fatalf("the unwrap must leave a usable identity, got %v", err)
	}
	close(release)
	if err := <-presenceDone; err != nil {
		t.Fatalf("presence unlock: %v", err)
	}
}

// TestSharedUnlockAfterLockAsksAgain: a flight is still in flight for a moment after it
// opened the session. A caller that arrives then, after a Lock, must not inherit that
// stale success — it would be told "unlocked" while the session is locked.
func TestSharedUnlockAfterLockAsksAgain(t *testing.T) {
	sess := NewSession(time.Minute)
	opened := make(chan struct{})
	release := make(chan struct{})
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- sess.shareUnlock(unlockByPresence, func() error {
			sess.Unlock(time.Minute)
			close(opened)
			<-release // the tail of the flight: the session is open, the flight is not over
			return nil
		})
	}()
	<-opened
	sess.Lock()

	var asked atomic.Int32
	lateDone := make(chan error, 1)
	go func() {
		lateDone <- sess.shareUnlock(unlockByPresence, func() error {
			asked.Add(1)
			sess.Unlock(time.Minute)
			return nil
		})
	}()
	time.Sleep(100 * time.Millisecond) // let the late caller join the first flight
	close(release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first unlock: %v", err)
	}
	if err := <-lateDone; err != nil {
		t.Fatalf("late unlock: %v", err)
	}
	if sess.Locked() {
		t.Fatal("the late caller was told \"unlocked\" while the session is locked")
	}
	if got := asked.Load(); got != 1 {
		t.Fatalf("the late caller asked %d times, want 1", got)
	}
}
