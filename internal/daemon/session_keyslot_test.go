package daemon

import (
	"bytes"
	"testing"
	"time"
)

// A backend key lives and dies with the session that it was unlocked in.
func TestKeySlotEndsWithTheSession(t *testing.T) {
	s := NewSession(time.Minute)
	now := time.Unix(1_000_000, 0)
	s.now = func() time.Time { return now }
	slot := s.KeySlot("bw")
	want := []byte("vault-key")

	if key, epoch := slot.Get(); key != nil || epoch != 0 {
		t.Fatalf("locked session: Get = %q, epoch %d, want nothing and 0", key, epoch)
	}
	if slot.Put(0, want) || slot.Put(1, want) {
		t.Fatal("Put into a session that was never unlocked kept the key")
	}

	s.Unlock(time.Minute)
	key, first := slot.Get()
	if key != nil || first == 0 {
		t.Fatalf("fresh session: Get = %q, epoch %d, want nothing and a session number", key, first)
	}
	if !slot.Put(first, want) {
		t.Fatal("Put into the open session refused")
	}
	got, _ := slot.Get()
	if !bytes.Equal(got, want) {
		t.Fatalf("Get = %q, want %q", got, want)
	}
	got[0] = 'X' // a copy: the caller may zero it
	if again, _ := slot.Get(); !bytes.Equal(again, want) {
		t.Fatal("Get handed out the stored buffer, not a copy")
	}
	if other, _ := s.KeySlot("other").Get(); other != nil {
		t.Fatal("slots share a key")
	}

	s.Lock()
	if key, epoch := slot.Get(); key != nil || epoch != 0 {
		t.Fatalf("after Lock: Get = %q, epoch %d, want nothing and 0", key, epoch)
	}
	s.Unlock(time.Minute)
	key, second := slot.Get()
	if key != nil {
		t.Fatal("the key of the locked session came back in the next one")
	}
	if second == first {
		t.Fatal("a new session has the number of the previous one")
	}
	// A key that was asked for in the first session arrives now: it must not enter.
	if slot.Put(first, want) {
		t.Fatal("a key unlocked for a previous session entered the open one")
	}
	if key, _ := slot.Get(); key != nil {
		t.Fatal("a refused Put left a key")
	}

	// Expiry closes the session without a Lock call: the key must not be handed out,
	// and the next session must start without it.
	slot.Put(second, want)
	now = now.Add(2 * time.Minute)
	if key, epoch := slot.Get(); key != nil || epoch != 0 {
		t.Fatalf("expired session: Get = %q, epoch %d, want nothing and 0", key, epoch)
	}
	if slot.Put(second, want) {
		t.Fatal("Put into an expired session kept the key")
	}
	s.Unlock(time.Minute)
	key, third := slot.Get()
	if key != nil || third == 0 {
		t.Fatalf("session after an expired one: Get = %q, epoch %d, want nothing and open", key, third)
	}

	slot.Put(third, want)
	slot.Drop(second, want) // a request left over from an earlier session
	if key, _ := slot.Get(); key == nil {
		t.Fatal("Drop for a previous session dropped the key of the open one")
	}
	slot.Drop(third, []byte("the key that was kept before")) // a request that failed with an older key
	if key, _ := slot.Get(); key == nil {
		t.Fatal("Drop of an older key dropped the key that replaced it")
	}
	slot.Drop(third, want)
	if key, _ := slot.Get(); key != nil {
		t.Fatal("Drop left the key")
	}
}

// sessionState reads the fields directly: an accessor would hide a lazy cleanup.
func sessionState(s *Session) (unlocked bool, kept, issued int, identity bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unlocked, len(s.kept), len(s.issued), s.identity != nil
}

// openWithKeys opens s with a vault identity and a backend key in it.
func openWithKeys(t *testing.T, s *Session, ttl time.Duration) {
	t.Helper()
	s.WithUnwrapper(func(string) ([]byte, error) { return []byte("AGE-SECRET-KEY-1TEST"), nil })
	if err := s.unwrapAndOpen(ttl, ""); err != nil {
		t.Fatal(err)
	}
	if !s.KeySlot("bw").Put(s.Epoch(), []byte("vault-key")) {
		t.Fatal("could not keep a key in the open session")
	}
}

// The expiry timer fires. Before the deadline it must leave the session alone (Issue
// moves the deadline); after it, the vault identity, backend keys and issued values are
// zeroized.
func TestSessionExpireZeroizesOnlyPastTheDeadline(t *testing.T) {
	s := NewSession(time.Hour)
	now := time.Unix(1_000_000, 0)
	s.now = func() time.Time { return now }
	openWithKeys(t, s, time.Hour)
	if !s.IssueIn(s.Epoch(), "A", "ghp_value") {
		t.Fatal("could not issue into the open session")
	}

	now = now.Add(30 * time.Minute)
	s.expire()
	if unlocked, kept, issued, identity := sessionState(s); !unlocked || kept != 1 || issued != 1 || !identity {
		t.Fatalf("before the deadline: unlocked=%v kept=%d issued=%d identity=%v, want all alive", unlocked, kept, issued, identity)
	}

	now = now.Add(time.Hour)
	s.expire()
	if unlocked, kept, issued, identity := sessionState(s); unlocked || kept != 0 || issued != 0 || identity {
		t.Fatalf("past the deadline: unlocked=%v kept=%d issued=%d identity=%v, want all zeroized", unlocked, kept, issued, identity)
	}
}

// Issue moves the deadline. The timer set at unlock fires at the old one, finds the
// session alive, and must set itself again: otherwise a session that issued once would
// never end by itself.
func TestSessionEndsAfterADeadlineThatIssueMoved(t *testing.T) {
	s := NewSession(time.Second) // Issue moves the deadline to now+1s
	openWithKeys(t, s, 500*time.Millisecond)
	if !s.IssueIn(s.Epoch(), "A", "ghp_value") {
		t.Skip("the machine is too slow: the session ended before the test could issue")
	}
	for deadline := time.Now().Add(10 * time.Second); ; {
		if unlocked, kept, issued, _ := sessionState(s); !unlocked && kept == 0 && issued == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the session never ended: the timer did not set itself again")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// An idle daemon: the session passes its deadline and nobody asks. The timer must end
// it; without one the keys would stay in memory until the next request.
func TestSessionExpiresWithoutBeingAsked(t *testing.T) {
	s := NewSession(500 * time.Millisecond)
	openWithKeys(t, s, 500*time.Millisecond) // nothing is issued: only the unlock arms the timer

	for deadline := time.Now().Add(10 * time.Second); ; {
		unlocked, kept, issued, identity := sessionState(s)
		if !unlocked && kept == 0 && issued == 0 && !identity {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("long past the deadline: unlocked=%v kept=%d issued=%d identity=%v, want all zeroized", unlocked, kept, issued, identity)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
