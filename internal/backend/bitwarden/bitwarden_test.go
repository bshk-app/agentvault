package bitwarden

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/beshkenadze/agentvault/internal/backend"
)

// mockRunner records the args it was called with and returns canned output/error,
// standing in for the real `bw` binary so resolve logic stays unit-testable.
type mockRunner struct {
	gotArgs []string
	out     []byte
	err     error
	calls   int
}

func (m *mockRunner) run(args ...string) ([]byte, error) {
	m.calls++
	m.gotArgs = args
	return m.out, m.err
}

func TestResolvePasswordMapsLocatorToBwGetAndReturnsValue(t *testing.T) {
	m := &mockRunner{out: []byte("ghp_value\n")}
	b := NewWithRunner(m.run)

	got, err := b.Resolve("password/GitHub")
	if err != nil {
		t.Fatal(err)
	}
	if got.Value != "ghp_value" {
		t.Fatalf("value = %q, want %q", got.Value, "ghp_value")
	}

	want := []string{"get", "password", "GitHub", "--raw", "--nointeraction"}
	assertArgs(t, m.gotArgs, want)
}

func TestResolveTargetMayContainSlashes(t *testing.T) {
	m := &mockRunner{out: []byte("nested-value\n")}
	b := NewWithRunner(m.run)

	got, err := b.Resolve("password/Folder/GitHub")
	if err != nil {
		t.Fatal(err)
	}
	if got.Value != "nested-value" {
		t.Fatalf("value = %q, want nested-value", got.Value)
	}

	want := []string{"get", "password", "Folder/GitHub", "--raw", "--nointeraction"}
	assertArgs(t, m.gotArgs, want)
}

func TestResolveAllowedObjects(t *testing.T) {
	for _, object := range []string{"password", "username", "uri", "totp", "notes"} {
		t.Run(object, func(t *testing.T) {
			m := &mockRunner{out: []byte("value\n")}
			b := NewWithRunner(m.run)

			got, err := b.Resolve(object + "/GitHub")
			if err != nil {
				t.Fatal(err)
			}
			if got.Value != "value" {
				t.Fatalf("value = %q, want value", got.Value)
			}

			want := []string{"get", object, "GitHub", "--raw", "--nointeraction"}
			assertArgs(t, m.gotArgs, want)
		})
	}
}

func TestMalformedLocatorDoesNotInvokeRunner(t *testing.T) {
	for _, locator := range []string{"", "password", "/GitHub", "password/"} {
		t.Run(locator, func(t *testing.T) {
			m := &mockRunner{}
			b := NewWithRunner(m.run)

			_, err := b.Resolve(locator)
			if err == nil {
				t.Fatal("expected malformed locator error")
			}
			if m.calls != 0 {
				t.Fatalf("runner called %d times for malformed locator", m.calls)
			}
		})
	}
}

func TestItemLocatorRejectedWithoutInvokingRunner(t *testing.T) {
	m := &mockRunner{}
	b := NewWithRunner(m.run)

	_, err := b.Resolve("item/GitHub")
	if err == nil {
		t.Fatal("expected item locator to be rejected")
	}
	if m.calls != 0 {
		t.Fatalf("runner called %d times for unsupported item locator", m.calls)
	}
	if !strings.Contains(err.Error(), "unsupported object") {
		t.Fatalf("err = %v, want unsupported object", err)
	}
}

func TestResolveNotFoundMapsToErrNotFound(t *testing.T) {
	m := &mockRunner{err: errors.New("Not found.")}
	b := NewWithRunner(m.run)

	_, err := b.Resolve("password/Missing")
	if !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestResolveGenericErrorIsWrappedWithoutValue(t *testing.T) {
	const value = "super-secret-value"
	for _, msg := range []string{
		"You are not logged in.",
		"Vault is locked.",
		"More than one result was found. Try getting your item by id.",
		"getaddrinfo ENOTFOUND vault.example.invalid",
		"host not found.",
	} {
		t.Run(msg, func(t *testing.T) {
			m := &mockRunner{err: errors.New(msg)}
			b := NewWithRunner(m.run)

			_, err := b.Resolve("password/GitHub")
			if err == nil {
				t.Fatal("expected generic bw failure")
			}
			if errors.Is(err, backend.ErrNotFound) {
				t.Fatalf("generic failure misreported as ErrNotFound: %v", err)
			}
			if strings.Contains(err.Error(), value) {
				t.Fatalf("error leaked the value: %v", err)
			}
			if !strings.Contains(err.Error(), "bw get password GitHub") {
				t.Fatalf("error should carry value-free bw context, got: %v", err)
			}
		})
	}
}

func TestListReturnsEmpty(t *testing.T) {
	b := NewWithRunner((&mockRunner{}).run)
	metas, err := b.List("")
	if err != nil {
		t.Fatal(err)
	}
	if len(metas) != 0 {
		t.Fatalf("List returned %d metas, want 0 (metadata-only, not load-bearing)", len(metas))
	}
}

func TestRegistryEndToEnd(t *testing.T) {
	m := &mockRunner{out: []byte("ghp_value\n")}
	reg := backend.NewRegistry()
	reg.Register("bw", NewWithRunner(m.run))

	got, err := reg.Resolve("av://bw/password/GitHub")
	if err != nil {
		t.Fatal(err)
	}
	if got.Value != "ghp_value" {
		t.Fatalf("value = %q, want ghp_value", got.Value)
	}

	want := []string{"get", "password", "GitHub", "--raw", "--nointeraction"}
	assertArgs(t, m.gotArgs, want)
}

func assertArgs(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("args = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("args = %v, want %v", got, want)
		}
	}
}

// memKeys is the KeyStore avd's session provides, in memory. session 0 is a locked avd.
type memKeys struct {
	mu      sync.Mutex
	key     []byte
	session uint64
	onGet   func() // runs once, after the next Get has read the session number
}

func newMemKeys() *memKeys { return &memKeys{session: 1} }

func (m *memKeys) Get() ([]byte, uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if f := m.onGet; f != nil {
		m.onGet = nil
		defer f()
	}
	return bytes.Clone(m.key), m.session
}

func (m *memKeys) Put(session uint64, key []byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if session == 0 || session != m.session {
		return false
	}
	m.key = bytes.Clone(key)
	return true
}

func (m *memKeys) Drop(session uint64, key []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if session != 0 && session == m.session && bytes.Equal(m.key, key) {
		m.key = nil
	}
}

// forget is the test's own reset of the kept key.
func (m *memKeys) forget() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.key = nil
}

// lock is `av lock`: the session closes and its keys are destroyed.
func (m *memKeys) lock() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.key, m.session = nil, 0
}

// unlock opens session number n, without the previous session's key.
func (m *memKeys) unlock(n uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.key, m.session = nil, n
}

func (m *memKeys) held() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.key != nil
}

// desktopBackend returns a Backend on the Desktop path over the synthetic vault, its
// key store, and a counter of Touch ID unlocks.
func desktopBackend(t *testing.T) (*Backend, *memKeys, *atomic.Int32) {
	t.Helper()
	st, userKey := testState(t)
	keys := newMemKeys()
	unlocks := &atomic.Int32{}
	b := &Backend{
		run:  func(...string) ([]byte, error) { t.Error("bw must not run when Desktop is set up"); return nil, nil },
		load: func() (desktopState, error) { return st, nil },
		unlock: func(userID string) ([]byte, error) {
			if userID != testUser {
				t.Errorf("unlock asked for %q, want the active account", userID)
			}
			unlocks.Add(1)
			return bytes.Clone(userKey), nil
		},
		keys: keys,
	}
	return b, keys, unlocks
}

func TestDesktopResolveUnlocksOncePerSession(t *testing.T) {
	b, keys, unlocks := desktopBackend(t)
	for _, tc := range []struct{ locator, want string }{
		{"password/id-personal", "p@ss/word"},
		{"username/GitHub Personal", "octocat"},
		{"password/id-org", "org-secret"},
	} {
		got, err := b.Resolve(tc.locator)
		if err != nil || got.Value != tc.want {
			t.Fatalf("Resolve(%q) = %q, %v, want %q", tc.locator, got.Value, err, tc.want)
		}
	}
	if unlocks.Load() != 1 {
		t.Fatalf("unlocks = %d, want 1 for three resolves", unlocks.Load())
	}

	keys.lock()
	if _, err := b.Resolve("password/id-personal"); !errors.Is(err, errSessionClosed) {
		t.Fatalf("resolve with avd locked: err = %v, want errSessionClosed", err)
	}
	if unlocks.Load() != 1 {
		t.Fatalf("unlocks = %d: a locked avd must not ask for Touch ID", unlocks.Load())
	}

	keys.unlock(2)
	if _, err := b.Resolve("password/id-personal"); err != nil {
		t.Fatal(err)
	}
	if unlocks.Load() != 2 {
		t.Fatalf("unlocks = %d, want 2: a new session asks again", unlocks.Load())
	}
}

func TestDesktopResolveNotFound(t *testing.T) {
	b, _, _ := desktopBackend(t)
	_, err := b.Resolve("password/no such item")
	if !errors.Is(err, backend.ErrNotFound) || !strings.Contains(err.Error(), testEmail) {
		t.Fatalf("err = %v, want ErrNotFound naming the account", err)
	}
}

func TestDesktopUnlockFailureIsNeverNotFound(t *testing.T) {
	b, keys, _ := desktopBackend(t)
	b.unlock = func(string) ([]byte, error) {
		return nil, errors.New("Touch ID was denied or canceled in the Bitwarden app")
	}
	_, err := b.Resolve("password/id-personal")
	if err == nil || errors.Is(err, backend.ErrNotFound) || !strings.Contains(err.Error(), "denied or canceled") {
		t.Fatalf("err = %v, want the refusal, not ErrNotFound", err)
	}
	if keys.held() {
		t.Fatal("a refused unlock left a key")
	}
}

// A key that does not open the vault (Desktop switched accounts, or the key rotated)
// must not stay kept: the next resolve asks Desktop again.
func TestDesktopIntegrityFailureDropsTheKey(t *testing.T) {
	b, keys, unlocks := desktopBackend(t)
	right := b.unlock
	b.unlock = func(userID string) ([]byte, error) {
		if unlocks.Load() == 0 {
			unlocks.Add(1)
			return bytes.Repeat([]byte{9}, 64), nil
		}
		return right(userID)
	}
	if _, err := b.Resolve("password/id-personal"); !errors.Is(err, errIntegrity) || errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("err = %v, want errIntegrity", err)
	}
	if keys.held() {
		t.Fatal("the key that failed the integrity check is still kept")
	}
	got, err := b.Resolve("password/id-personal")
	if err != nil || got.Value != "p@ss/word" {
		t.Fatalf("second resolve = %q, %v, want the value after a fresh unlock", got.Value, err)
	}
	if unlocks.Load() != 2 {
		t.Fatalf("unlocks = %d, want 2", unlocks.Load())
	}
}

// The Bitwarden app switched accounts: the key kept for the other account is not used.
func TestDesktopKeyOfAnotherAccountIsNotReused(t *testing.T) {
	b, keys, unlocks := desktopBackend(t)
	keys.Put(1, append([]byte("another-account\x00"), bytes.Repeat([]byte{9}, 64)...))
	got, err := b.Resolve("password/id-personal")
	if err != nil || got.Value != "p@ss/word" || unlocks.Load() != 1 {
		t.Fatalf("Resolve = %q, %v with %d unlocks, want the value after one unlock", got.Value, err, unlocks.Load())
	}
}

// queuedResolve starts a resolve while another one holds the Touch ID prompt, and
// returns when it has read the vault and taken the number of the session it belongs
// to. All it can do next is wait for that prompt.
func queuedResolve(keys *memKeys, run func()) {
	bound := make(chan struct{})
	keys.mu.Lock()
	keys.onGet = func() { close(bound) }
	keys.mu.Unlock()
	go run()
	<-bound
}

// blockedUnlock makes b's Touch ID prompt stay up until release is closed; asked is
// closed when the first prompt shows.
func blockedUnlock(b *Backend) (asked, release chan struct{}) {
	inner := b.unlock
	asked, release = make(chan struct{}), make(chan struct{})
	var once sync.Once
	b.unlock = func(userID string) ([]byte, error) {
		once.Do(func() { close(asked) })
		<-release
		return inner(userID)
	}
	return asked, release
}

// avd locks while the Touch ID prompt is on screen. The key that arrives afterwards is
// thrown away, and a resolve that waited behind that prompt does not show another one:
// not while avd is locked, and not in a new session that opened meanwhile.
func TestDesktopLockDuringUnlock(t *testing.T) {
	for name, reopen := range map[string]bool{"locked": false, "reopened": true} {
		t.Run(name, func(t *testing.T) {
			b, keys, unlocks := desktopBackend(t)
			asked, release := blockedUnlock(b)
			errc := make(chan error, 2)
			resolve := func() {
				_, err := b.Resolve("password/id-personal")
				errc <- err
			}
			go resolve()
			<-asked
			queuedResolve(keys, resolve)
			keys.lock()
			if reopen {
				keys.unlock(2)
			}
			close(release)
			for range 2 {
				if err := <-errc; !errors.Is(err, errSessionClosed) {
					t.Fatalf("err = %v, want errSessionClosed", err)
				}
			}
			if unlocks.Load() != 1 {
				t.Fatalf("unlocks = %d, want 1: a resolve of the ended session showed a prompt", unlocks.Load())
			}
			if keys.held() {
				t.Fatal("a key of the ended session is kept")
			}
		})
	}
}

// avd locks during the Touch ID prompt and a NEW session opens before the prompt is
// answered. The key was asked for in the old session: it must not enter the new one,
// and the old request gets nothing.
func TestDesktopUnlockDoesNotCrossIntoANewSession(t *testing.T) {
	b, keys, unlocks := desktopBackend(t)
	inner := b.unlock
	asked, release := make(chan struct{}), make(chan struct{})
	b.unlock = func(userID string) ([]byte, error) {
		close(asked)
		<-release
		return inner(userID)
	}
	errc := make(chan error, 1)
	go func() {
		_, err := b.Resolve("password/id-personal")
		errc <- err
	}()
	<-asked
	keys.lock()
	keys.unlock(2)
	close(release)
	if err := <-errc; !errors.Is(err, errSessionClosed) {
		t.Fatalf("err = %v, want errSessionClosed", err)
	}
	if keys.held() || unlocks.Load() != 1 {
		t.Fatalf("held = %v after %d unlocks: the old session's key entered the new one", keys.held(), unlocks.Load())
	}
}

// Desktop synced while the Touch ID prompt was up: the value comes from the vault as it
// is after the prompt, not from the copy read before it.
func TestDesktopReadsTheVaultAgainAfterAPrompt(t *testing.T) {
	b, keys, _ := desktopBackend(t)
	before, userKey := testState(t)
	after := maps.Clone(before)
	var items map[string]json.RawMessage
	if err := json.Unmarshal(before["user_"+testUser+"_ciphers_ciphers"], &items); err != nil {
		t.Fatal(err)
	}
	rotated, _ := json.Marshal(map[string]any{"id": "id-personal", "name": enc(t, userKey, "GitHub Personal"),
		"login": map[string]any{"password": enc(t, userKey, "rotated")}})
	items["id-personal"] = rotated
	after["user_"+testUser+"_ciphers_ciphers"], _ = json.Marshal(items)

	loads := 0
	b.load = func() (desktopState, error) {
		loads++
		if loads == 1 {
			return before, nil
		}
		return after, nil
	}
	b.unlock = func(string) ([]byte, error) { return bytes.Clone(userKey), nil }
	got, err := b.Resolve("password/id-personal")
	if err != nil || got.Value != "rotated" {
		t.Fatalf("Resolve = %q, %v, want the value from the vault read after the prompt", got.Value, err)
	}

	// The account changed in Desktop during the prompt: the key is for the old account.
	keys.forget()
	loads = 0
	switched := maps.Clone(before)
	switched["global_account_activeAccountId"] = json.RawMessage(`"another-account"`)
	b.load = func() (desktopState, error) {
		loads++
		if loads == 1 {
			return before, nil
		}
		return switched, nil
	}
	if _, err := b.Resolve("password/id-personal"); err == nil || !strings.Contains(err.Error(), "switched accounts") || keys.held() {
		t.Fatalf("err = %v, held = %v, want a switched-accounts error and no kept key", err, keys.held())
	}
}

// A resolve that waited behind another resolve's Touch ID prompt read the vault before
// that prompt too. Both must return the vault as it is after the prompt.
func TestDesktopResolvesReadTheVaultAfterThePrompt(t *testing.T) {
	b, keys, unlocks := desktopBackend(t)
	before, userKey := testState(t)
	after := maps.Clone(before)
	var items map[string]json.RawMessage
	if err := json.Unmarshal(before["user_"+testUser+"_ciphers_ciphers"], &items); err != nil {
		t.Fatal(err)
	}
	rotated, _ := json.Marshal(map[string]any{"id": "id-personal", "name": enc(t, userKey, "GitHub Personal"),
		"login": map[string]any{"password": enc(t, userKey, "rotated")}})
	items["id-personal"] = rotated
	after["user_"+testUser+"_ciphers_ciphers"], _ = json.Marshal(items)

	var synced atomic.Bool // Desktop synced the rotation while the prompt was up
	b.load = func() (desktopState, error) {
		if synced.Load() {
			return after, nil
		}
		return before, nil
	}
	b.unlock = func(string) ([]byte, error) { unlocks.Add(1); return bytes.Clone(userKey), nil }
	asked, release := blockedUnlock(b)
	type result struct {
		val string
		err error
	}
	out := make(chan result, 2)
	resolve := func() {
		got, err := b.Resolve("password/id-personal")
		out <- result{got.Value, err}
	}
	go resolve()
	<-asked
	queuedResolve(keys, resolve) // it has read the vault before the sync
	synced.Store(true)
	close(release)
	for range 2 {
		if r := <-out; r.err != nil || r.val != "rotated" {
			t.Fatalf("Resolve = %q, %v, want the rotated value for both resolves", r.val, r.err)
		}
	}
	if unlocks.Load() != 1 {
		t.Fatalf("unlocks = %d, want one prompt for both", unlocks.Load())
	}
}

// A request left over from an earlier session fails its integrity check after a new
// session stored its own key: it must not drop that key.
func TestDesktopStaleRequestDoesNotDropTheNewSessionsKey(t *testing.T) {
	b, keys, _ := desktopBackend(t)
	st, userKey := testState(t)
	good := append([]byte(testUser+"\x00"), userKey...)
	loads := 0
	b.load = func() (desktopState, error) {
		loads++
		if loads == 2 { // the stale request rereads after its prompt: meanwhile avd reopened
			keys.lock()
			keys.unlock(2)
			keys.Put(2, good)
		}
		return st, nil
	}
	b.unlock = func(string) ([]byte, error) { return bytes.Repeat([]byte{9}, 64), nil } // a key that opens nothing
	if _, err := b.Resolve("password/id-personal"); !errors.Is(err, errIntegrity) {
		t.Fatalf("err = %v, want errIntegrity for the stale request", err)
	}
	if !keys.held() {
		t.Fatal("the stale request dropped the key of the new session")
	}
}

// Two resolves hold copies of a key that no longer opens the vault. The first fails and
// drops it, and a third resolve gets the right key from Desktop. When the second fails
// with its old copy, it must not drop the right key: the next resolve would prompt again.
func TestDesktopFailureWithAnOldKeyKeepsTheKeyThatReplacedIt(t *testing.T) {
	b, keys, unlocks := desktopBackend(t)
	st, userKey := testState(t)
	keys.Put(1, keyEntry(testUser, bytes.Repeat([]byte{9}, 64))) // the old key
	loads := 0
	b.load = func() (desktopState, error) {
		loads++
		if loads == 2 { // this resolve holds its copy of the old key; another resolve replaces it now
			keys.forget()
			keys.Put(1, keyEntry(testUser, userKey))
		}
		return st, nil
	}
	b.unlock = func(string) ([]byte, error) { unlocks.Add(1); return bytes.Clone(userKey), nil }

	if _, err := b.Resolve("password/id-personal"); !errors.Is(err, errIntegrity) {
		t.Fatalf("err = %v, want errIntegrity for the resolve with the old key", err)
	}
	if !keys.held() {
		t.Fatal("the failure with the old key dropped the key that replaced it")
	}
	got, err := b.Resolve("password/id-personal")
	if err != nil || got.Value != "p@ss/word" || unlocks.Load() != 0 {
		t.Fatalf("Resolve = %q, %v with %d prompts, want the value with no prompt", got.Value, err, unlocks.Load())
	}
}

func TestWithoutDesktopFallsBackToBW(t *testing.T) {
	m := &mockRunner{out: []byte("from-bw\n")}
	b := NewWithRunner(m.run)
	b.load = func() (desktopState, error) { return nil, errNoDesktop }
	b.unlock = func(string) ([]byte, error) { t.Error("unlock without Desktop"); return nil, nil }
	got, err := b.Resolve("password/item")
	if err != nil || got.Value != "from-bw" {
		t.Fatalf("Resolve = %q, %v, want the bw value", got.Value, err)
	}
}

func TestUnreadableDesktopDataDoesNotFallBack(t *testing.T) {
	b := NewWithRunner(func(...string) ([]byte, error) { t.Error("bw ran"); return nil, nil })
	b.load = func() (desktopState, error) { return nil, errDesktopBlocked }
	_, err := b.Resolve("password/item")
	if !errors.Is(err, errDesktopBlocked) || errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("err = %v, want errDesktopBlocked", err)
	}
}

func TestBWSessionInEnvironmentKeepsTheCLI(t *testing.T) {
	t.Setenv("BW_SESSION", "the-users-own-session")
	if b := New(newMemKeys()); b.load != nil {
		t.Fatal("New must leave the Desktop path off when BW_SESSION is set")
	}
	t.Setenv("BW_SESSION", "")
	if b := New(newMemKeys()); b.load == nil || b.unlock == nil || b.keys == nil {
		t.Fatal("New must use the Desktop path without BW_SESSION")
	}
}
