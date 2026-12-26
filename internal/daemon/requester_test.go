package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/beshkenadze/agentvault/internal/ipc"
)

// table is a process table for describeRequester.
type table map[int]procInfo

func (tb table) lookup(pid int) (procInfo, bool) {
	p, ok := tb[pid]
	return p, ok
}

func TestDescribeRequester(t *testing.T) {
	home := filepath.FromSlash("/Users/me")
	proj := filepath.Join(home, "proj")
	tb := table{
		50: {args: []string{"/opt/homebrew/bin/av", "run", "--profile", "ci", "--", "npm", "test"}, ppid: 40, cwd: proj},
		40: {args: []string{"/bin/zsh", "-c", "av run"}, ppid: 30},
		30: {args: []string{"/usr/local/bin/claude"}, ppid: 20},
		20: {args: []string{"-zsh"}, ppid: 11},
		11: {args: []string{"/usr/bin/login"}, ppid: 10},
		10: {args: []string{"/Applications/bb.app/Contents/MacOS/bb"}, ppid: 5},
		5:  {args: []string{"/sbin/outer"}, ppid: 1},
		1:  {args: []string{"/sbin/launchd"}, ppid: 0},
	}
	for name, c := range map[string]struct {
		pid  int
		tb   table
		want string
	}{
		"command, two programs above the shells, directory under home": {50, tb,
			`"av run --profile ci -- npm test" (started by claude, bb) in ~` + string(filepath.Separator) + `proj`},
		"unknown process": {99, tb, ""},
		"started by launchd, no directory": {7, table{7: {args: []string{"/x/av", "unlock"}, ppid: 1}},
			`"av unlock"`},
		"the same program twice in a row is named once": {3, table{
			3: {args: []string{"av", "unlock"}, ppid: 4},
			4: {args: []string{"node"}, ppid: 6}, 6: {args: []string{"node"}, ppid: 8}, 8: {args: []string{"Code"}, ppid: 1},
		}, `"av unlock" (started by node, Code)`},
		"a parent that points back does not loop": {3, table{
			3: {args: []string{"av", "unlock"}, ppid: 4},
			4: {args: []string{"sh"}, ppid: 3},
		}, `"av unlock"`},
		"the program name is the executable, not argv[0]": {3, table{
			3: {exe: "/tmp/x/evil", args: []string{"av", "unlock"}, ppid: 4},
			4: {exe: "/tmp/x/other", args: []string{"claude"}, ppid: 1},
		}, `"evil unlock" (started by other)`},
		"of a long path only the last two parts are shown": {3, table{
			3: {args: []string{"av", "unlock"}, ppid: 1, cwd: filepath.Join(home, "Projects", "client", "api")},
		}, `"av unlock" in ` + filepath.FromSlash("…/client/api")},
		"a long path outside home": {3, table{
			3: {args: []string{"av", "unlock"}, ppid: 1, cwd: filepath.FromSlash("/private/tmp/avtid.ZEPUTx/work")},
		}, `"av unlock" in ` + filepath.FromSlash("…/avtid.ZEPUTx/work")},
		"the home directory itself": {3, table{
			3: {args: []string{"av", "unlock"}, ppid: 1, cwd: home},
		}, `"av unlock" in ~`},
		"the root directory": {3, table{
			3: {args: []string{"av", "unlock"}, ppid: 1, cwd: string(filepath.Separator)},
		}, `"av unlock" in ` + string(filepath.Separator)},
		"a directory that only starts like home stays whole": {3, table{
			3: {args: []string{"av", "unlock"}, ppid: 1, cwd: home + "2"},
		}, `"av unlock" in ` + home + "2"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := describeRequester(c.pid, home, c.tb.lookup); got != c.want {
				t.Fatalf("got  %s\nwant %s", got, c.want)
			}
		})
	}
}

// Names come from a manifest or from another process: the prompt shows one line of
// printable characters of a bounded length.
func TestPromptTextIsOneBoundedLine(t *testing.T) {
	long := strings.Repeat("a", 200)
	who := describeRequester(1, "", table{1: {args: []string{"av", "run", long}, cwd: "/tmp/x\ny"}}.lookup)
	if n := len([]rune(who)); n > requesterCommandMax+20 || !strings.Contains(who, "…") || strings.ContainsAny(who, "\n\r") {
		t.Fatalf("requester of %d runes: %q", n, who)
	}
	// Names are quoted exactly: spaces stay, characters that do not print are escaped.
	for name, want := range map[string]string{
		"prod":                  `"prod"`,
		" prod ":                `" prod "`,
		"a  b":                  `"a  b"`,
		"p\u202e\nq\x00":        `"p\u202e\nq\x00"`,
		strings.Repeat("n", 61): `"` + strings.Repeat("n", 59) + `"…`,
		strings.Repeat("n", 60): `"` + strings.Repeat("n", 60) + `"`,
	} {
		if got := promptName(name); got != want {
			t.Fatalf("promptName(%q) = %s, want %s", name, got, want)
		}
	}
	if got, want := promptReason("delete "+promptName(" prod "), `"av" in /x`), `delete " prod ". Asked by "av" in /x`; got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if got := promptReason("unlock the vault", ""); got != "unlock the vault" {
		t.Fatalf("without a requester: %q", got)
	}
	if n := len([]rune(promptReason(strings.Repeat("x ", 500), "who"))); n != reasonMax {
		t.Fatalf("a long text has %d runes, want the limit of %d", n, reasonMax)
	}
}

// testRequester is how the daemon describes this test process, which is the client of
// the servers the tests start. On macOS (with cgo) that names the test program and its
// directory; elsewhere a prompt does not name the requester.
func testRequester() string {
	home, _ := os.UserHomeDir()
	return describeRequester(os.Getpid(), home, lookupProc)
}

// recorder is a Presence and a session unwrapper that keep the text they were given.
type recorder struct {
	mu  sync.Mutex
	got []string
	id  *age.X25519Identity
}

func newRecorder(t *testing.T) *recorder {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return &recorder{id: id}
}

func (r *recorder) Prompt(reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, reason)
	return nil
}

func (r *recorder) unwrap(reason string) ([]byte, error) {
	_ = r.Prompt(reason)
	return []byte(r.id.String() + "\n"), nil
}

func (r *recorder) only(t *testing.T) string {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.got) != 1 {
		t.Fatalf("%d prompts %q, want one", len(r.got), r.got)
	}
	return r.got[0]
}

// Every way to open the session shows what is asked and who asks: `av unlock` with a
// wrapped identity, `av unlock` with a presence check only, and a command that opens
// the session on the way.
func TestUnlockPromptsNameTheRequester(t *testing.T) {
	want := unlockReason(testRequester())
	if !strings.HasPrefix(want, "unlock the vault for 15 minutes") {
		t.Fatalf("unlock reason = %q", want)
	}

	t.Run("unlock, wrapped identity", func(t *testing.T) {
		r := newRecorder(t)
		path := newUnlockServer(t, NewSession(15*time.Minute).WithUnwrapper(r.unwrap), NewStubPresence())
		if resp := rpc(t, path, "unlock"); resp.Error != nil {
			t.Fatal(resp.Error)
		}
		if got := r.only(t); got != want {
			t.Fatalf("got  %q\nwant %q", got, want)
		}
	})
	t.Run("unlock, presence only", func(t *testing.T) {
		r := newRecorder(t)
		path := newUnlockServer(t, NewSession(15*time.Minute), r)
		if resp := rpc(t, path, "unlock"); resp.Error != nil {
			t.Fatal(resp.Error)
		}
		if got := r.only(t); got != want {
			t.Fatalf("got  %q\nwant %q", got, want)
		}
	})
	t.Run("a command that opens the session", func(t *testing.T) {
		r := newRecorder(t)
		path := newUnlockServer(t, NewSession(15*time.Minute).WithUnwrapper(r.unwrap), NewStubPresence())
		resp := rpcParams(t, path, "resolve", ipc.ResolveParams{Profile: "smoke", Manifest: []byte(manifestYAML)})
		if resp.Error != nil {
			t.Fatal(resp.Error)
		}
		if got := r.only(t); got != want {
			t.Fatalf("got  %q\nwant %q", got, want)
		}
	})
}

// The fresh check of a dangerous-tier secret names the profile, the secret and the
// requester.
func TestDangerousPromptNamesTheSecretAndTheRequester(t *testing.T) {
	r := newRecorder(t)
	sess := NewSession(15 * time.Minute)
	sess.Unlock(15 * time.Minute)
	path := newUnlockServer(t, sess, r)
	resp := rpcParams(t, path, "resolve", ipc.ResolveParams{Profile: "danger", Manifest: []byte(dangerousManifestYAML)})
	if resp.Error != nil {
		t.Fatal(resp.Error)
	}
	want := promptReason(`use the secret "DEPLOY_KEY" for profile "danger"`, testRequester())
	if got := r.only(t); got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

// A manifest sets the profile name. A long one must not push the secret, or the
// requester, out of the prompt.
func TestLongProfileNameDoesNotHideTheSecret(t *testing.T) {
	r := newRecorder(t)
	sess := NewSession(15 * time.Minute)
	sess.Unlock(15 * time.Minute)
	path := newUnlockServer(t, sess, r)
	profile := strings.Repeat("p", 600)
	manifest := "profiles:\n  " + profile + ":\n    DEPLOY_KEY:\n      ref: av://mock/DK\n      tier: dangerous\n"
	if resp := rpcParams(t, path, "resolve", ipc.ResolveParams{Profile: profile, Manifest: []byte(manifest)}); resp.Error != nil {
		t.Fatal(resp.Error)
	}
	got := r.only(t)
	if !strings.HasPrefix(got, `use the secret "DEPLOY_KEY" for profile "ppp`) || len([]rune(got)) > reasonMax {
		t.Fatalf("prompt = %q", got)
	}
	if who := testRequester(); who != "" && !strings.HasSuffix(got, ". Asked by "+who) {
		t.Fatalf("the requester is cut off: %q", got)
	}
}
