package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestAuditLogPath(t *testing.T) {
	sock := filepath.Join("cache", "agentvault", "avd.sock")
	next := filepath.Join("cache", "agentvault", "audit.jsonl")

	state, err := filepath.Abs("state")
	if err != nil {
		t.Fatal(err)
	}
	path, legacy := auditLogPath(sock, false, state)
	if path != filepath.Join(state, "audit.jsonl") || legacy != next {
		t.Fatalf("default daemon: path = %q, legacy = %q, want the state directory and the socket's", path, legacy)
	}
	// A daemon on its own socket must never write to the user's log.
	path, legacy = auditLogPath(sock, true, state)
	if path != next || legacy != next {
		t.Fatalf("daemon on its own socket: path = %q, legacy = %q, want both next to the socket", path, legacy)
	}
	// No home directory: the state directory is a relative path, which would follow the
	// daemon's working directory.
	path, _ = auditLogPath(sock, false, filepath.Join(".local", "state", "agentvault"))
	if path != next {
		t.Fatalf("unknown state directory: path = %q, want next to the socket", path)
	}
}

// The state directory cannot be used (here: its parent is a file). Auditing must go on
// in the place where it worked before.
func TestOpenAuditLogFallsBackToTheEarlierPlace(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "state")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(legacy, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, used, err := openAuditLogAt(filepath.Join(blocker, "agentvault", "audit.jsonl"), legacy)
	if err != nil || used != legacy {
		t.Fatalf("used = %q, err = %v, want the earlier place", used, err)
	}
	l.Close()
	if b, _ := os.ReadFile(legacy); string(b) != "old\n" {
		t.Fatalf("the earlier log = %q, want it kept", b)
	}

	// The usual case: the new place works, the earlier lines move there.
	good := filepath.Join(dir, "ok", "audit.jsonl")
	l, used, err = openAuditLogAt(good, legacy)
	if err != nil || used != good {
		t.Fatalf("used = %q, err = %v, want the new place", used, err)
	}
	l.Close()
	if b, _ := os.ReadFile(good); string(b) != "old\n" {
		t.Fatalf("the new log = %q, want the earlier lines", b)
	}
}

func TestMoveAuditLog(t *testing.T) {
	read := func(t *testing.T, p string) string {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	t.Run("moves the earlier log once", func(t *testing.T) {
		dir := t.TempDir()
		legacy := filepath.Join(dir, "cache", "audit.jsonl")
		path := filepath.Join(dir, "state", "agentvault", "audit.jsonl")
		if err := os.MkdirAll(filepath.Dir(legacy), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(legacy, []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := moveAuditLog(legacy, path); err != nil {
			t.Fatal(err)
		}
		if got := read(t, path); got != "old\n" {
			t.Fatalf("new log = %q, want the earlier lines", got)
		}
		if _, err := os.Lstat(legacy); !os.IsNotExist(err) {
			t.Fatalf("the earlier log is still there: %v", err)
		}
	})
	t.Run("never replaces a log that exists", func(t *testing.T) {
		dir := t.TempDir()
		legacy, path := filepath.Join(dir, "old.jsonl"), filepath.Join(dir, "new.jsonl")
		for p, body := range map[string]string{legacy: "old\n", path: "new\n"} {
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := moveAuditLog(legacy, path); err != nil {
			t.Fatal(err)
		}
		if read(t, path) != "new\n" || read(t, legacy) != "old\n" {
			t.Fatal("an existing log was replaced, or the earlier one was removed")
		}
	})
	t.Run("redoes a copy that was interrupted", func(t *testing.T) {
		dir := t.TempDir()
		legacy, path := filepath.Join(dir, "old.jsonl"), filepath.Join(dir, "new.jsonl")
		if err := os.WriteFile(legacy, []byte("line 1\nline 2\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// What a daemon killed in the middle of the copy leaves: a part, without the log's name.
		if err := os.WriteFile(path+".moving", []byte("line 1\nli"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := moveAuditLog(legacy, path); err != nil {
			t.Fatal(err)
		}
		if got := read(t, path); got != "line 1\nline 2\n" {
			t.Fatalf("new log = %q, want every earlier line", got)
		}
		if _, err := os.Lstat(path + ".moving"); !os.IsNotExist(err) {
			t.Fatalf("the temporary file is still there: %v", err)
		}
	})
	t.Run("nothing to move", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "state", "audit.jsonl")
		if err := moveAuditLog(filepath.Join(dir, "none.jsonl"), path); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(filepath.Dir(path)); err != nil {
			t.Fatalf("the directory of the new log was not made: %v", err)
		}
		same := filepath.Join(dir, "same.jsonl")
		if err := moveAuditLog(same, same); err != nil {
			t.Fatal(err)
		}
	})
}

// Nothing to move, and the new place cannot be written (a read-only state directory):
// the log is made where it was before.
func TestOpenAuditLogWhenTheNewPlaceIsReadOnly(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs a directory that chmod makes read-only")
	}
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o500); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(dir, "audit.jsonl")
	l, used, err := openAuditLogAt(filepath.Join(state, "audit.jsonl"), legacy)
	if err != nil || used != legacy {
		t.Fatalf("used = %q, err = %v, want the earlier place", used, err)
	}
	l.Close()
}

// The earlier log cannot be moved (here: the temporary name is taken by a directory),
// although the new place could hold a log. The daemon must go on in the earlier log:
// a new, empty one would split the history in two.
func TestOpenAuditLogStaysInTheEarlierLogWhenTheMoveFails(t *testing.T) {
	dir := t.TempDir()
	legacy, path := filepath.Join(dir, "old.jsonl"), filepath.Join(dir, "state", "audit.jsonl")
	if err := os.WriteFile(legacy, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(path+".moving", 0o700); err != nil {
		t.Fatal(err)
	}
	l, used, err := openAuditLogAt(path, legacy)
	if err != nil || used != legacy {
		t.Fatalf("used = %q, err = %v, want the earlier log", used, err)
	}
	l.Close()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("a second log was made at the new place: %v", err)
	}
}

// The earlier log is copied but cannot be removed (its directory is read-only). The
// copy must go away again: with two logs the next start would take the copy, and the
// lines written to the earlier log since then would be left behind.
func TestMoveAuditLogLeavesOneLogWhenTheEarlierOneCannotBeRemoved(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs a directory that chmod makes read-only")
	}
	dir := t.TempDir()
	old := filepath.Join(dir, "cache")
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	legacy, path := filepath.Join(old, "audit.jsonl"), filepath.Join(dir, "state", "audit.jsonl")
	if err := os.WriteFile(legacy, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(old, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(old, 0o700) })

	var pe *os.PathError
	if err := moveAuditLog(legacy, path); !errors.As(err, &pe) || pe.Op != "remove" || pe.Path != legacy {
		t.Fatalf("err = %v, want the failed removal of the earlier log", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("a copy was left at the new place: %v", err)
	}
	if b, _ := os.ReadFile(legacy); string(b) != "old\n" {
		t.Fatalf("the earlier log = %q, want it kept", b)
	}
}
