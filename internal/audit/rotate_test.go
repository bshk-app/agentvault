package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// names returns the Name of every event in the file at path, in order; nil if there is
// no such file.
func names(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("%s holds a line that is not one event: %q", filepath.Base(path), line)
		}
		out = append(out, e.Name)
	}
	return out
}

func logN(l *FileLogger, from, to int) {
	for i := from; i < to; i++ {
		l.Log(Event{Kind: "issue", Name: fmt.Sprintf("n%04d", i)})
	}
}

// The log rotates by size: the files together hold the newest events, in order and
// without a gap or a repeat, and never more files than the limit.
func TestRotationKeepsTheNewestEventsInOrder(t *testing.T) {
	const max, keep, total = 400, 3, 200
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := newFileLogger(path, max, keep)
	if err != nil {
		t.Fatal(err)
	}
	logN(l, 0, total)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	var all []string
	for n := keep; n >= 1; n-- { // oldest first
		file := fmt.Sprintf("%s.%d", path, n)
		got := names(t, file)
		if got == nil {
			t.Fatalf("%s is missing after %d events", filepath.Base(file), total)
		}
		all = append(all, got...)
	}
	all = append(all, names(t, path)...)
	first := total - len(all)
	if first <= 0 {
		t.Fatalf("%d events are kept of %d: nothing was dropped, so the limit was not applied", len(all), total)
	}
	for i, name := range all {
		if want := fmt.Sprintf("n%04d", first+i); name != want {
			t.Fatalf("kept event %d is %s, want %s: a gap, a repeat or a wrong order", i, name, want)
		}
	}
	if _, err := os.Lstat(fmt.Sprintf("%s.%d", path, keep+1)); !os.IsNotExist(err) {
		t.Fatalf("a file beyond the limit of %d exists: %v", keep, err)
	}
	for n := 0; n <= keep; n++ {
		file := path
		if n > 0 {
			file = fmt.Sprintf("%s.%d", path, n)
		}
		st, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if st.Size() > max {
			t.Fatalf("%s has %d bytes, more than the limit of %d", filepath.Base(file), st.Size(), max)
		}
		if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
			t.Fatalf("%s has mode %v, want 0600", filepath.Base(file), st.Mode().Perm())
		}
	}
}

// A log that is full when the daemon starts rotates at the first event, and an event
// larger than the limit does not rotate an empty file.
func TestRotationOfAFileThatIsFullAtOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := newFileLogger(path, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	logN(l, 0, 5)
	l.Close()

	l, err = newFileLogger(path, 100, 2) // the same file, now over the limit
	if err != nil {
		t.Fatal(err)
	}
	l.Log(Event{Kind: "issue", Name: "n0005"})
	l.Log(Event{Kind: "alert", Name: "n0006", Detail: strings.Repeat("x", 300)}) // larger than the limit
	l.Close()

	if got := names(t, path); len(got) != 1 || got[0] != "n0006" {
		t.Fatalf("current file = %v, want only n0006", got)
	}
	if got := names(t, path+".1"); len(got) != 1 || got[0] != "n0005" {
		t.Fatalf(".1 = %v, want only n0005", got)
	}
	if got := names(t, path+".2"); len(got) != 5 {
		t.Fatalf(".2 = %v, want the five events from before the restart", got)
	}
	fresh := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err = newFileLogger(fresh, 100, 2)
	if err != nil {
		t.Fatal(err)
	}
	l.Log(Event{Kind: "alert", Name: "big", Detail: strings.Repeat("x", 300)})
	l.Close()
	if _, err := os.Lstat(fresh + ".1"); !os.IsNotExist(err) {
		t.Fatalf("an empty file was rotated: %v", err)
	}
	if got := names(t, fresh); len(got) != 1 {
		t.Fatalf("the large event is not in the log: %v", got)
	}
}

// The rotation cannot be done (here: the name of the next file is taken by a directory
// that is not empty). No event may be lost: the log goes on in the same file, and the
// rotation happens later, when it can.
func TestRotationThatFailsLosesNoEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	blocker := path + ".1"
	if err := os.MkdirAll(filepath.Join(blocker, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := newFileLogger(path, 400, 1)
	if err != nil {
		t.Fatal(err)
	}
	logN(l, 0, 60)
	got := names(t, path)
	if len(got) != 60 || got[0] != "n0000" || got[59] != "n0059" {
		t.Fatalf("%d events in the log (first %v), want all 60", len(got), got[:1])
	}

	if err := os.RemoveAll(blocker); err != nil {
		t.Fatal(err)
	}
	next := 60
	for ; next < 100 && names(t, blocker) == nil; next++ { // until the first rotation
		logN(l, next, next+1)
	}
	l.Close()
	all := append(names(t, blocker), names(t, path)...)
	if len(names(t, blocker)) < 60 {
		t.Fatalf(".1 holds %d events after the rotation became possible, want the 60 from before and more", len(names(t, blocker)))
	}
	if len(all) != next {
		t.Fatalf("%d events are kept, want all %d", len(all), next)
	}
	for i, name := range all {
		if want := fmt.Sprintf("n%04d", i); name != want {
			t.Fatalf("event %d is %s, want %s", i, name, want)
		}
	}
}

// The oldest name is taken (a directory that is not empty), so the files cannot move
// up. The files below it must not move either: each would replace one that still holds
// events.
func TestRotationStopsWhenAnOlderFileCannotMove(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.MkdirAll(filepath.Join(path+".3", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := newFileLogger(path, 400, 3)
	if err != nil {
		t.Fatal(err)
	}
	logN(l, 0, 200)
	l.Close()
	all := append(append(names(t, path+".2"), names(t, path+".1")...), names(t, path)...)
	if len(all) != 200 {
		t.Fatalf("%d events are kept, want all 200: a file replaced one that could not move", len(all))
	}
	for i, name := range all {
		if want := fmt.Sprintf("n%04d", i); name != want {
			t.Fatalf("event %d is %s, want %s", i, name, want)
		}
	}
}

// The file could not be opened after a rotation (the logger then has no file). The next
// event opens it again; a closed logger stays closed.
func TestLogOpensTheFileAgainAfterAFailedOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := newFileLogger(path, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	logN(l, 0, 1)
	l.f.Close()
	l.f = nil // what a failed open leaves

	logN(l, 1, 3)
	if got := names(t, path); len(got) != 3 || got[2] != "n0002" {
		t.Fatalf("log = %v, want n0000..n0002", got)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	logN(l, 3, 4)
	if got := names(t, path); len(got) != 3 {
		t.Fatalf("a closed logger wrote an event: %v", got)
	}
}

// The numbered files moved up, but the current file could not be renamed (on Windows: a
// reader has it open). Every later event tries the rotation again. The tries must not
// move the numbered files up again: each try would drop the oldest one.
func TestRotationTriedAgainDropsNoHistory(t *testing.T) {
	const max, keep = 400, 3
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := newFileLogger(path, max, keep)
	if err != nil {
		t.Fatal(err)
	}
	logN(l, 0, 30) // enough for three numbered files
	before := len(names(t, path+".3")) + len(names(t, path+".2")) + len(names(t, path+".1"))
	if names(t, path+".3") == nil {
		t.Fatal("setup: three numbered files are needed")
	}

	blocked := true
	l.rename = func(from, to string) error {
		if blocked && from == path {
			return os.ErrPermission
		}
		return os.Rename(from, to)
	}
	logN(l, 30, 60) // every event over the limit tries the rotation again
	kept := 0
	for n := 1; n <= keep; n++ {
		kept += len(names(t, fmt.Sprintf("%s.%d", path, n)))
	}
	if kept < before-len(names(t, path+".3")) || names(t, path+".3") == nil || names(t, path+".2") == nil {
		t.Fatalf("the numbered files hold %d events, %d before the failed tries: history was pushed out", kept, before)
	}
	if got := names(t, path); got[len(got)-1] != "n0059" {
		t.Fatalf("the newest event is %s, want n0059: events were lost while the rotation failed", got[len(got)-1])
	}

	blocked = false
	logN(l, 60, 61)
	l.Close()
	var all []string
	for n := keep; n >= 1; n-- {
		all = append(all, names(t, fmt.Sprintf("%s.%d", path, n))...)
	}
	all = append(all, names(t, path)...)
	for i := 1; i < len(all); i++ {
		if all[i] <= all[i-1] {
			t.Fatalf("event %s follows %s: wrong order after the rotation was possible again", all[i], all[i-1])
		}
	}
	if cur := names(t, path); len(cur) != 1 || cur[0] != "n0060" {
		t.Fatalf("current file = %v, want only n0060: the rotation did not happen when it was possible again", cur)
	}
	if one := names(t, path+".1"); one[len(one)-1] != "n0059" {
		t.Fatalf(".1 ends with %s, want n0059", one[len(one)-1])
	}
}

// Another daemon that writes the same log rotated it, or somebody removed the file. The
// logger must go on in the file that is at the path, not in the one it has open.
func TestLogFollowsTheFileAtThePath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not rename or remove a file that a logger has open")
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := newFileLogger(path, 1<<20, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	logN(a, 0, 2)
	if err := os.Rename(path, path+".1"); err != nil { // the other daemon's rotation
		t.Fatal(err)
	}
	logN(a, 2, 3)
	if got := names(t, path+".1"); len(got) != 2 {
		t.Fatalf(".1 = %v, want only the two events from before the rotation", got)
	}
	if got := names(t, path); len(got) != 1 || got[0] != "n0002" {
		t.Fatalf("log = %v, want only n0002", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	logN(a, 3, 4)
	if got := names(t, path); len(got) != 1 || got[0] != "n0003" {
		t.Fatalf("log after the file was removed = %v, want only n0003", got)
	}
}

// Two daemons write the same log in turn. Each one counts what the other wrote: no file
// is larger than the limit, and every event is kept once, in order.
func TestTwoLoggersOnOneLogKeepTheLimit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not rename a file that another logger has open")
	}
	const max, keep, total = 400, 5, 30 // 30 events fit in the six files
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := newFileLogger(path, max, keep)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newFileLogger(path, max, keep)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < total; i += 2 {
		logN(a, i, i+1)
		logN(b, i+1, i+2)
	}
	a.Close()
	b.Close()

	var all []string
	for n := keep; n >= 0; n-- {
		file := path
		if n > 0 {
			file = fmt.Sprintf("%s.%d", path, n)
		}
		if st, err := os.Stat(file); err == nil && st.Size() > max {
			t.Fatalf("%s has %d bytes, more than the limit of %d", filepath.Base(file), st.Size(), max)
		}
		all = append(all, names(t, file)...)
	}
	if names(t, path+".3") == nil {
		t.Fatal("the log rotated fewer than three times: the test does not cover rotation by two loggers")
	}
	if len(all) != total {
		t.Fatalf("%d events are kept, want all %d", len(all), total)
	}
	for i, name := range all {
		if want := fmt.Sprintf("n%04d", i); name != want {
			t.Fatalf("event %d is %s, want %s", i, name, want)
		}
	}
}
