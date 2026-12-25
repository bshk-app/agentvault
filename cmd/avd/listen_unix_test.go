//go:build unix

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/beshkenadze/agentvault/internal/daemon"
)

// launchd starts its avd while a daemon that `av` started serves the path. It must
// wait and take over when that daemon stops; a daemon that nobody restarts is refused.
func TestListenWaitsWhileAnotherDaemonServes(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "avl") // a socket path must be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "avd.sock")
	serving, err := daemon.New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer serving.Close()

	same := func() bool { return false }
	if _, err := listen(path, false, time.Millisecond, same); !errors.Is(err, daemon.ErrAlreadyRunning) {
		t.Fatalf("without wait: err = %v, want ErrAlreadyRunning", err)
	}
	type result struct {
		srv *daemon.Server
		err error
	}
	got := make(chan result, 1)
	go func() {
		srv, err := listen(path, true, 5*time.Millisecond, same)
		got <- result{srv, err}
	}()
	select {
	case r := <-got:
		t.Fatalf("listen returned (%v) while the other daemon serves", r.err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := serving.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-got:
		if r.err != nil {
			t.Fatalf("after the other daemon stopped: %v", r.err)
		}
		r.srv.Close()
	case <-time.After(10 * time.Second):
		t.Fatal("the waiting daemon did not take over")
	}
}

// An upgrade replaced the program of a waiting daemon. It runs the old version, so it
// must stop waiting instead of taking the path when the serving daemon stops.
func TestListenStopsWaitingWhenItsProgramWasReplaced(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "avl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "avd.sock")
	serving, err := daemon.New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer serving.Close()

	exe := filepath.Join(dir, "avd")
	if err := os.WriteFile(exe, []byte("old"), 0o700); err != nil {
		t.Fatal(err)
	}
	replaced := fileWatch(exe)
	if replaced() {
		t.Fatal("a file that did not change is reported as replaced")
	}
	next := filepath.Join(dir, "avd.new")
	if err := os.WriteFile(next, []byte("new"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, exe); err != nil { // what an upgrade does
		t.Fatal(err)
	}
	if srv, err := listen(path, true, time.Millisecond, replaced); !errors.Is(err, errReplaced) {
		if srv != nil {
			srv.Close()
		}
		t.Fatalf("err = %v, want errReplaced", err)
	}
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}
	if !replaced() {
		t.Fatal("a removed file is not reported as replaced")
	}
}
