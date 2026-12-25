//go:build unix

package daemon

import (
	"os"
	"testing"
	"time"

	"github.com/beshkenadze/agentvault/internal/transport"
)

func mustNew(t *testing.T, path string) *Server {
	t.Helper()
	srv, err := New(path)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { srv.Close() })
	return srv
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// Something clears the directory under a running daemon (the default directory is the
// user's cache directory). The daemon must notice.
func TestOrphanedDaemonNoticesItsFilesAreGone(t *testing.T) {
	for _, gone := range []string{"socket", "lockfile"} {
		t.Run(gone, func(t *testing.T) {
			path := shortSocketPath(t)
			srv := mustNew(t, path)
			if !srv.OwnsFiles() {
				t.Fatal("a fresh daemon does not own its files")
			}
			orphaned := make(chan struct{})
			stop := srv.WatchFiles(5*time.Millisecond, func() { close(orphaned) })
			defer stop()

			select {
			case <-orphaned:
				t.Fatal("the watch fired for a daemon that owns its files")
			case <-time.After(50 * time.Millisecond):
			}
			target := path
			if gone == "lockfile" {
				target = path + ".lock"
			}
			if err := os.Remove(target); err != nil {
				t.Fatal(err)
			}
			select {
			case <-orphaned:
			case <-time.After(10 * time.Second):
				t.Fatalf("the daemon did not notice that its %s is gone", gone)
			}
			// It stops, and leaves behind neither of its files that is still there.
			if err := srv.Close(); err != nil {
				t.Fatal(err)
			}
			if exists(path) || exists(path+".lock") {
				t.Fatalf("after Close: socket exists = %v, lockfile exists = %v, want neither", exists(path), exists(path+".lock"))
			}
		})
	}
}

// The old daemon's files were removed and a new daemon serves on the same path. When
// the old one stops, it must leave the new daemon's socket and lockfile alone.
func TestOrphanedDaemonLeavesTheNewDaemonsFiles(t *testing.T) {
	path := shortSocketPath(t)
	lock := path + ".lock"
	old := mustNew(t, path)
	for _, f := range []string{path, lock} {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	fresh := mustNew(t, path) // the flock of the removed lockfile does not stop it
	go fresh.Serve()

	if old.OwnsFiles() || !fresh.OwnsFiles() {
		t.Fatalf("old owns = %v, fresh owns = %v, want false and true", old.OwnsFiles(), fresh.OwnsFiles())
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if !exists(path) || !exists(lock) || !fresh.OwnsFiles() {
		t.Fatalf("after the old daemon stopped: socket exists = %v, lockfile exists = %v, fresh owns = %v", exists(path), exists(lock), fresh.OwnsFiles())
	}
	conn, err := transport.Dial(path)
	if err != nil {
		t.Fatalf("the new daemon cannot be reached after the old one stopped: %v", err)
	}
	conn.Close()

	if err := fresh.Close(); err != nil {
		t.Fatal(err)
	}
	if exists(path) || exists(lock) {
		t.Fatalf("a daemon that owns its files left them: socket = %v, lockfile = %v", exists(path), exists(lock))
	}
}

// A daemon that stops removes its lockfile. A daemon that starts at that moment has the
// file open already; its flock would be on a file without a name and would exclude
// nobody, so two daemons could start. It must lock the file that is at the path.
func TestInstanceLockIsNeverOnARemovedFile(t *testing.T) {
	path := shortSocketPath(t) + ".lock"
	removed := false
	beforeFlock = func() {
		if !removed {
			removed = true
			if err := os.Remove(path); err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(func() { beforeFlock = func() {} })

	lock, err := acquireInstanceLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.release(path)
	if !removed || !lock.owns(path) {
		t.Fatalf("removed = %v, owns = %v: the lock is not on the file at the path", removed, lock.owns(path))
	}
	if _, err := acquireInstanceLock(path); err != errInstanceLocked {
		t.Fatalf("a second daemon got err = %v, want errInstanceLocked", err)
	}
}

// The same moment, a little earlier: the stopping daemon has removed its lockfile but
// still holds the flock. The starting daemon has that file open; the flock refuses it.
// The path is free, so it must not report "already running".
func TestInstanceLockIgnoresTheLockOnARemovedFile(t *testing.T) {
	path := shortSocketPath(t) + ".lock"
	stopping, err := acquireInstanceLock(path)
	if err != nil {
		t.Fatal(err)
	}
	removed := false
	beforeFlock = func() {
		if !removed {
			removed = true
			if err := os.Remove(path); err != nil { // the stopping daemon's release, up to its unlock
				t.Error(err)
			}
		}
	}
	t.Cleanup(func() { beforeFlock = func() {} })

	starting, err := acquireInstanceLock(path)
	if err != nil {
		t.Fatalf("the starting daemon was refused although the path is free: %v", err)
	}
	defer starting.release(path)
	if !starting.owns(path) || stopping.owns(path) {
		t.Fatalf("starting owns = %v, stopping owns = %v, want true and false", starting.owns(path), stopping.owns(path))
	}
	stopping.release(path) // must leave the starting daemon's lockfile
	if !exists(path) || !starting.owns(path) {
		t.Fatal("the stopping daemon removed the lockfile of the starting one")
	}
}
