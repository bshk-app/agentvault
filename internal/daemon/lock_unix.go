//go:build unix

package daemon

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

type fileInstanceLock struct {
	f *os.File
}

// beforeFlock runs between the open and the flock. Tests use it to remove the file there.
var beforeFlock = func() {}

func acquireInstanceLock(path string) (instanceLock, error) {
	for range 5 {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open lockfile: %w", err)
		}
		beforeFlock()
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			_ = f.Close()
			if errors.Is(err, unix.EWOULDBLOCK) {
				return nil, errInstanceLocked
			}
			return nil, fmt.Errorf("flock lockfile: %w", err)
		}
		l := fileInstanceLock{f: f}
		if l.owns(path) {
			return l, nil
		}
		// A daemon that stopped just now removed the file between the open and the
		// flock. A lock on a file without a name excludes nobody: take the file that
		// is at the path now.
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
	}
	return nil, fmt.Errorf("lockfile %s keeps being replaced", path)
}

func (l fileInstanceLock) owns(path string) bool {
	held, err := l.f.Stat()
	if err != nil {
		return false
	}
	disk, err := os.Stat(path)
	return err == nil && os.SameFile(held, disk)
}

// release removes the lockfile first, while the lock is held: after the unlock the path
// can name the lockfile of a daemon that started meanwhile.
func (l fileInstanceLock) release(path string) {
	if l.owns(path) {
		_ = os.Remove(path)
	}
	_ = unix.Flock(int(l.f.Fd()), unix.LOCK_UN)
	_ = l.f.Close()
}
