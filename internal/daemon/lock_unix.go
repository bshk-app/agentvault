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
		l := fileInstanceLock{f: f}
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		current := l.owns(path)
		if err == nil && current {
			return l, nil
		}
		if err == nil {
			_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		}
		_ = f.Close()
		if current {
			if errors.Is(err, unix.EWOULDBLOCK) {
				return nil, errInstanceLocked
			}
			return nil, fmt.Errorf("flock lockfile: %w", err)
		}
		// The file is no longer the one at the path: a daemon that stopped just now
		// removed it between the open and the flock. Its lock says nothing about the
		// path, held or not: take the file that is at the path now.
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
