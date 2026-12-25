package daemon

import "errors"

// errInstanceLocked is returned by acquireInstanceLock when another avd instance already
// owns the process-wide lock for the socket path.
var errInstanceLocked = errors.New("instance already locked")

// instanceLock is the platform-specific single-instance guard held for the daemon's
// lifetime. Closing it releases the lock.
type instanceLock interface {
	// owns reports whether path still names the lock file this daemon holds. It is
	// false when the file was removed or replaced under the running daemon.
	owns(path string) bool
	// release drops the lock and removes the lockfile at path if it is this daemon's.
	release(path string)
}

// ErrAlreadyRunning is returned by New when another avd serves the same path.
var ErrAlreadyRunning = errors.New("avd already running")
