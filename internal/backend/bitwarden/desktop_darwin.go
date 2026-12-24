//go:build darwin

package bitwarden

import (
	"errors"
	"log"
	"net"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	desktopBundleID     = "com.bitwarden.desktop"
	desktopStartTimeout = 20 * time.Second
	desktopQuitTimeout  = 10 * time.Second
	desktopSettlePause  = 3 * time.Second
)

// reviveDesktop starts the Bitwarden app when it is not running, and restarts it when
// it runs without its window process. That process answers unlock requests; without it
// the app shows a blank window and holds nothing unsaved, so a restart loses nothing.
// An app that refuses Touch ID at once is still starting: it gets a moment.
func reviveDesktop(paths []string, cause error) bool {
	if errors.Is(cause, errDesktopNotReady) {
		time.Sleep(desktopSettlePause)
		return true
	}
	var silent *desktopSilentError
	if errors.As(cause, &silent) {
		pid, running, stuck := desktopStuck(paths, silent.pid)
		switch {
		case stuck:
			log.Printf("bitwarden: the Bitwarden app (pid %d) runs without its window process; restarting it", pid)
			if !quitProcess(pid) {
				return false
			}
		case running:
			return true // still loading, or a newer instance: ask again
		}
	}
	return startDesktop(paths)
}

// desktopStuck reports whether the app instance that went silent still owns the socket
// and has no window process: only that instance is restarted.
func desktopStuck(paths []string, silentPID int) (pid int, running, stuck bool) {
	pid, running = desktopPID(paths)
	return pid, running, running && pid == silentPID && !hasWindowProcess(pid)
}

// desktopPID returns the pid of the process that serves the Desktop socket.
func desktopPID(paths []string) (int, bool) {
	conn, err := dialFirst(paths)
	if err != nil {
		return 0, false
	}
	defer conn.Close()
	pid := peerPID(conn)
	_ = announceCLI(conn)
	return pid, pid > 0
}

// peerPID returns the pid of the process on the other end of conn, or 0.
func peerPID(conn net.Conn) int {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0
	}
	pid := 0
	if cerr := raw.Control(func(fd uintptr) {
		pid, err = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	}); cerr != nil || err != nil {
		return 0
	}
	return pid
}

// hasWindowProcess reports whether the app still has its renderer child. Any doubt
// counts as yes: the app is restarted only when the process is known to be gone.
func hasWindowProcess(pid int) bool {
	err := exec.Command("/usr/bin/pgrep", "-P", strconv.Itoa(pid), "-f", `Helper \(Renderer\)`).Run()
	var ee *exec.ExitError
	return !(errors.As(err, &ee) && ee.ExitCode() == 1) // 1: no process matched
}

// quitProcess asks pid to quit and waits until it is gone.
func quitProcess(pid int) bool {
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return errors.Is(err, syscall.ESRCH)
	}
	for deadline := time.Now().Add(desktopQuitTimeout); time.Now().Before(deadline); {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

// startDesktop opens the Bitwarden app in the background and waits for its socket.
func startDesktop(paths []string) bool {
	if err := exec.Command("/usr/bin/open", "-g", "-b", desktopBundleID).Run(); err != nil {
		return false
	}
	for deadline := time.Now().Add(desktopStartTimeout); time.Now().Before(deadline); {
		if conn, err := dialFirst(paths); err == nil {
			_ = announceCLI(conn)
			conn.Close()
			time.Sleep(desktopSettlePause) // its window process loads after the socket opens
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return false
}
