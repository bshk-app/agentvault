//go:build darwin

package bitwarden

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
)

func TestDesktopPIDIsTheSocketOwner(t *testing.T) {
	path := socketPath(t)
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(io.Discard, conn) // like Desktop: open until the client leaves
				conn.Close()
			}()
		}
	}()

	pid, ok := desktopPID([]string{path})
	if !ok || pid != os.Getpid() {
		t.Fatalf("desktopPID = %d, %v, want this process %d", pid, ok, os.Getpid())
	}
	if hasWindowProcess(pid) {
		t.Fatal("a test process has no renderer child")
	}
	if _, ok := desktopPID([]string{"/nonexistent/s.bw"}); ok {
		t.Fatal("desktopPID found an owner for a socket nobody serves")
	}
}

// Only the instance that went silent is restarted. An instance that started since then
// has no window process yet either, and must be left alone.
func TestDesktopStuckIsOnlyTheInstanceThatWentSilent(t *testing.T) {
	path := socketPath(t)
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(io.Discard, conn)
				conn.Close()
			}()
		}
	}()

	me := os.Getpid()
	if pid, running, stuck := desktopStuck([]string{path}, me); pid != me || !running || !stuck {
		t.Fatalf("same instance: pid=%d running=%v stuck=%v, want this process, running, stuck", pid, running, stuck)
	}
	if _, running, stuck := desktopStuck([]string{path}, me+1); !running || stuck {
		t.Fatalf("newer instance: running=%v stuck=%v, want running and not stuck", running, stuck)
	}
	if _, running, stuck := desktopStuck([]string{"/nonexistent/s.bw"}, me); running || stuck {
		t.Fatalf("no instance: running=%v stuck=%v, want neither", running, stuck)
	}
}

func TestSilentDesktopErrorCarriesItsPID(t *testing.T) {
	shortProtocolTimeout(t)
	f := &fakeDesktop{t: t, silent: 1}
	path := f.start()
	_, err := desktopUserKey([]string{path}, "user-1")
	var silent *desktopSilentError
	if !errors.As(err, &silent) || silent.pid != os.Getpid() || !errors.Is(err, errDesktopSilent) {
		t.Fatalf("err = %#v, want a silent error with this process as the instance", err)
	}
}
