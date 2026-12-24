//go:build !windows

package bitwarden

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeDesktop plays the Bitwarden Desktop side of the IPC protocol on a Unix socket.
type fakeDesktop struct {
	t         *testing.T
	status    int
	unlockOK  bool
	userKey   []byte
	wrongUser bool
	tamper    bool
	silent    int           // this many first connections get no answer, like Desktop without its window process
	think     time.Duration // how long the unlock takes: a person at the Touch ID prompt

	announce string // clientType of the first frame
	userIDs  []string
	done     chan struct{} // closed when serve returns; read the fields above only after it
}

// socketPath returns a short socket path: Unix socket paths are limited.
func socketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "bwd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "s.bw")
}

func (f *fakeDesktop) start() string {
	f.t.Helper()
	path := socketPath(f.t)
	f.startAt(path)
	return path
}

func (f *fakeDesktop) startAt(path string) {
	f.t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		f.t.Fatal(err)
	}
	f.done = make(chan struct{})
	f.t.Cleanup(func() { <-f.done })
	f.t.Cleanup(func() { ln.Close() }) // runs first (LIFO): unblocks Accept if nobody connected
	go func() {
		defer close(f.done)
		for i := 0; i <= f.silent; i++ {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if i < f.silent {
				_, _ = io.Copy(io.Discard, conn) // until the client gives up
			} else {
				f.serve(conn)
			}
			conn.Close()
		}
	}()
}

func (f *fakeDesktop) serve(conn net.Conn) {
	var hello struct {
		ClientType string `json:"clientType"`
	}
	if !f.readJSON(conn, &hello) {
		return
	}
	f.announce = hello.ClientType

	var setup struct {
		AppID   string `json:"appId"`
		Message struct {
			Command   string `json:"command"`
			PublicKey string `json:"publicKey"`
			UserID    string `json:"userId"`
		} `json:"message"`
	}
	if !f.readJSON(conn, &setup) || setup.Message.Command != "setupEncryption" {
		f.t.Errorf("first message = %+v, want setupEncryption", setup.Message)
		return
	}
	appID := setup.AppID
	f.userIDs = append(f.userIDs, setup.Message.UserID)
	// Desktop broadcasts replies: another client's mismatch must not abort this unlock.
	_ = writeFrame(conn, map[string]string{"command": "wrongUserId", "appId": "other"})
	if f.wrongUser {
		_ = writeFrame(conn, map[string]string{"command": "wrongUserId", "appId": appID})
		return
	}
	der, _ := base64.StdEncoding.DecodeString(setup.Message.PublicKey)
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		f.t.Errorf("public key: %v", err)
		return
	}
	secret := make([]byte, 64)
	_, _ = rand.Read(secret)
	enc, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub.(*rsa.PublicKey), secret, nil)
	if err != nil {
		f.t.Errorf("encrypt secret: %v", err)
		return
	}
	// A frame for another client must be ignored.
	_ = writeFrame(conn, map[string]string{"command": "setupEncryption", "appId": "other", "sharedSecret": "AAAA"})
	_ = writeFrame(conn, map[string]string{"command": "setupEncryption", "appId": appID, "sharedSecret": base64.StdEncoding.EncodeToString(enc)})

	for {
		var outer struct {
			Message encMessage `json:"message"`
		}
		if !f.readJSON(conn, &outer) {
			return
		}
		dec := base64.StdEncoding.DecodeString
		iv, _ := dec(outer.Message.IV)
		ct, _ := dec(outer.Message.Data)
		mac, _ := dec(outer.Message.Mac)
		plain, err := openCBCHMAC(secret, iv, ct, mac)
		if err != nil {
			f.t.Errorf("open request: %v", err)
			return
		}
		var req struct {
			Command   string `json:"command"`
			MessageID int    `json:"messageId"`
			UserID    string `json:"userId"`
		}
		_ = json.Unmarshal(plain, &req)
		f.userIDs = append(f.userIDs, req.UserID)

		reply := map[string]any{"messageId": req.MessageID, "timestamp": time.Now().UnixMilli()}
		switch req.Command {
		case "getBiometricsStatusForUser":
			reply["response"] = f.status
		case "unlockWithBiometricsForUser":
			time.Sleep(f.think)
			reply["timestamp"] = time.Now().UnixMilli()
			reply["response"] = f.unlockOK
			if f.unlockOK {
				reply["userKeyB64"] = base64.StdEncoding.EncodeToString(f.userKey)
			}
		}
		// A stale reply with the same id must be ignored.
		stale := map[string]any{"messageId": req.MessageID, "timestamp": time.Now().Add(-time.Minute).UnixMilli(), "response": 99}
		f.sendEncrypted(conn, appID, secret, stale, false)
		f.sendEncrypted(conn, appID, secret, reply, f.tamper)
	}
}

func (f *fakeDesktop) sendEncrypted(conn net.Conn, appID string, secret []byte, v any, tamper bool) {
	b, _ := json.Marshal(v)
	iv, ct, mac, _ := sealCBCHMAC(secret, b)
	if tamper {
		mac[0] ^= 1
	}
	b64 := base64.StdEncoding.EncodeToString
	_ = writeFrame(conn, map[string]any{"appId": appID, "message": encMessage{EncryptionType: 2, IV: b64(iv), Data: b64(ct), Mac: b64(mac)}})
}

func (f *fakeDesktop) readJSON(conn net.Conn, v any) bool {
	b, err := readFrame(conn)
	if err != nil {
		return false
	}
	if err := json.Unmarshal(b, v); err != nil {
		f.t.Errorf("bad frame %q: %v", b, err)
		return false
	}
	return true
}

func TestDesktopUserKeyReturnsKeyFromDesktop(t *testing.T) {
	want := bytes.Repeat([]byte{7}, 64)
	f := &fakeDesktop{t: t, unlockOK: true, userKey: want}
	path := f.start()

	got, err := desktopUserKey([]string{"/nonexistent/s.bw", path}, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("user key = %x, want %x", got, want)
	}
	<-f.done
	if f.announce != "cli" {
		t.Fatalf("first frame clientType = %q, want cli", f.announce)
	}
	for _, id := range f.userIDs {
		if id != "user-1" {
			t.Fatalf("userIds sent = %v, want user-1 everywhere", f.userIDs)
		}
	}
}

func TestDesktopUserKeyErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    fakeDesktop
		want string
	}{
		{"biometrics off", fakeDesktop{status: 7}, "Unlock with Touch ID"},
		{"denied", fakeDesktop{unlockOK: false, think: desktopInstantRefusal + 100*time.Millisecond}, "denied or canceled"},
		{"refused at once", fakeDesktop{unlockOK: false}, "without a prompt to answer"},
		{"wrong account", fakeDesktop{wrongUser: true}, "another account"},
		{"tampered reply", fakeDesktop{tamper: true}, "integrity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.f
			f.t = t
			path := f.start()
			_, err := desktopUserKey([]string{path}, "user-1")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestDesktopUnavailable(t *testing.T) {
	_, err := desktopUserKey([]string{"/nonexistent/s.bw"}, "user-1")
	if !errors.Is(err, errDesktopUnavailable) {
		t.Fatalf("err = %v, want errDesktopUnavailable", err)
	}
}

// A socket the operating system does not let avd reach is not "the app is not
// running": starting the app would not help, and the message must say what to allow.
func TestDesktopBlockedByTheSystem(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	f := &fakeDesktop{t: t}
	path := f.start()
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	revived := false
	_, err := desktopUnlockWith([]string{"/nonexistent/s.bw", path}, "user-1", func([]string, error) bool {
		revived = true
		return true
	})
	if !errors.Is(err, errDesktopBlocked) || revived {
		t.Fatalf("err = %v, revived = %v, want errDesktopBlocked without a revive", err, revived)
	}
}

func shortProtocolTimeout(t *testing.T) {
	t.Helper()
	old := desktopProtocolTimeout
	desktopProtocolTimeout = 500 * time.Millisecond // long enough for a healthy fake on a loaded machine
	t.Cleanup(func() { desktopProtocolTimeout = old })
}

func TestDesktopUnlockRetriesAfterReviveWhenDesktopIsSilent(t *testing.T) {
	shortProtocolTimeout(t)
	want := bytes.Repeat([]byte{7}, 64)
	f := &fakeDesktop{t: t, unlockOK: true, userKey: want, silent: 1}
	path := f.start()

	var causes []error
	got, err := desktopUnlockWith([]string{path}, "user-1", func(_ []string, cause error) bool {
		causes = append(causes, cause)
		return true
	})
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("key = %x, err = %v", got, err)
	}
	if len(causes) != 1 || !errors.Is(causes[0], errDesktopSilent) {
		t.Fatalf("revive causes = %v, want one errDesktopSilent", causes)
	}
}

func TestDesktopUnlockStartsDesktopThatIsNotRunning(t *testing.T) {
	want := bytes.Repeat([]byte{7}, 64)
	f := &fakeDesktop{t: t, unlockOK: true, userKey: want}
	path := socketPath(t)

	var causes []error
	got, err := desktopUnlockWith([]string{path}, "user-1", func(_ []string, cause error) bool {
		causes = append(causes, cause)
		f.startAt(path)
		return true
	})
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("key = %x, err = %v", got, err)
	}
	if len(causes) != 1 || !errors.Is(causes[0], errDesktopUnavailable) {
		t.Fatalf("revive causes = %v, want one errDesktopUnavailable", causes)
	}
}

// Desktop refuses the unlock at once in its first seconds after a start. After avd
// started it, that is not the user's refusal: the unlock is asked again.
func TestDesktopUnlockAsksAgainWhenTheAppItStartedRefusesAtOnce(t *testing.T) {
	want := bytes.Repeat([]byte{7}, 64)
	path := socketPath(t)
	starting := &fakeDesktop{t: t, unlockOK: false}

	var causes []error
	got, err := desktopUnlockWith([]string{path}, "user-1", func(_ []string, cause error) bool {
		causes = append(causes, cause)
		if len(causes) == 1 { // not running: start it
			starting.startAt(path)
			return true
		}
		<-starting.done
		_ = os.Remove(path)
		ready := &fakeDesktop{t: t, unlockOK: true, userKey: want}
		ready.startAt(path)
		return true
	})
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("key = %x, err = %v", got, err)
	}
	if len(causes) != 2 || !errors.Is(causes[0], errDesktopUnavailable) || !errors.Is(causes[1], errDesktopNotReady) {
		t.Fatalf("revive causes = %v, want unavailable then not ready", causes)
	}
}

// From an app that was running all along, an instant refusal can be the user's quick
// Cancel: the prompt is not shown again.
func TestDesktopUnlockDoesNotAskAgainAfterAQuickCancel(t *testing.T) {
	f := &fakeDesktop{t: t, unlockOK: false}
	path := f.start()
	_, err := desktopUnlockWith([]string{path}, "user-1", func([]string, error) bool {
		t.Error("revive called: the prompt would be shown again")
		return true
	})
	if !errors.Is(err, errDesktopNotReady) {
		t.Fatalf("err = %v, want errDesktopNotReady", err)
	}
}

func TestDesktopUnlockGivesUp(t *testing.T) {
	shortProtocolTimeout(t)
	t.Run("after a bounded number of attempts", func(t *testing.T) {
		f := &fakeDesktop{t: t, silent: desktopAttempts}
		path := f.start()
		revives := 0
		_, err := desktopUnlockWith([]string{path}, "user-1", func([]string, error) bool { revives++; return true })
		if !errors.Is(err, errDesktopSilent) || revives != desktopAttempts-1 {
			t.Fatalf("err = %v, revives = %d, want errDesktopSilent after %d", err, revives, desktopAttempts-1)
		}
	})
	t.Run("when revive cannot help", func(t *testing.T) {
		revives := 0
		_, err := desktopUnlockWith([]string{"/nonexistent/s.bw"}, "user-1", func([]string, error) bool { revives++; return false })
		if !errors.Is(err, errDesktopUnavailable) || revives != 1 {
			t.Fatalf("err = %v, revives = %d, want errDesktopUnavailable after 1", err, revives)
		}
	})
	t.Run("without revive when the user refused", func(t *testing.T) {
		f := &fakeDesktop{t: t, unlockOK: false, think: desktopInstantRefusal + 100*time.Millisecond}
		path := f.start()
		_, err := desktopUnlockWith([]string{path}, "user-1", func([]string, error) bool {
			t.Error("revive called for a refusal")
			return true
		})
		if err == nil || !strings.Contains(err.Error(), "denied or canceled") {
			t.Fatalf("err = %v, want denied or canceled", err)
		}
	})
}

// Reference vector made with Node's crypto the way bitwarden-cli-bio encrypts:
// key = bytes 0..63, iv = bytes 100..115.
func TestOpenCBCHMACMatchesNodeReference(t *testing.T) {
	key := make([]byte, 64)
	for i := range key {
		key[i] = byte(i)
	}
	dec := func(s string) []byte {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	got, err := openCBCHMAC(key,
		dec("ZGVmZ2hpamtsbW5vcHFycw=="),
		dec("tnFonM4DyO5+0WCxRoEa8m4e6Y4ZA3N6a1FyLiVG4hA="),
		dec("9AjU/4RhQQfJ+duMdW02geQN6VMzac9/mBLFq4L3G+s="))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"messageId":1,"response":true}` {
		t.Fatalf("plaintext = %q", got)
	}
}

func TestFrameRejectsOversizedLength(t *testing.T) {
	_, err := readFrame(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff}))
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("err = %v, want too large", err)
	}
}
