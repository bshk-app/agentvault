package bitwarden

// Biometric unlock through the Bitwarden Desktop app. avd speaks the IPC protocol the
// browser extension uses (approach ported from bitwarden-cli-bio,
// https://github.com/jeanregisser/bitwarden-cli-bio, Copyright (c) 2026 Jean Regisser,
// MIT License): a Unix socket
// with length-prefixed JSON frames, an RSA-OAEP key exchange, then AES-256-CBC +
// HMAC-SHA256 messages. Desktop shows the Touch ID prompt and returns the user key.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	desktopUserTimeout   = 60 * time.Second // Touch ID prompt
	desktopMessageMaxAge = 10 * time.Second
	desktopMaxFrame      = 1 << 20
	desktopAttempts      = 4
	// A refusal faster than this came from the app, not from a person at the prompt.
	desktopInstantRefusal = 500 * time.Millisecond
)

// desktopProtocolTimeout bounds each protocol step that needs no user. Tests shorten it.
var desktopProtocolTimeout = 10 * time.Second

var (
	// errDesktopUnavailable: no Bitwarden Desktop socket accepts a connection.
	errDesktopUnavailable = errors.New(`cannot connect to the Bitwarden app: open it; if its settings have "Allow browser integration", turn that on`)
	// errDesktopSilent: Desktop accepted the connection and ignored the key exchange.
	// Its window process answers these requests, so that process is loading or gone.
	errDesktopSilent = errors.New("the Bitwarden app is running but does not answer: quit and reopen it")
	// errDesktopBlocked: the operating system denied access to Desktop's files or socket.
	// macOS guards one app's data from other apps and asks the user once.
	errDesktopBlocked = errors.New("macOS did not let avd read the Bitwarden app's data: in System Settings → Privacy & Security, allow AgentVault (or the terminal that started avd) to access data from other apps, then try again")
	// errDesktopNotReady: Desktop refused the unlock faster than a person can answer a
	// prompt. It does that in its first seconds after a start.
	errDesktopNotReady = errors.New("the Bitwarden app refused Touch ID at once, without a prompt to answer: try again; if it repeats, unlock the Bitwarden app once")
	errDesktopTimeout  = errors.New("the Touch ID prompt of the Bitwarden app was not answered in time: retry when somebody is at the computer")
)

// desktopSilentError is errDesktopSilent with the pid of the app instance that went
// silent (0 when the platform cannot tell), so a restart never hits a newer instance.
type desktopSilentError struct{ pid int }

func (e *desktopSilentError) Error() string        { return errDesktopSilent.Error() }
func (e *desktopSilentError) Is(target error) bool { return target == errDesktopSilent }

// biometricsStatus mirrors Desktop's BiometricsStatus; 0 (Available) is the only usable one.
var biometricsStatus = map[int]string{
	1: "the Bitwarden app needs your master password once: unlock it in the app",
	2: "biometric hardware is unavailable",
	3: `Touch ID unlock is not set up in the Bitwarden app: turn on "Unlock with Touch ID" in its settings`,
	4: `Touch ID unlock is not set up in the Bitwarden app: turn on "Unlock with Touch ID" in its settings`,
	5: "biometric unlock is not supported on this platform",
	6: "the Bitwarden app disconnected",
	7: `Touch ID unlock is not turned on in the Bitwarden app: turn on "Unlock with Touch ID" in its settings`,
	8: `Touch ID unlock is not turned on in the Bitwarden app: turn on "Unlock with Touch ID" in its settings`,
	9: `the Bitwarden app denied the connection: turn on "Allow browser integration" in its settings`,
}

// desktopSocketPaths returns the Desktop IPC socket candidates in lookup order.
func desktopSocketPaths() ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	switch runtime.GOOS {
	case "darwin":
		return []string{
			filepath.Join(home, "Library", "Group Containers", "LTZ2PFU5D6.com.bitwarden.desktop", "s.bw"), // Mac App Store
			filepath.Join(home, "Library", "Caches", "com.bitwarden.desktop", "s.bw"),
		}, nil
	case "linux":
		cache := os.Getenv("XDG_CACHE_HOME")
		if cache == "" {
			cache = filepath.Join(home, ".cache")
		}
		return []string{
			filepath.Join(cache, "com.bitwarden.desktop", "s.bw"),
			filepath.Join(home, ".var", "app", "com.bitwarden.desktop", "cache", "com.bitwarden.desktop", "s.bw"), // Flatpak
		}, nil
	default:
		return nil, fmt.Errorf("biometric unlock through Bitwarden Desktop is not supported on %s", runtime.GOOS)
	}
}

// desktopUnlock is the production unlocker: Touch ID through the Desktop app.
func desktopUnlock(userID string) ([]byte, error) {
	paths, err := desktopSocketPaths()
	if err != nil {
		return nil, err
	}
	return desktopUnlockWith(paths, userID, reviveDesktop)
}

// desktopUnlockWith asks Desktop for the user key. When Desktop is not running or does
// not answer, revive gets a chance to fix that before the next attempt; it reports
// whether another attempt is worth it.
func desktopUnlockWith(paths []string, userID string, revive func(paths []string, cause error) bool) ([]byte, error) {
	revived := false
	for attempt := 1; ; attempt++ {
		key, err := desktopUserKey(paths, userID)
		if err == nil {
			return key, nil
		}
		down := errors.Is(err, errDesktopUnavailable) || errors.Is(err, errDesktopSilent)
		// An instant refusal comes from the app while it starts, so it is asked again
		// only after this unlock revived the app. Otherwise it can be the user's quick
		// Cancel, and a canceled prompt is not shown again.
		starting := revived && errors.Is(err, errDesktopNotReady)
		if !(down || starting) || attempt == desktopAttempts || !revive(paths, err) {
			return nil, err
		}
		revived = revived || down
	}
}

// announceCLI is the first frame of every connection. Desktop 2026.10.2+ drops clients
// that do not send it.
func announceCLI(conn net.Conn) error {
	return writeFrame(conn, map[string]string{"clientType": "cli"})
}

// desktopUserKey asks Bitwarden Desktop to unlock userID with biometrics and returns the
// raw user key. The caller must zero it.
func desktopUserKey(paths []string, userID string) ([]byte, error) {
	conn, err := dialFirst(paths)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	appID, err := newAppID()
	if err != nil {
		return nil, err
	}
	c := &desktopClient{conn: conn, appID: appID, userID: userID, now: time.Now}
	pid := peerPID(conn)
	if err := announceCLI(conn); err != nil {
		return nil, err
	}
	if err := c.setup(); err != nil {
		if errors.Is(err, errDesktopSilent) {
			return nil, &desktopSilentError{pid: pid}
		}
		return nil, err
	}

	r, err := c.call("getBiometricsStatusForUser", desktopProtocolTimeout)
	if err != nil {
		return nil, err
	}
	var status int
	if err := json.Unmarshal(r.Response, &status); err != nil {
		return nil, fmt.Errorf("bitwarden desktop: bad status reply: %w", err)
	}
	if status != 0 {
		if msg, ok := biometricsStatus[status]; ok {
			return nil, errors.New(msg)
		}
		return nil, fmt.Errorf("biometric unlock is unavailable in the Bitwarden app (status %d)", status)
	}

	asked := c.now()
	r, err = c.call("unlockWithBiometricsForUser", desktopUserTimeout)
	if err != nil {
		return nil, err
	}
	var ok bool
	_ = json.Unmarshal(r.Response, &ok)
	if !ok || r.UserKeyB64 == "" {
		if c.now().Sub(asked) < desktopInstantRefusal {
			return nil, errDesktopNotReady
		}
		return nil, errors.New("Touch ID was denied or canceled in the Bitwarden app")
	}
	key, err := base64.StdEncoding.DecodeString(r.UserKeyB64)
	if err != nil {
		return nil, errors.New("bitwarden desktop: malformed user key")
	}
	return key, nil
}

func dialFirst(paths []string) (net.Conn, error) {
	blocked := false
	for _, p := range paths {
		conn, err := net.DialTimeout("unix", p, 5*time.Second)
		if err == nil {
			return conn, nil
		}
		blocked = blocked || errors.Is(err, fs.ErrPermission)
	}
	if blocked {
		return nil, errDesktopBlocked
	}
	return nil, errDesktopUnavailable
}

func newAppID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "agentvault-" + hex.EncodeToString(b), nil
}

type desktopClient struct {
	conn   net.Conn
	appID  string
	userID string
	key    []byte // 64-byte shared secret: AES key | HMAC key
	nextID int
	now    func() time.Time
}

// desktopInbound is a frame from Desktop. Message is an encrypted desktopReply.
type desktopInbound struct {
	Command      string          `json:"command"`
	AppID        string          `json:"appId"`
	SharedSecret string          `json:"sharedSecret"`
	Message      json.RawMessage `json:"message"`
}

type desktopReply struct {
	MessageID  int             `json:"messageId"`
	Timestamp  int64           `json:"timestamp"`
	Response   json.RawMessage `json:"response"`
	UserKeyB64 string          `json:"userKeyB64"`
}

// encMessage is Bitwarden's EncryptionType 2 (AesCbc256_HmacSha256_B64) on the wire.
type encMessage struct {
	EncryptionType  int    `json:"encryptionType"`
	EncryptedString string `json:"encryptedString"`
	IV              string `json:"iv"`
	Data            string `json:"data"`
	Mac             string `json:"mac"`
}

func (c *desktopClient) id() int {
	id := c.nextID
	c.nextID++
	return id
}

func (c *desktopClient) millis() int64 { return c.now().UnixMilli() }

func (c *desktopClient) post(message any) error {
	return writeFrame(c.conn, map[string]any{"appId": c.appID, "message": message})
}

// setup runs the key exchange: Desktop encrypts a fresh shared secret to our RSA key.
func (c *desktopClient) setup() error {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	pub, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return err
	}
	if err := c.post(map[string]any{
		"command":   "setupEncryption",
		"publicKey": base64.StdEncoding.EncodeToString(pub),
		"userId":    c.userID,
		"messageId": c.id(),
		"timestamp": c.millis(),
	}); err != nil {
		return err
	}

	deadline := c.now().Add(desktopProtocolTimeout)
	for {
		in, err := c.read(deadline)
		if errors.Is(err, errDesktopTimeout) {
			return errDesktopSilent
		}
		if err != nil {
			return err
		}
		if err := c.control(in); err != nil {
			return err
		}
		if in.Command != "setupEncryption" || in.AppID != c.appID || in.SharedSecret == "" {
			continue
		}
		enc, err := base64.StdEncoding.DecodeString(in.SharedSecret)
		if err != nil {
			return errors.New("bitwarden desktop: malformed shared secret")
		}
		secret, err := rsa.DecryptOAEP(sha1.New(), nil, priv, enc, nil)
		if err != nil {
			return fmt.Errorf("bitwarden desktop: key exchange: %w", err)
		}
		if len(secret) != 64 {
			return fmt.Errorf("bitwarden desktop: shared secret is %d bytes, want 64", len(secret))
		}
		c.key = secret
		return nil
	}
}

// call sends an encrypted command and waits for the reply with the same messageId.
func (c *desktopClient) call(command string, timeout time.Duration) (desktopReply, error) {
	id := c.id()
	plain, err := json.Marshal(map[string]any{
		"command":   command,
		"userId":    c.userID,
		"messageId": id,
		"timestamp": c.millis(),
	})
	if err != nil {
		return desktopReply{}, err
	}
	iv, ct, mac, err := sealCBCHMAC(c.key, plain)
	if err != nil {
		return desktopReply{}, err
	}
	b64 := base64.StdEncoding.EncodeToString
	if err := c.post(encMessage{
		EncryptionType:  2,
		EncryptedString: "2." + b64(iv) + "|" + b64(ct) + "|" + b64(mac),
		IV:              b64(iv),
		Data:            b64(ct),
		Mac:             b64(mac),
	}); err != nil {
		return desktopReply{}, err
	}

	deadline := c.now().Add(timeout)
	for {
		in, err := c.read(deadline)
		if err != nil {
			return desktopReply{}, err
		}
		if err := c.control(in); err != nil {
			return desktopReply{}, err
		}
		if in.AppID != c.appID || len(in.Message) == 0 || in.Command == "setupEncryption" {
			continue
		}
		plain, err := c.open(in.Message)
		if err != nil {
			return desktopReply{}, err
		}
		var r desktopReply
		if err := json.Unmarshal(plain, &r); err != nil {
			return desktopReply{}, fmt.Errorf("bitwarden desktop: bad reply: %w", err)
		}
		age := c.now().Sub(time.UnixMilli(r.Timestamp))
		if age > desktopMessageMaxAge || age < -desktopMessageMaxAge || r.MessageID != id {
			continue
		}
		return r, nil
	}
}

// control handles Desktop's unencrypted control frames.
func (c *desktopClient) control(in desktopInbound) error {
	switch in.Command {
	case "invalidateEncryption":
		if in.AppID == c.appID {
			return errors.New("bitwarden desktop invalidated the connection")
		}
	case "wrongUserId":
		if in.AppID != "" && in.AppID != c.appID {
			return nil // Desktop broadcasts replies; this one is for another client
		}
		return errors.New("the Bitwarden app switched to another account during the unlock: try again")
	case "verifyDesktopIPCFingerprint":
		log.Printf("bitwarden: the Bitwarden app asks to approve the AgentVault connection; approve it in the app")
	}
	return nil
}

func (c *desktopClient) open(raw json.RawMessage) ([]byte, error) {
	var m encMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("bitwarden desktop: bad message: %w", err)
	}
	ivS, dataS, macS := m.IV, m.Data, m.Mac
	if ivS == "" {
		parts := strings.Split(strings.TrimPrefix(m.EncryptedString, "2."), "|")
		if len(parts) != 3 {
			return nil, errors.New("bitwarden desktop: unencrypted or malformed message")
		}
		ivS, dataS, macS = parts[0], parts[1], parts[2]
	}
	dec := base64.StdEncoding.DecodeString
	iv, err1 := dec(ivS)
	ct, err2 := dec(dataS)
	mac, err3 := dec(macS)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, errors.New("bitwarden desktop: malformed encrypted message")
	}
	return openCBCHMAC(c.key, iv, ct, mac)
}

func (c *desktopClient) read(deadline time.Time) (desktopInbound, error) {
	if err := c.conn.SetReadDeadline(deadline); err != nil {
		return desktopInbound{}, err
	}
	b, err := readFrame(c.conn)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return desktopInbound{}, errDesktopTimeout
		}
		return desktopInbound{}, fmt.Errorf("bitwarden desktop connection: %w", err)
	}
	var in desktopInbound
	if err := json.Unmarshal(b, &in); err != nil {
		return desktopInbound{}, nil // not JSON: skip, like the Desktop client does
	}
	return in, nil
}

// writeFrame writes one frame: 4-byte little-endian length, then JSON.
func writeFrame(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	frame := make([]byte, 4, 4+len(b))
	binary.LittleEndian.PutUint32(frame, uint32(len(b)))
	_, err = w.Write(append(frame, b...))
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(hdr[:])
	if n > desktopMaxFrame {
		return nil, fmt.Errorf("frame of %d bytes is too large", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}
