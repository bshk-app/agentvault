// Package daemon implements the avd serve loop. The dispatch handles "ping",
// "resolve" (broker secrets into the session), the streaming "scrub"/"scrub_flush"
// (layer-2 redaction), and "service" (login-item register/unregister/status); later
// phases add lock/etc. on the same dispatch.
package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/beshkenadze/agentvault/internal/audit"
	"github.com/beshkenadze/agentvault/internal/backend"
	"github.com/beshkenadze/agentvault/internal/ipc"
	"github.com/beshkenadze/agentvault/internal/loginitem"
	"github.com/beshkenadze/agentvault/internal/redact"
	"github.com/beshkenadze/agentvault/internal/transport"
)

// DefaultTTL is the single source of truth for the session window: it is the TTL
// cmd/avd passes to NewSession AND the window the "unlock" RPC opens the session for,
// so the unlock duration and the session's default TTL can never drift. The resolver
// refreshes the deadline per issued value via session.Issue (session.ttl).
const DefaultTTL = 15 * time.Minute

// connIdleTimeout bounds how long a connection may sit IDLE between requests
// before the daemon reaps it, so a peer that connects and then stalls can't park
// a goroutine forever. It is deliberately GENEROUS: the deadline is reset per
// request (before each Decode and before each Encode in handle), so a long but
// active stream — `av scrub` piping tool output with gaps — is never killed; only
// a peer that goes silent for the whole window times out. `av run`'s single quick
// resolve RPC is trivially within it.
const connIdleTimeout = 5 * time.Minute

// Server owns the unix-socket listener and serves the JSON-RPC dispatch.
type Server struct {
	ln       net.Listener
	lock     instanceLock // exclusive process-wide lock held for the daemon's lifetime (I-1)
	lockPath string
	sockPath string      // the socket path; sock is the file it named when this daemon began to listen
	sock     os.FileInfo // nil where the endpoint is not a file (Windows named pipe)
	closing  sync.Once
	// checkPeer gates every connection on a peer-credential check. It defaults to
	// transport.CheckPeer in New; it is an injectable seam so the reject-and-close
	// security path is testable (a foreign UID can't be forged locally).
	checkPeer func(net.Conn) error
	// resolver issues secrets for the "resolve" method. It is injected via
	// SetResolver (nil until wired): production wires NewResolver(realRegistry,
	// NewStubPresence(), session); tests wire a mock-backed one.
	resolver *Resolver
	// reg is the SAME backend registry the resolver holds, captured in SetResolver so
	// the "add"/"rm" methods can reach a writable backend (registry.Writer). It is the
	// write side of resolve's read side: one registry, no second source of truth.
	reg *backend.Registry
	// session holds the values issued since unlock; the scrub stream masks against
	// it. SetResolver captures the resolver's session so scrub redacts the SAME
	// values resolve issues into (single source of truth).
	session *Session
	// presence serves the "unlock" RPC: one Prompt = one native presence check
	// (Touch ID in production, the env-gated stub in tests). It is injected via
	// SetPresence and MUST be the SAME presence the resolver holds, so unlock and
	// dangerous-tier resolve share one auth seam.
	presence Presence
	// audit records ONE metadata-only entry per unlock and lock. Default
	// audit.NopLogger; injected via SetAudit (the real daemon wires a FileLogger).
	// SECURITY: only Kind is recorded for unlock/lock — no value can reach it.
	audit audit.Logger
	// idleTimeout bounds the per-connection idle deadline in handle. It defaults to
	// connIdleTimeout in New; it is an injectable seam so the reap-on-stall path is
	// testable without a multi-minute wait (a test sets a tiny value). It is reset
	// per request, so it gates IDLE time between requests, not total stream time.
	idleTimeout time.Duration
	// provision serves the "setup" RPC: it creates the local age store (identity +
	// empty vault) and live-wires the file backend. It is INJECTED via SetProvisioner
	// (nil until wired) so this package links neither age nor the enclave — avd, which
	// links both, supplies the real closure (provision.Provision with enclave.Wrap).
	// SECURITY: it takes/returns only ipc.SetupParams/SetupResult — no secret crosses it.
	provision func(ipc.SetupParams) (ipc.SetupResult, error)
	// loginitem serves the "service" RPC: register/unregister avd as a login item.
	// INJECTED via SetLoginItem (avd wires loginitem.New() after New); nil in tests
	// that don't exercise it. Registration MUST run in avd because SMAppService
	// resolves the plist relative to avd's own bundle (av is not in it).
	loginitem loginitem.Manager
	// setupMu serializes the whole setup case: each connection runs in its own goroutine,
	// so two concurrent `av setup` RPCs would otherwise race the provision write AND the
	// live re-wire it triggers (registry Register + session unwrapper swap). Holding it
	// around s.provision(p) makes provisioning + re-wire one critical section.
	setupMu sync.Mutex
	// keyTier records the ACTIVE identity-protection tier the file backend's unwrapper
	// represents ("enclave"/"keychain"/"plaintext", or ""/"none" with no local vault).
	// enclaveAvail reports whether THIS BUILD can use the Secure Enclave (a capability,
	// set once at startup via SetEnclaveAvailable) — decoupled from the active tier so
	// `version` can tell "no Enclave-capable build" from "capable, but no enclave vault
	// yet". keyTier is set via SetKeyTier when avd wires/re-wires a tier. SECURITY:
	// metadata only — never a secret. tierMu guards the pair (setup goroutine vs the
	// version RPC goroutine).
	tierMu       sync.Mutex
	keyTier      string
	enclaveAvail bool
	// version is avd's own build version (ldflags -X main.version), surfaced by the
	// `version` RPC so `av version` can flag an av/avd mismatch. It is set once via
	// SetVersion at startup (before Serve), so it needs no mutex. SECURITY: metadata only.
	version string
	// shutdown is the callback the "shutdown" RPC fires to exit the process gracefully
	// (the self-healing path: `av` shuts an OLD daemon down so launchd/autostart brings
	// up the NEW binary). It is INJECTED via SetShutdown (nil until wired) so this package
	// never calls os.Exit itself — cmd/avd supplies the real teardown+exit closure while
	// tests inject a recording one. SECURITY: it stops the process; no secret crosses it.
	shutdown func()
}

// SetShutdown injects the callback the "shutdown" RPC fires to exit the process. cmd/avd
// wires the SAME teardown the signal path runs, then os.Exit(0). Keeping it injected is
// what lets the daemon package serve "shutdown" without ever importing os.Exit — tests
// inject a recording closure that does NOT exit. Call it after New, before Serve.
func (s *Server) SetShutdown(f func()) { s.shutdown = f }

// SetVersion records avd's build version for the `version` RPC. cmd/avd calls it in main
// with the ldflags-injected `version` var. It is set once before Serve, so no lock is
// needed. SECURITY: it stores a build-version string, never a secret.
func (s *Server) SetVersion(v string) { s.version = v }

// SetKeyTier records the ACTIVE identity-protection tier for the `version` RPC. avd
// calls it whenever it wires/re-wires a tier at startup or after a live `setup` — and
// with ""/"none" when no local vault exists. SECURITY: it stores metadata only, never
// a secret.
func (s *Server) SetKeyTier(tier string) {
	s.tierMu.Lock()
	defer s.tierMu.Unlock()
	s.keyTier = tier
}

// SetEnclaveAvailable records whether THIS BUILD can use the Secure Enclave — a
// capability independent of the active tier. avd sets it once at startup from
// enclave.Available(); the `version` RPC surfaces it so `av version` can distinguish an
// Enclave-incapable (unsigned) build from a capable one that simply has no enclave vault
// yet. SECURITY: metadata only, never a secret.
func (s *Server) SetEnclaveAvailable(v bool) {
	s.tierMu.Lock()
	defer s.tierMu.Unlock()
	s.enclaveAvail = v
}

// KeyTier reports the active identity-protection tier and whether the build is
// Enclave-capable (SetKeyTier + SetEnclaveAvailable). It is the read side the `version`
// RPC consumes.
func (s *Server) KeyTier() (tier string, enclaveAvailable bool) {
	s.tierMu.Lock()
	defer s.tierMu.Unlock()
	return s.keyTier, s.enclaveAvail
}

// SetProvisioner injects the closure that serves the "setup" RPC. Call it after New and
// before Serve. Keeping it injected (not a local crypto call) is what lets avd own the
// age+enclave linkage while the daemon dispatch stays crypto-free.
func (s *Server) SetProvisioner(f func(ipc.SetupParams) (ipc.SetupResult, error)) {
	s.provision = f
}

// SetLoginItem injects the login-item Manager that serves the "service" RPC.
func (s *Server) SetLoginItem(m loginitem.Manager) { s.loginitem = m }

// SetPresence injects the presence used by the "unlock" RPC. Call it after New and
// before Serve, with the SAME Presence passed to NewResolver so unlock and
// dangerous-tier resolve share one auth seam.
func (s *Server) SetPresence(p Presence) { s.presence = p }

// SetAudit injects the audit sink used to record unlock/lock events. Pass the SAME
// audit.Logger given to the resolver (WithAudit) so the whole daemon writes one log.
// A nil logger is ignored (the default NopLogger stays). Call after New, before Serve.
func (s *Server) SetAudit(l audit.Logger) {
	if l != nil {
		s.audit = l
	}
}

// SetResolver injects the resolver used by the "resolve" method and captures its
// session for the scrub stream. Call it after New and before Serve. Keeping
// New(path) resolver-free preserves the Phase 2 constructor (ping/peer-cred/
// single-instance) unchanged.
func (s *Server) SetResolver(r *Resolver) {
	s.resolver = r
	if r != nil {
		s.session = r.sess
		s.reg = r.reg // capture the SAME registry so "add"/"rm" reach its writable backends
	}
}

// ensureUnlocked opens a locked session ON DEMAND before resolve/add/rm touch the vault.
// If the session is already unlocked it is a no-op. Otherwise, when noPrompt is false (a
// human at a TTY) and an unwrapper is wired, it unwraps the vault key with one Touch ID
// (unlockWithUnwrapper) — so the user never has to run `av unlock` first. When noPrompt is
// true (agents, via AV_NO_PROMPT) it returns ErrLocked WITHOUT prompting, so the agent
// gets exit 69 and requests approval with an explicit `av unlock`. With no
// unwrapper it likewise returns ErrLocked (the plain `av unlock` flow is unchanged).
//
// WHY gate resolve/add/rm on it: this makes the session open on demand with ONE Touch ID
// for the interactive path, while NoPrompt keeps the agent path non-blocking (the clean
// ErrLocked->exit-69 pause). resolve calls it first; add/rm call it after the writable-
// backend lookup, so a routing fault (no vault / read-only backend) still surfaces its
// precise hint before the write's unlock gate. Dangerous-tier fresh-presence inside the
// resolver is untouched: this only opens the SESSION; per-secret dangerous prompts still
// fire in Resolve.
func (s *Server) ensureUnlocked(noPrompt bool, who string) error {
	if s.session == nil {
		return ErrLocked
	}
	if !s.session.Locked() {
		return nil
	}
	if !noPrompt && s.session.HasUnwrapper() {
		return s.session.unlockWithUnwrapper(DefaultTTL, unlockReason(who)) // one Touch ID opens the session
	}
	return ErrLocked
}

// ensureUnlockedResp runs ensureUnlocked and, on failure, maps the error to a ready-to-send
// error Response (ErrLocked->CodeLocked, ErrDenied->CodeDenied, like the resolve path) so
// the three handlers gate uniformly. It returns nil when the session is (now) open.
func (s *Server) ensureUnlockedResp(id uint64, noPrompt bool, who string) *ipc.Response {
	err := s.ensureUnlocked(noPrompt, who)
	if err == nil {
		return nil
	}
	code := ipc.CodeLocked
	if errors.Is(err, ErrDenied) {
		code = ipc.CodeDenied // a denied Touch ID (the unwrap is the presence proof)
	}
	r := errResp(id, code, err.Error())
	return &r
}

// maxScrubReplyBytes bounds how many RAW masked bytes the daemon emits in a single
// scrub reply, so the JSON-RPC line stays under the Decoder's 1 MiB cap (ipc.NewDecoder)
// no matter how far the input inflated. ScrubResult.Masked is base64-encoded in JSON
// (factor 4/3), so 512 KiB of raw masked bytes is ~683 KiB of base64 plus a few dozen
// bytes of JSON framing — comfortably under 1 MiB. This bound is INPUT- and
// NAME-INDEPENDENT: masking inflation per byte is 7 + len(Name) (placeholder
// "{{AV:"+Name+"}}") and Name is unbounded, so the client chunk size can never bound
// the reply; only splitting the daemon's own output by byte size can.
const maxScrubReplyBytes = 512 * 1024

// connState is per-connection scrub state. A connection's scrub stream owns one
// StreamRedactor writing into buf; the snapshot of the session matcher is taken
// once at stream start. pending holds masked bytes produced but not yet sent (the
// daemon splits its output across replies to keep each line under the JSON-RPC cap).
// State is local to handle, so it never leaks across connections (each connection
// gets a fresh, zero-valued connState).
type connState struct {
	sr      *redact.StreamRedactor
	buf     *bytes.Buffer
	pending []byte

	pid   int    // the process on the other end; 0 when not known
	who   string // describeRequester(pid), filled by asker
	asked bool
}

// asker describes the process on this connection for an approval prompt. It reads the
// process table once per connection, and only for a request that can prompt.
func (cs *connState) asker() string {
	if !cs.asked {
		cs.asked = true
		if cs.pid > 0 {
			home, _ := os.UserHomeDir()
			cs.who = describeRequester(cs.pid, home, lookupProc)
		}
	}
	return cs.who
}

// unlockReason is the text of the prompt that opens the session.
func unlockReason(who string) string {
	return promptReason(fmt.Sprintf("unlock the vault for %d minutes", int(DefaultTTL.Minutes())), who)
}

// emitScrub pops up to maxScrubReplyBytes from the FRONT of cs.pending and returns a
// ScrubResult reply, setting More when masked bytes remain buffered. It is the single
// place all three scrub methods turn pending bytes into a capped reply (SSOT), so no
// reply line can exceed the Decoder's 1 MiB cap regardless of input inflation.
func emitScrub(id uint64, cs *connState) ipc.Response {
	n := len(cs.pending)
	if n > maxScrubReplyBytes {
		n = maxScrubReplyBytes
	}
	masked := cs.pending[:n:n]
	cs.pending = cs.pending[n:]
	res, _ := json.Marshal(ipc.ScrubResult{Masked: masked, More: len(cs.pending) > 0})
	return ipc.Response{ID: id, Result: res}
}

// errResp builds an error Response. SECURITY: callers must pass only non-secret
// strings (method/ref/name or err.Error() from the resolver, which excludes
// values); a secret value must never reach this helper.
func errResp(id uint64, code int, msg string) ipc.Response {
	return ipc.Response{ID: id, Error: &ipc.RPCError{Code: code, Message: msg}}
}

// errResp2 maps a backend write error to the right RPC code. A missing key on rm is a
// client fault (CodeBadRequest); anything else is internal. SECURITY: a backend Add/
// Remove error carries the NAME only (the backend never wraps the value), so err.Error()
// is safe to return; backend is the backend id, also non-secret.
func errResp2(id uint64, backendID string, err error) ipc.Response {
	code := ipc.CodeInternal
	if errors.Is(err, backend.ErrNotFound) {
		code = ipc.CodeBadRequest
	}
	return errResp(id, code, fmt.Sprintf("%s: %v", backendID, err))
}

// writer resolves the writable backend for "add"/"rm". It returns either the Writer
// (rejection nil) or a ready-to-send error Response and nil Writer: the registry not
// being wired is CodeInternal; an unknown or READ-ONLY backend is CodeBadRequest
// ("read-only" / "no such backend") — the latter is how a write against 1p/keychain
// fails fast instead of half-mutating an external store. The "file" backend is the
// special zero-config case: when it is missing there is no local vault yet, so the
// rejection points the user at `av setup` (still CodeBadRequest, so av exits 2).
func (s *Server) writer(id uint64, backendID string) (backend.Writer, *ipc.Response) {
	if s.reg == nil {
		r := errResp(id, ipc.CodeInternal, "registry not configured")
		return nil, &r
	}
	w, ok := s.reg.Writer(backendID)
	if !ok {
		msg := fmt.Sprintf("backend %q is read-only or not registered", backendID)
		if backendID == "file" {
			msg = "no local vault — run 'av setup' first"
		}
		r := errResp(id, ipc.CodeBadRequest, msg)
		return nil, &r
	}
	return w, nil
}

// New binds the daemon socket at path, enforcing a single instance per socket.
//
// Single-instance guard (security requirement I-1): a non-blocking exclusive
// flock on "<path>.lock" makes startup atomic across processes. Two avd starting
// concurrently can both pass a try-dial (nobody is listening yet) and then both
// call transport.Listen, with the second silently clobbering the first's socket.
// The kernel-arbitrated flock closes that race: exactly one New acquires the lock
// and listens; the rest fail with EWOULDBLOCK and refuse to start. The try-dial
// below is kept as defense in depth (clear error for the common live-daemon case).
func New(path string) (*Server, error) {
	// The lockfile lives next to the socket, so its parent dir must exist before we
	// can open it. transport.Listen also creates this dir, but the lock must be
	// acquired first — so create it here (0700, same as the socket dir).
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create socket dir: %w", err)
	}
	lockPath := path + ".lock"
	lock, err := acquireInstanceLock(lockPath)
	if err != nil {
		if errors.Is(err, errInstanceLocked) {
			return nil, fmt.Errorf("%w at %s", ErrAlreadyRunning, path)
		}
		return nil, fmt.Errorf("lock instance: %w", err)
	}

	// Defense in depth: if a live peer somehow answers (e.g. an avd not using
	// this lock), refuse rather than clobber its endpoint.
	if c, derr := transport.Dial(path); derr == nil {
		c.Close()
		releaseLock(lock, lockPath)
		return nil, fmt.Errorf("%w at %s", ErrAlreadyRunning, path)
	}

	ln, err := transport.Listen(path)
	if err != nil {
		releaseLock(lock, lockPath)
		return nil, err
	}
	var sock os.FileInfo
	if _, ok := ln.(*net.UnixListener); ok { // elsewhere the endpoint is not a file (Windows named pipe)
		sock, _ = os.Stat(path)
	}
	return &Server{ln: ln, lock: lock, lockPath: lockPath, sockPath: path, sock: sock, checkPeer: transport.CheckPeer, audit: audit.NopLogger{}, idleTimeout: connIdleTimeout}, nil
}

// releaseLock drops the single-instance lock and removes the lockfile if it is still
// this daemon's.
func releaseLock(lock instanceLock, lockPath string) { lock.release(lockPath) }

// OwnsFiles reports whether the socket and lock paths still name this daemon's files.
// Something that clears the directory under a running daemon (a cache cleaner: the
// default directory is the user's cache directory) leaves a daemon nobody can reach.
func (s *Server) OwnsFiles() bool {
	return s.ownsSocket() && (s.lock == nil || s.lock.owns(s.lockPath))
}

// ownsSocket reports whether the socket path still names the socket this daemon made.
// It is always true where the endpoint is not a file.
func (s *Server) ownsSocket() bool {
	if s.sock == nil {
		return true
	}
	disk, err := os.Stat(s.sockPath)
	return err == nil && os.SameFile(s.sock, disk)
}

// WatchFiles calls orphaned, once, when the daemon no longer owns its files. The
// returned stop ends the watch.
func (s *Server) WatchFiles(every time.Duration, orphaned func()) (stop func()) {
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if !s.OwnsFiles() {
					orphaned()
					return
				}
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(done) }) }
}

// Serve accepts connections until the listener is closed, handling each in a
// goroutine.
func (s *Server) Serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return // listener closed
		}
		go s.handle(c)
	}
}

// handle gates every connection on the peer-credential check FIRST. If the peer
// is unverified, it sends a CodeUnauthorized response and closes the connection
// (reject-and-close) — it never dispatches a request from an unverified peer.
func (s *Server) handle(c net.Conn) {
	defer c.Close()
	if err := s.checkPeer(c); err != nil {
		_ = ipc.NewEncoder(c).Encode(ipc.Response{
			Error: &ipc.RPCError{Code: ipc.CodeUnauthorized, Message: "peer rejected"},
		})
		return
	}
	dec := ipc.NewDecoder(c)
	enc := ipc.NewEncoder(c)
	cs := &connState{pid: transport.PeerPID(c)} // per-connection state; fresh per connection
	for {
		// Reset the idle deadline per request: a stalled/silent peer is reaped after
		// idleTimeout, but an active stream (each request bumps the deadline) is not.
		// A zero idleTimeout disables the deadline (SetReadDeadline(zero) = no limit).
		_ = c.SetReadDeadline(s.idleDeadline())
		var req ipc.Request
		if err := dec.Decode(&req); err != nil {
			return // EOF / closed / idle deadline exceeded
		}
		_ = c.SetWriteDeadline(s.idleDeadline())
		if err := enc.Encode(s.dispatch(cs, req)); err != nil {
			return
		}
	}
}

// idleDeadline returns the absolute deadline for the next read/write, or the zero
// time (no deadline) when idleTimeout is unset, so handle can call it uniformly.
func (s *Server) idleDeadline() time.Time {
	if s.idleTimeout <= 0 {
		return time.Time{}
	}
	return time.Now().Add(s.idleTimeout)
}

// dispatch routes a request to its handler. cs carries per-connection scrub state;
// the ping/resolve cases ignore it. Handles "ping", "resolve", and the streaming
// "scrub"/"scrub_flush"/"scrub_drain".
func (s *Server) dispatch(cs *connState, req ipc.Request) ipc.Response {
	switch req.Method {
	case "ping":
		r, _ := json.Marshal("pong")
		return ipc.Response{ID: req.ID, Result: r}
	case "version":
		// Pure metadata: avd's build version + the active tier + Enclave availability. No
		// session, resolver, or provisioner is required (version must work even with no
		// local vault), and no secret can reach this reply. An unset tier ("" — no local
		// vault) is reported as "none" so the client never special-cases the empty string.
		tier, ea := s.KeyTier()
		if tier == "" {
			tier = "none"
		}
		res, _ := json.Marshal(ipc.VersionResult{Version: s.version, Tier: tier, EnclaveAvailable: ea})
		return ipc.Response{ID: req.ID, Result: res}
	case "shutdown":
		// RESPOND-THEN-EXIT (the self-healing restart path): `av` calls this to stop an
		// OLD daemon so launchd/autostart brings up the NEW binary. We must send "ok"
		// BEFORE the process dies, so the client knows the shutdown was accepted.
		//
		// dispatch only BUILDS the response; handle then Encodes it on this connection.
		// So we spawn the teardown in a goroutine (`go s.shutdown()`) and RETURN the ok
		// response: handle's Encode runs in THIS goroutine and completes before/while the
		// teardown goroutine runs. The teardown closes the listener (srv.Close), which
		// stops Accept — it never interrupts an in-flight Encode already writing on an
		// accepted conn — and then exits the process. Peer-cred gating is already enforced
		// by handle (same-UID only), so no new exposure. SECURITY: stops the process only.
		ok, _ := json.Marshal("ok")
		if s.shutdown != nil {
			go s.shutdown()
		}
		return ipc.Response{ID: req.ID, Result: ok}
	case "resolve":
		var p ipc.ResolveParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp(req.ID, ipc.CodeBadRequest, err.Error())
		}
		if s.resolver == nil {
			return errResp(req.ID, ipc.CodeInternal, "resolver not configured")
		}
		// Open the session on demand (one Touch ID) unless the caller opted out via
		// NoPrompt — see ensureUnlocked. A locked agent run thus gets CodeLocked (exit 69).
		if rejection := s.ensureUnlockedResp(req.ID, p.NoPrompt, cs.asker()); rejection != nil {
			return *rejection
		}
		vals, err := s.resolver.ResolveFor(cs.asker(), p.Profile, p.Manifest)
		if err != nil {
			code := ipc.CodeInternal
			switch {
			case errors.Is(err, ErrBadRequest):
				code = ipc.CodeBadRequest // unknown profile / malformed manifest
			case errors.Is(err, ErrLocked):
				code = ipc.CodeLocked
			case errors.Is(err, ErrDenied):
				code = ipc.CodeDenied // dangerous-tier presence denied
			case errors.Is(err, ErrRateLimited):
				code = ipc.CodeRateLimited // issuance budget tripped — session was relocked
			}
			// err.Error() carries names/refs only (resolver never wraps values).
			return errResp(req.ID, code, err.Error())
		}
		res, _ := json.Marshal(ipc.ResolveResult{Values: vals})
		return ipc.Response{ID: req.ID, Result: res}
	case "unlock":
		// The call that fires Touch ID in production: one presence proof opens the
		// session for DefaultTTL. A denied proof maps to CodeDenied; no proof available
		// (ErrLocked) maps to CodeLocked.
		if s.session == nil {
			return errResp(req.ID, ipc.CodeInternal, "session not configured")
		}
		if s.session.HasUnwrapper() {
			// WHY: with an Enclave-wrapped vault identity the unwrap (a single Touch ID
			// via the Secure Enclave) IS the presence proof — so we DON'T also call
			// s.presence.Prompt here, otherwise the user would face two prompts for one
			// unlock. A failed/denied unwrap leaves the session locked (Task 3 ordering).
			// Dangerous-tier resolve still uses s.presence for fresh per-access prompts —
			// the resolver is untouched; only this unlock branch swaps to unwrap.
			if err := s.session.unlockWithUnwrapper(DefaultTTL, unlockReason(cs.asker())); err != nil {
				code := ipc.CodeLocked
				if errors.Is(err, ErrDenied) {
					code = ipc.CodeDenied
				}
				return errResp(req.ID, code, err.Error())
			}
			s.audit.Log(audit.Event{Kind: "unlock"})
			return statusResponse(req.ID, s.session)
		}
		// No wrapped identity: the existing plain presence-prompt unlock.
		if s.presence == nil {
			return errResp(req.ID, ipc.CodeInternal, "presence not configured")
		}
		if err := s.session.shareUnlock(unlockByPresence, func() error {
			if err := s.presence.Prompt(unlockReason(cs.asker())); err != nil {
				return err
			}
			s.session.Unlock(DefaultTTL)
			return nil
		}); err != nil {
			code := ipc.CodeLocked
			if errors.Is(err, ErrDenied) {
				code = ipc.CodeDenied
			}
			return errResp(req.ID, code, err.Error())
		}
		s.audit.Log(audit.Event{Kind: "unlock"})
		return statusResponse(req.ID, s.session)
	case "lock":
		if s.session == nil {
			return errResp(req.ID, ipc.CodeInternal, "session not configured")
		}
		s.session.Lock()
		s.audit.Log(audit.Event{Kind: "lock"})
		return statusResponse(req.ID, s.session)
	case "add":
		var p ipc.AddParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp(req.ID, ipc.CodeBadRequest, err.Error())
		}
		// The reserved SOPS namespace is refused before ANYTHING else touches this request
		// (see sops_namespace.go). It needs only the two names the client already sent, so
		// it runs ahead of the backend lookup; and ahead of the unlock gate because a write
		// that was always going to be refused must not cost a Touch ID — nor let a caller
		// read the lock state off which refusal comes back.
		if err := sopsNamespaceError(p.Backend, p.Locator); err != nil {
			return errResp(req.ID, ipc.CodeBadRequest, err.Error())
		}
		// Resolve the writable backend FIRST so a routing/config fault (unknown / read-only
		// backend, or no local vault yet) surfaces its precise hint regardless of lock state;
		// THEN open the session on demand before the actual write (one Touch ID, or CodeLocked
		// for an agent via NoPrompt). Order: backend hint before the write's unlock gate.
		w, rejection := s.writer(req.ID, p.Backend)
		if rejection != nil {
			return *rejection
		}
		if rejection := s.ensureUnlockedResp(req.ID, p.NoPrompt, cs.asker()); rejection != nil {
			return *rejection
		}
		// SECURITY: p.Value is the secret; it flows ONLY into the backend's Add. It is
		// never logged and never reaches an error (Add wraps the name only). The audit
		// entry below records the name/backend, never the value.
		if err := w.Add(p.Locator, string(p.Value)); err != nil {
			return errResp2(req.ID, p.Backend, err)
		}
		s.audit.Log(audit.Event{Kind: "add", Name: p.Locator, Profile: p.Backend})
		ok, _ := json.Marshal("ok")
		return ipc.Response{ID: req.ID, Result: ok}
	case "rm":
		var p ipc.RmParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp(req.ID, ipc.CodeBadRequest, err.Error())
		}
		// Reserved namespace first, same as "add" — and here it also stops `av rm sops/mykey`
		// destroying the only copy of a SOPS private key by ordinary means.
		if err := sopsNamespaceError(p.Backend, p.Locator); err != nil {
			return errResp(req.ID, ipc.CodeBadRequest, err.Error())
		}
		// Backend-resolution hint first (see "add"), then the on-demand unlock before Remove.
		w, rejection := s.writer(req.ID, p.Backend)
		if rejection != nil {
			return *rejection
		}
		if rejection := s.ensureUnlockedResp(req.ID, p.NoPrompt, cs.asker()); rejection != nil {
			return *rejection
		}
		if err := w.Remove(p.Locator); err != nil {
			return errResp2(req.ID, p.Backend, err)
		}
		s.audit.Log(audit.Event{Kind: "rm", Name: p.Locator, Profile: p.Backend})
		ok, _ := json.Marshal("ok")
		return ipc.Response{ID: req.ID, Result: ok}
	case "sops_unwrap":
		// Serves age-plugin-av: unwrap ONE file's key with a stored SOPS identity, so the
		// SOPS private key never leaves this process. The body lives in sops_rpc.go, next
		// to the namespace guard whose backend id it shares.
		return s.sopsUnwrap(req, cs.asker())
	// The four below are the management surface behind `av sops keygen | import | ls | rm`
	// (sops_manage.go). They are RPCs rather than av-side code for the same reason `av setup`
	// is one: they generate, parse and encode age keys, and av must link neither age nor
	// sopsplugin (TestAvStaysThin). They are also the ONLY writers permitted into the sops/
	// namespace — `av add`/`av rm` are refused there — and each writes through
	// sopsplugin.Store, which owns the envelope format.
	case "sops_keygen":
		return s.sopsKeygen(req, cs.asker())
	case "sops_put":
		return s.sopsPut(req, cs.asker())
	case "sops_list":
		return s.sopsList(req, cs.asker())
	case "sops_rm":
		return s.sopsRm(req, cs.asker())
	case "setup":
		var p ipc.SetupParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp(req.ID, ipc.CodeBadRequest, err.Error())
		}
		if s.provision == nil {
			return errResp(req.ID, ipc.CodeInternal, "setup not configured")
		}
		// The provisioner creates the store and live-wires the file backend. SECURITY:
		// SetupResult carries on-disk PATHS only (no identity/vault bytes), and a
		// provision error is path/reason text from a crypto-free seam — never a secret.
		// WHY setupMu: two concurrent setup RPCs (each a separate handle goroutine) must
		// not interleave the provision write and its live re-wire — serialize the pair.
		s.setupMu.Lock()
		res, err := s.provision(p)
		s.setupMu.Unlock()
		if err != nil {
			return errResp(req.ID, ipc.CodeInternal, err.Error())
		}
		out, _ := json.Marshal(res)
		return ipc.Response{ID: req.ID, Result: out}
	case "service":
		var p ipc.ServiceParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp(req.ID, ipc.CodeBadRequest, err.Error())
		}
		if s.loginitem == nil {
			return errResp(req.ID, ipc.CodeInternal, "login item not configured")
		}
		// enable/disable mutate the user-owned login item; status only reads. A bad
		// verb is a client bug (CodeBadRequest). SECURITY: ServiceResult is metadata
		// only — backend name + State string — so no secret can reach this reply.
		switch p.Action {
		case "enable":
			if err := s.loginitem.Enable(); err != nil {
				return errResp(req.ID, ipc.CodeInternal, err.Error())
			}
		case "disable":
			if err := s.loginitem.Disable(); err != nil {
				return errResp(req.ID, ipc.CodeInternal, err.Error())
			}
		case "status":
			// read-only
		default:
			return errResp(req.ID, ipc.CodeBadRequest, "unknown service action: "+p.Action)
		}
		st, err := s.loginitem.Status()
		if err != nil {
			return errResp(req.ID, ipc.CodeInternal, err.Error())
		}
		out, _ := json.Marshal(ipc.ServiceResult{Backend: string(s.loginitem.Backend()), State: st.String()})
		return ipc.Response{ID: req.ID, Result: out}
	case "status":
		if s.session == nil {
			return errResp(req.ID, ipc.CodeInternal, "session not configured")
		}
		return statusResponse(req.ID, s.session)
	case "scrub":
		var p ipc.ScrubParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp(req.ID, ipc.CodeBadRequest, err.Error())
		}
		if cs.sr == nil {
			// Snapshot the session matcher once at stream start; a value split
			// across chunks is still masked via the retained overlap tail.
			cs.buf = &bytes.Buffer{}
			cs.sr = redact.NewStreamRedactor(s.sessionMatcher(), cs.buf)
		}
		if _, err := cs.sr.Write(p.Data); err != nil {
			// SECURITY: only the (non-secret) downstream error text is returned.
			return errResp(req.ID, ipc.CodeInternal, err.Error())
		}
		masked := append([]byte(nil), cs.buf.Bytes()...)
		cs.buf.Reset()
		masked = s.detectScrub(masked)
		// Buffer the masked bytes and emit only a capped slice this reply; the client
		// drains the rest via "scrub_drain". Splitting the daemon's OWN output keeps
		// every reply under the cap no matter how far masking inflated the input.
		cs.pending = append(cs.pending, masked...)
		return emitScrub(req.ID, cs)
	case "scrub_flush":
		var masked []byte
		if cs.sr != nil {
			if err := cs.sr.Close(); err != nil {
				cs.sr, cs.buf, cs.pending = nil, nil, nil
				return errResp(req.ID, ipc.CodeInternal, err.Error())
			}
			masked = append([]byte(nil), cs.buf.Bytes()...)
		}
		cs.sr, cs.buf = nil, nil // reset stream state for any subsequent scrub
		masked = s.detectScrub(masked)
		cs.pending = append(cs.pending, masked...)
		// More may stay true here: the client keeps draining via "scrub_drain" until it
		// clears, so even the flushed tail can exceed one reply for a high-inflation name.
		return emitScrub(req.ID, cs)
	case "scrub_drain":
		// Emit the next capped slice of already-masked bytes the daemon buffered for this
		// stream (no new input). The client loops this while the reply's More is set.
		return emitScrub(req.ID, cs)
	default:
		return ipc.Response{ID: req.ID, Error: &ipc.RPCError{
			Code: ipc.CodeBadRequest, Message: "unknown method: " + req.Method,
		}}
	}
}

// statusResponse builds the StatusResult reply for unlock/lock/status from the
// session's lock state. SECURITY: it reads ONLY Status() (locked + remaining) — it
// never touches issued values, so no secret can reach the reply.
func statusResponse(id uint64, sess *Session) ipc.Response {
	locked, remaining := sess.Status()
	res, _ := json.Marshal(ipc.StatusResult{
		Locked:           locked,
		RemainingSeconds: int(remaining.Seconds()),
	})
	return ipc.Response{ID: id, Result: res}
}

// sessionMatcher returns the exact-match matcher over the session's currently-valid
// issued values. With no session wired it returns an empty matcher (scrub masks
// nothing) rather than panicking — scrub never depends on resolve having run.
func (s *Server) sessionMatcher() *redact.Matcher {
	if s.session == nil {
		return redact.NewMatcher(nil)
	}
	return s.session.Matcher()
}

// detectScrub layers the gitleaks Detector tier (layer 2) on top of an already
// exact-masked scrub region. The StreamRedactor masks issued SESSION values with
// cross-chunk overlap (split-safe); this pass catches DERIVED secrets the daemon
// never issued and dangerous-tier values that are never cached, masking each finding
// as {{AV:REDACTED:<rule>}} via the same longest-first logic redact.Redactor uses.
//
// BOUNDARY LIMITATION (accepted v1 tradeoff): gitleaks runs per flushed region as a
// WHOLE-STRING pass — it is NOT streaming. A DERIVED secret split across two scrub
// chunks may be missed at the seam (only the exact-match session-value tier is
// split-safe via the StreamRedactor's retained overlap tail). Making gitleaks
// streaming is out of scope; keep this comment if revisiting.
//
// A nil Detector (no session, locked/expired session, or none wired) means this pass
// is a no-op, so a locked session masks nothing here — consistent with sessionMatcher
// returning an empty matcher for the exact tier.
func (s *Server) detectScrub(masked []byte) []byte {
	if s.session == nil || len(masked) == 0 {
		return masked
	}
	det := s.session.Detector()
	if det == nil {
		return masked
	}
	r := redact.NewRedactor(nil, redact.Options{Detector: det})
	return []byte(r.Redact(string(masked)))
}

// Close stops accepting connections and releases the single-instance lock
// (flock + lockfile). It removes the socket and the lockfile only while their paths
// still name this daemon's files: a daemon whose files were replaced must not remove
// those of the daemon that serves now. A closed listener is not an error.
func (s *Server) Close() error {
	var err error
	s.closing.Do(func() {
		if ul, ok := s.ln.(*net.UnixListener); ok && !s.ownsSocket() {
			ul.SetUnlinkOnClose(false)
		}
		err = s.ln.Close() // removes its own socket file
		if s.lock != nil {
			releaseLock(s.lock, s.lockPath)
		}
	})
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
