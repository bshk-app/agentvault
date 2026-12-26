package daemon

import (
	"errors"
	"fmt"

	"github.com/beshkenadze/agentvault/internal/audit"
	"github.com/beshkenadze/agentvault/internal/backend"
	"github.com/beshkenadze/agentvault/internal/manifest"
)

// ErrBadRequest marks a client-fault resolve error (unknown profile, malformed
// manifest) so the daemon maps it to ipc.CodeBadRequest rather than CodeInternal.
// SECURITY: like every resolver error it carries names/refs only, never a value.
var ErrBadRequest = errors.New("bad request")

// ErrRateLimited means too many secret issuances happened inside the rate-limit window
// (mass-enumeration defense). On trip the resolver FORCE-RELOCKS the session and fires
// the alert hook; this sentinel maps to ipc.CodeRateLimited. SECURITY: it carries no
// value (and no count/window either — the secret-free reason goes only to the hook).
var ErrRateLimited = errors.New("rate limited: too many issuances")

// Resolver turns a (profile, manifest bytes) request into resolved name->value pairs,
// authorizing each via presence and recording issued values in the session. A shared
// rate limiter bounds total issuances (mass-enumeration defense); on a trip it relocks
// the session and fires onAlert with a secret-free reason.
type Resolver struct {
	reg      *backend.Registry
	presence Presence
	sess     *Session
	limiter  *rateLimiter
	onAlert  func(reason string)
	// audit records ONE metadata-only entry per dangerous touch (issuance per tier,
	// denied access, and — via onAlert — rate-limit trips). Default audit.NopLogger,
	// so existing call sites/tests are unchanged. SECURITY: only names/tiers/profiles/
	// reasons are passed, NEVER a value (the Event type has no value field).
	audit audit.Logger
}

// Option configures a Resolver. The zero-option NewResolver is fully functional: it
// installs a default limiter (the const budget) and a no-op alert hook, so existing
// call sites and tests need no change.
type Option func(*Resolver)

// WithRateLimiter overrides the issuance limiter (tests inject one with a fake clock).
func WithRateLimiter(rl *rateLimiter) Option { return func(r *Resolver) { r.limiter = rl } }

// WithAlertHook sets the callback fired (with a SECRET-FREE reason) when the limiter
// trips. WithAudit installs a hook that routes the reason to the audit log; an explicit
// WithAlertHook still overrides it. The default is a no-op.
func WithAlertHook(fn func(reason string)) Option { return func(r *Resolver) { r.onAlert = fn } }

// WithAudit injects the audit sink and, unless an explicit WithAlertHook was given,
// routes the rate-limit alert into it as a secret-free Kind:"alert" event. The default
// is audit.NopLogger (off), so existing tests and behavior are unchanged.
func WithAudit(l audit.Logger) Option {
	return func(r *Resolver) {
		if l == nil {
			return
		}
		r.audit = l
		r.onAlert = func(reason string) { l.Log(audit.Event{Kind: "alert", Detail: reason}) }
	}
}

func NewResolver(reg *backend.Registry, presence Presence, sess *Session, opts ...Option) *Resolver {
	r := &Resolver{
		reg:      reg,
		presence: presence,
		sess:     sess,
		limiter:  newRateLimiter(),
		onAlert:  func(string) {}, // no-op until WithAudit/WithAlertHook wires it
		audit:    audit.NopLogger{},
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// Resolve parses the manifest, selects the profile, applies the per-tier access policy
// to each entry, and returns name->value for the single av run. On any failure it
// returns (nil, err) — a partial result is NEVER returned (so the daemon maps the
// sentinel to the right code and the caller injects nothing). SECURITY: every error
// carries names/refs only, never a value.
//
// Per-tier policy (design decisions #2/#3):
//
//   - normal: requires an already-unlocked session (the agent runs `av unlock` once,
//     which fires presence; normal-tier resolve NEVER prompts mid-run). If the session
//     is locked -> ErrLocked (the agent runs `av unlock` and retries). The value is returned
//     AND issued into the session, so it is CACHED for the unlock TTL and masked by the
//     scrub layers.
//
//   - dangerous: requires a FRESH presence check per secret (Touch ID in production).
//     On denial -> ErrDenied. The value is returned for the single command but is
//     DELIBERATELY NOT issued into the session — dangerous values are NEVER cached.
//
// Consequence of never-cached (accepted tradeoff): a dangerous value is masked at
// layer 1 (the resolver hands it to `av run`, which redacts the child's stdout against
// the values it injected for that run) but is NOT exact-matched by the layer-2 scrub
// service, because the session redactor/matcher only know cached (normal-tier) values.
// gitleaks-on-scrub (deferred to Phase 6) is the only layer-2 net for dangerous values.
func (r *Resolver) Resolve(profile string, manifestBytes []byte) (map[string]string, error) {
	return r.ResolveFor("", profile, manifestBytes)
}

// ResolveFor is Resolve for the requester who (describeRequester): a dangerous-tier
// prompt names it.
func (r *Resolver) ResolveFor(who, profile string, manifestBytes []byte) (map[string]string, error) {
	m, err := manifest.Parse(manifestBytes)
	if err != nil {
		// A malformed manifest is a client fault, not a daemon fault.
		return nil, fmt.Errorf("%w: manifest: %v", ErrBadRequest, err)
	}
	p, ok := m.Profile(profile)
	if !ok {
		return nil, fmt.Errorf("%w: profile %q not found", ErrBadRequest, profile)
	}
	out := make(map[string]string, len(p))
	epoch := r.sess.Epoch() // the session this request belongs to; 0 while it is closed
	for name, e := range p {
		// The reserved SOPS namespace is refused before ANY per-entry work: before the lock
		// check, before a dangerous-tier presence prompt, and before the issuance budget is
		// drawn on. See sops_namespace.go.
		//
		// The guard lives here rather than in the "resolve" dispatch case because THIS is
		// where a locator first exists — dispatch holds only unparsed manifest bytes, and
		// re-parsing them there to look would mean two parsers to keep in agreement. Sitting
		// on the parsed entry also covers every route into the resolver at once: av read's
		// synthetic one-entry manifest, an agentvault.yaml profile, and a `.env` line
		// `KEY=av://file/sops/mykey` that av env turns into an entry.
		//
		// Returning aborts the whole resolve, so a manifest that batches a sops/ ref beside
		// a healthy one yields NOTHING — no partial result is ever returned (see the doc
		// comment above), so the refusal cannot be diluted by batching.
		//
		// One ordering difference from add/rm, which refuse the namespace before their
		// unlock gate: dispatch's ensureUnlockedResp (server.go) runs BEFORE the resolve
		// case reaches this code, so a LOCKED `av read sops/x` spends a presence check and
		// comes back CodeLocked rather than CodeBadRequest. That is accepted, not
		// overlooked — moving the guard earlier means parsing the manifest in dispatch
		// too, and two parsers to keep in agreement is a worse trade than one wasted Touch
		// ID on a read that fails either way. Nothing leaks: the refusal still lands
		// before any value is fetched. Do not read add/rm's stronger ordering as covering
		// this path.
		if err := sopsNamespaceRefError(e.Ref); err != nil {
			return nil, fmt.Errorf("%w: entry %q: %v", ErrBadRequest, name, err)
		}
		// Every entry needs the session the request began in, dangerous-tier too: its
		// fresh presence check adds to an open session, it does not replace one.
		if epoch == 0 || r.sess.Epoch() != epoch {
			return nil, ErrLocked
		}
		switch e.Tier {
		case manifest.TierNormal:
			// Served from the open session; never prompts mid-run.
		case manifest.TierDangerous:
			// Fresh presence per dangerous secret; never cached.
			if err := r.presence.Prompt(promptReason(fmt.Sprintf("use the secret %s for profile %s", promptName(name), promptName(profile)), who)); err != nil {
				// Audit the denial (metadata only — name+tier, never a value).
				r.audit.Log(audit.Event{Kind: "denied", Name: name, Tier: string(e.Tier), Profile: profile})
				return nil, ErrDenied
			}
			// The prompt can stay up for a long time. If the session ended meanwhile,
			// the backend is not asked.
			if r.sess.Epoch() != epoch {
				return nil, ErrLocked
			}
		default:
			// manifest.validate() rejects unknown tiers, but guard anyway: a bad tier
			// is a client fault, reported by name only (never a value).
			return nil, fmt.Errorf("%w: entry %q: unknown tier", ErrBadRequest, name)
		}

		// Mass-enumeration defense: EVERY issuance (any tier) draws on the shared budget.
		// On a trip we FORCE-RELOCK (shrinks the blast radius), fire the secret-free alert
		// (A3 routes it to the audit log), and return nothing — no value is resolved, and
		// the partial result is discarded so the caller injects nothing.
		if !r.limiter.allow() {
			r.sess.Lock()
			r.onAlert(r.limiter.reason())
			return nil, ErrRateLimited
		}

		sec, err := r.reg.Resolve(e.Ref)
		if err != nil {
			return nil, fmt.Errorf("resolve %s (%s): %w", name, e.Ref, err)
		}
		if e.Tier == manifest.TierNormal {
			// Cache normal-tier only; dangerous is NEVER issued. The value is recorded in
			// the session the request began in, or not at all: a backend can wait a minute
			// for its own approval prompt, and the session can lock, expire or be reopened
			// meanwhile. A value that is not recorded would be masked by nothing, so it
			// does not leave the daemon.
			if !r.sess.IssueIn(epoch, name, sec.Value) {
				return nil, ErrLocked
			}
		}
		out[name] = sec.Value
		// Append-only audit: ONE entry per issuance, BOTH tiers ("one entry per
		// dangerous touch"). SECURITY: name/tier/profile only — sec.Value is NEVER
		// passed (the Event type has no value field).
		r.audit.Log(audit.Event{Kind: "issue", Name: name, Tier: string(e.Tier), Profile: profile})
	}
	// The session the request began in ended meanwhile (an entry can wait a minute for
	// an approval prompt): a lock revokes the request. The normal-tier values above are
	// no longer recorded, and a dangerous-tier value must not leave a locked daemon.
	if r.sess.Epoch() != epoch {
		return nil, ErrLocked
	}
	return out, nil
}
