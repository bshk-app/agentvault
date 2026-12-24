package main

import (
	"strings"
	"testing"

	"github.com/beshkenadze/agentvault/internal/ipc"
)

// TestUnlockExitForErrorNamesTheReason: a failed `av unlock` must say WHY the approval
// could not be requested. exitForError's fixed "run `av unlock`" is a loop here — the
// agent just ran it — and it hid the real cause (a locked screen) behind advice to go and
// ask the user to type the same command.
func TestUnlockExitForErrorNamesTheReason(t *testing.T) {
	const reason = "the approval prompt cannot be shown: the screen is locked"
	var code int
	out := captureStderr(t, func() {
		code = unlockExitForError(&ipc.RPCError{Code: ipc.CodeLocked, Message: reason})
	})
	if got := strings.TrimRight(out, "\n"); got != "av: unlock could not request approval: "+reason {
		t.Errorf("locked unlock printed %q, want the daemon's reason", got)
	}
	if code != exitLocked {
		t.Errorf("locked unlock exit code = %d, want exitLocked (%d)", code, exitLocked)
	}

	out = captureStderr(t, func() {
		code = unlockExitForError(&ipc.RPCError{Code: ipc.CodeDenied, Message: "access denied"})
	})
	if got := strings.TrimRight(out, "\n"); got != "av: unlock was not approved (canceled, failed, or timed out)" {
		t.Errorf("denied unlock printed %q — unlock is not a dangerous-tier access", got)
	}
	if code != exitDenied {
		t.Errorf("denied unlock exit code = %d, want exitDenied (%d)", code, exitDenied)
	}

	// Everything else is exitForError's, unchanged.
	out = captureStderr(t, func() {
		code = unlockExitForError(&ipc.RPCError{Code: ipc.CodeBadRequest, Message: "bad"})
	})
	if got := strings.TrimRight(out, "\n"); got != "av: bad" || code != exitBadRequest {
		t.Errorf("bad request printed %q with code %d, want exitForError's rendering", got, code)
	}
}
