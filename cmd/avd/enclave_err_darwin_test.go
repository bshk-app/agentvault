//go:build darwin && cgo

package main

import (
	"errors"
	"testing"

	"github.com/beshkenadze/agentvault/internal/daemon"
	"github.com/beshkenadze/agentvault/internal/enclave"
)

// TestMapEnclaveErrClassifies pins the three outcomes of a failed unwrap. The locked
// screen case used to pass through as a bare "secure enclave error (OSStatus -25308)"
// that av replaced with advice to ask a human; it must name the fix instead.
func TestMapEnclaveErrClassifies(t *testing.T) {
	unwrap := func(code int) error { return &enclave.StatusError{Op: "enclave unwrap", Code: code} }

	if got := mapEnclaveErr(unwrap(-25308)); got != errPromptUnavailable {
		t.Errorf("locked screen mapped to %v, want errPromptUnavailable", got)
	}
	if got := mapEnclaveErr(unwrap(-128)); !errors.Is(got, daemon.ErrDenied) {
		t.Errorf("user cancel mapped to %v, want ErrDenied", got)
	}
	other := unwrap(-25300)
	if got := mapEnclaveErr(other); got != other {
		t.Errorf("another failure mapped to %v, want it unchanged", got)
	}
	if mapEnclaveErr(nil) != nil {
		t.Error("nil must pass through")
	}
}
