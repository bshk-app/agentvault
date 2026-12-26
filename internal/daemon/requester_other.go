//go:build !darwin || !cgo

package daemon

// lookupProc reads nothing here: prompts on this platform do not name the requester.
func lookupProc(int) (procInfo, bool) { return procInfo{}, false }
