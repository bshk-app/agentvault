//go:build darwin && cgo

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLookupProcReadsThisProcess(t *testing.T) {
	p, ok := lookupProc(os.Getpid())
	if !ok {
		t.Fatal("lookupProc does not know this process")
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	wantWD, _ := filepath.EvalSymlinks(wd)
	gotWD, _ := filepath.EvalSymlinks(p.cwd)
	wantExe, _ := os.Executable()
	wantExe, _ = filepath.EvalSymlinks(wantExe)
	gotExe, _ := filepath.EvalSymlinks(p.exe)
	if p.ppid != os.Getppid() || gotWD != wantWD || gotExe != wantExe || len(p.args) != len(os.Args) || p.args[len(p.args)-1] != os.Args[len(os.Args)-1] {
		t.Fatalf("lookupProc = %+v, want ppid %d, cwd %s, exe %s, args %q", p, os.Getppid(), wantWD, wantExe, os.Args)
	}
	if _, ok := lookupProc(1 << 30); ok {
		t.Fatal("lookupProc knows a process that does not exist")
	}
	if who := testRequester(); !strings.HasPrefix(who, `"`+filepath.Base(os.Args[0])) {
		t.Fatalf("this process is described as %q", who)
	}
	if reason := unlockReason(testRequester()); !strings.Contains(reason, ". Asked by ") {
		t.Fatalf("the unlock prompt does not name the requester: %q", reason)
	}
}
