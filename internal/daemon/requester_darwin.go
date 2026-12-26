//go:build darwin && cgo

package daemon

/*
#include <libproc.h>
#include <string.h>
#include <sys/proc_info.h>

// av_proc_cwd writes the working directory of pid to buf. It returns 0 on success.
static int av_proc_cwd(int pid, char *buf, int n) {
    struct proc_vnodepathinfo info;
    if (proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &info, sizeof(info)) != (int)sizeof(info)) {
        return -1;
    }
    strlcpy(buf, info.pvi_cdir.vip_path, (size_t)n);
    return 0;
}

// av_proc_exe writes the path of the program file of pid to buf. It returns 0 on success.
static int av_proc_exe(int pid, char *buf, int n) {
    return proc_pidpath(pid, buf, (uint32_t)n) > 0 ? 0 : -1;
}
*/
import "C"

import (
	"bytes"
	"encoding/binary"

	"golang.org/x/sys/unix"
)

// lookupProc reads the program, the command line, the parent and the working directory
// of a process of this user.
func lookupProc(pid int) (procInfo, bool) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || int(kp.Proc.P_pid) != pid {
		return procInfo{}, false
	}
	p := procInfo{ppid: int(kp.Eproc.Ppid), args: procArgs(pid)}
	var buf [C.PROC_PIDPATHINFO_MAXSIZE]C.char
	if C.av_proc_exe(C.int(pid), &buf[0], C.int(len(buf))) == 0 {
		p.exe = C.GoString(&buf[0])
	}
	if p.program() == "" {
		return procInfo{}, false
	}
	if C.av_proc_cwd(C.int(pid), &buf[0], C.int(len(buf))) == 0 {
		p.cwd = C.GoString(&buf[0])
	}
	return p, true
}

// procArgs returns the command line of pid from kern.procargs2: the argument count, the
// path of the program, padding, then the arguments, each ended by a zero byte.
func procArgs(pid int) []string {
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(raw) < 4 {
		return nil
	}
	argc := int(binary.NativeEndian.Uint32(raw))
	rest := raw[4:]
	end := bytes.IndexByte(rest, 0)
	if end < 0 {
		return nil
	}
	rest = bytes.TrimLeft(rest[end:], "\x00")
	var args []string
	for len(args) < argc && len(rest) > 0 {
		end := bytes.IndexByte(rest, 0)
		if end < 0 {
			end = len(rest)
		}
		args = append(args, string(rest[:end]))
		rest = rest[min(end+1, len(rest)):]
	}
	return args
}
