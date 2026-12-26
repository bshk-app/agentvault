package daemon

import (
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
)

// procInfo is what an approval prompt needs to know about one process.
type procInfo struct {
	exe  string   // path of the program file, from the kernel; "" when not known
	args []string // the command line, which the process itself can set
	ppid int
	cwd  string
}

// program is the name of the program p runs. The kernel's path is preferred: argv[0] is
// in the memory of the process, which can write anything there.
func (p procInfo) program() string {
	if p.exe != "" {
		return filepath.Base(p.exe)
	}
	if len(p.args) > 0 {
		return strings.TrimPrefix(filepath.Base(p.args[0]), "-") // a login shell is "-zsh"
	}
	return ""
}

// Programs that only pass a command on: a prompt does not name them.
var passThrough = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "fish": true, "dash": true, "ksh": true,
	"csh": true, "tcsh": true, "login": true, "env": true,
}

const (
	requesterCommandMax = 80  // runes of the command line shown
	requesterParents    = 2   // programs named as "started by"
	requesterHops       = 12  // processes looked at above the requester
	reasonMax           = 400 // runes of a whole prompt text
	promptNameMax       = 60  // runes of one name (a profile, a secret, an identity) in a prompt
)

// promptName is a name as an approval prompt shows it: quoted, so that two names that
// differ only in spaces or in characters that do not print look different, and bounded,
// so that a long name cannot push the rest of the text out of the prompt.
func promptName(s string) string {
	if cut := truncate(s, promptNameMax); cut != s {
		return strconv.Quote(strings.TrimSuffix(cut, "…")) + "…"
	}
	return strconv.Quote(s)
}

// describeRequester says who asks, for an approval prompt: the command line of process
// pid, the programs that started it, and its directory. lookup reads one process. It
// returns "" when the process is not known.
//
// The text is information for the person at the prompt, not proof: a process of the
// same user chooses its arguments and can run a copy of any program under any name.
func describeRequester(pid int, home string, lookup func(int) (procInfo, bool)) string {
	p, ok := lookup(pid)
	if !ok || p.program() == "" {
		return ""
	}
	cmd := []string{p.program()}
	if len(p.args) > 1 {
		cmd = append(cmd, p.args[1:]...)
	}
	out := `"` + oneLine(strings.Join(cmd, " "), requesterCommandMax) + `"`

	var parents []string
	for next, hops := p.ppid, 0; next > 1 && next != pid && hops < requesterHops && len(parents) < requesterParents; hops++ {
		pp, ok := lookup(next)
		if !ok || pp.program() == "" {
			break
		}
		name := oneLine(pp.program(), 40)
		if !passThrough[name] && (len(parents) == 0 || parents[len(parents)-1] != name) {
			parents = append(parents, name)
		}
		next = pp.ppid
	}
	if len(parents) > 0 {
		out += " (started by " + strings.Join(parents, ", ") + ")"
	}
	if p.cwd != "" {
		out += " in " + oneLine(shortDir(p.cwd, home), 60)
	}
	return out
}

// shortDir is dir as a prompt shows it: "~" for the home directory, and of a path with
// more than two parts only the last two. The dialog is about 27 characters wide and
// breaks a long path at every "/"; the last parts name the project.
func shortDir(dir, home string) string {
	sep := string(filepath.Separator)
	root := ""
	if home != "" && (dir == home || strings.HasPrefix(dir, home+sep)) {
		dir, root = dir[len(home):], "~"
	}
	parts := strings.FieldsFunc(dir, func(r rune) bool { return r == filepath.Separator })
	switch {
	case len(parts) == 0 && root == "":
		return sep
	case len(parts) == 0:
		return root
	case len(parts) > 2:
		parts, root = parts[len(parts)-2:], "…"
	}
	return root + sep + strings.Join(parts, sep)
}

// promptReason is the text of an approval prompt: what is asked and, when known, who
// asks. macOS shows it after "AgentVault is trying to", so what is a verb phrase. The
// caller builds what from fixed words and promptName; who is from describeRequester.
func promptReason(what, who string) string {
	if who != "" {
		what += ". Asked by " + who
	}
	return truncate(what, reasonMax)
}

// oneLine makes text of another process safe to show in a system dialog: one line of
// printable characters, at most max runes.
func oneLine(s string, max int) string {
	return truncate(strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	}), " "), max)
}

// truncate cuts s to at most max runes; a cut text ends in "…".
func truncate(s string, max int) string {
	if r := []rune(s); len(r) > max {
		return string(r[:max-1]) + "…"
	}
	return s
}
