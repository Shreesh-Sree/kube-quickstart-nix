//go:build linux

package cluster

import (
	"errors"
	"io"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// Snapshot a direct owned foreground input terminal. Ordinary redirected
// output (e.g. less) must not restore another job's attributes. A narrowly
// recognized explicitly interactive exec/attach may snapshot even when
// stdout is redirected, but recover only after confirmed wrapper kill.
// Never open an unrelated terminal.
type clientTerminal struct {
	input      *os.File
	before     syscall.Termios
	group      int
	cancelOnly bool
}

var errClientTerminalRestore = errors.New("local terminal mode restoration could not be confirmed; if the terminal is unusable, run stty sane from its owning foreground shell")

func terminalIoctl(f *os.File, request uintptr, value unsafe.Pointer) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), request, uintptr(value))
	runtime.KeepAlive(f)
	if errno != 0 {
		return errno
	}
	return nil
}

func terminalMode(f *os.File) (mode syscall.Termios, err error) {
	err = terminalIoctl(f, syscall.TCGETS, unsafe.Pointer(&mode))
	return
}

func terminalForegroundGroup(f *os.File) (int, error) {
	var group int32
	err := terminalIoctl(f, syscall.TIOCGPGRP, unsafe.Pointer(&group))
	return int(group), err
}

// A recovery hint, not an argument authorization parser. This is called
// only after existing stock/trusted and learner argument policy checks.
// Recognize the common, explicit stdin+TTY request on exec/attach only.
// Bundled/attached short flags remain refused by the existing guard. Do
// not interpret remote command arguments after -- or unknown option forms.
func explicitClientTTY(args []string) bool {
	if len(args) == 0 || (args[0] != "exec" && args[0] != "attach") {
		return false
	}
	var stdin, tty, delimiter bool
	positionals := 0
	for i := 1; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			delimiter = i+1 < len(args)
			break
		}
		switch a {
		case "-i", "--stdin", "--stdin=true":
			stdin = true
		case "--stdin=false":
			stdin = false
		case "-t", "--tty", "--tty=true":
			tty = true
		case "--tty=false":
			tty = false
		case "-q", "--quiet", "--quiet=true", "--quiet=false":
			// Known local flags that take no following argument.
		case "-c", "--container", "-n", "--namespace", "--pod-running-timeout":
			if i+1 >= len(args) || args[i+1] == "" || strings.HasPrefix(args[i+1], "-") {
				return false
			}
			i++
		default:
			name, value, assigned := strings.Cut(a, "=")
			if assigned && (name == "--container" || name == "--namespace" || name == "--pod-running-timeout") {
				if value == "" || strings.HasPrefix(value, "-") {
					return false
				}
				continue
			}
			if a == "" || strings.HasPrefix(a, "-") {
				return false
			}
			positionals++
		}
	}
	return stdin && tty && positionals == 1 && (args[0] != "exec" || delimiter)
}

func snapshotClientTerminal(input io.Reader, output io.Writer, explicitTTY bool) *clientTerminal {
	f, ok := input.(*os.File)
	if !ok || f == nil {
		return nil
	}
	sameTerminal := false
	if out, ok := output.(*os.File); ok && out != nil {
		inStat, inErr := f.Stat()
		outStat, outErr := out.Stat()
		sameTerminal = inErr == nil && outErr == nil && os.SameFile(inStat, outStat)
	}
	if !sameTerminal && !explicitTTY {
		return nil
	}
	g, err := terminalForegroundGroup(f)
	if err != nil || g <= 0 || g != syscall.Getpgrp() {
		return nil
	}
	mode, err := terminalMode(f)
	if err != nil {
		return nil
	}
	return &clientTerminal{input: f, before: mode, group: g, cancelOnly: !sameTerminal}
}

// The direct pinned client has already been reaped. Preserve normal job
// control: never set attributes on a terminal whose foreground group is not
// still ours. An unchanged terminal needs no write. A hung/replaced terminal,
// detached job or SIGKILL of the wrapper itself is outside our guarantee.
func (t *clientTerminal) restore() error {
	if t == nil {
		return nil
	}
	// A job-control handoff is not evidence of a broken terminal; the
	// new foreground owner may intentionally have entered raw mode.
	// Do not read or restore its modes and do not claim restoration.
	g, err := terminalForegroundGroup(t.input)
	if err != nil || t.group <= 0 || g != t.group || g != syscall.Getpgrp() {
		return nil
	}
	current, err := terminalMode(t.input)
	if err != nil {
		return errClientTerminalRestore
	}
	if current == t.before {
		return nil
	}
	// Recheck ownership immediately before the write.
	g, err = terminalForegroundGroup(t.input)
	if err != nil || g != t.group || g != syscall.Getpgrp() {
		return nil
	}
	if err = terminalIoctl(t.input, syscall.TCSETS, unsafe.Pointer(&t.before)); err != nil {
		return errClientTerminalRestore
	}
	current, err = terminalMode(t.input)
	if err != nil || current != t.before {
		return errClientTerminalRestore
	}
	return nil
}
