//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"claude-tunnel/internal/rules"
)

// mntRdonly is MNT_RDONLY of <sys/mount.h>. Package syscall has no name for
// it on darwin; golang.org/x/sys/unix has it as 0x1, but that module is only
// an indirect dependency here, so go.mod stays as it is.
const mntRdonly = 0x1

// readOnlyVolume reports whether path is on a read-only volume, such as a
// mounted disk image. An error reads as "not read-only".
func readOnlyVolume(path string) bool {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return false
	}
	return st.Flags&mntRdonly != 0
}

func devOfPath(path string) (uint64, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return 0, err
	}
	return uint64(uint32(st.Dev)), nil
}

func externalVolumeWith(path string, devOf func(string) (uint64, error)) bool {
	pathDev, err := devOf(path)
	if err != nil {
		return false
	}
	refOK := false
	for _, ref := range []string{"/", "/Applications"} {
		d, err := devOf(ref)
		if err != nil {
			continue
		}
		refOK = true
		if d == pathDev {
			return false
		}
	}
	return refOK
}

// externalVolume reports whether path lives on a volume distinct from "/"
// and "/Applications" (such as an external USB drive or network share).
func externalVolume(path string) bool {
	return externalVolumeWith(path, devOfPath)
}

type fileID struct {
	dev uint64
	ino uint64
}

func fileIdentity(path string) (fileID, bool) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return fileID{}, false
	}
	return fileID{dev: uint64(uint32(st.Dev)), ino: st.Ino}, true
}

func exeStale(startID fileID, startOK bool, curID fileID, curOK bool) bool {
	if !startOK {
		return false
	}
	return !curOK || curID != startID
}

// launchctlRunner runs launchctl with args and returns its output.
type launchctlRunner func(args ...string) ([]byte, error)

var errLaunchctlUnderTest = errors.New("server: launchctl is not allowed under go test")

// realLaunchctl runs /bin/launchctl with a 10 s limit, in its own process
// group: launchd may signal the job's group while launchctl runs. It refuses
// under go test, so a test never reaches a real launchd job.
func realLaunchctl(args ...string) ([]byte, error) {
	if testing.Testing() {
		return nil, errLaunchctlUnderTest
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/launchctl", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("launchctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// Hand-over limits: the job is read once a second, at most handoverPolls
// times after the first read (10 s); it runs when handoverStable reads in a
// row show the same pid.
const (
	handoverPoll   = time.Second
	handoverPolls  = 10
	handoverStable = 3
)

// launchdJob is the server's launchd job of one user.
type launchdJob struct {
	run   launchctlRunner
	uid   int
	label string
	self  int // the pid of this process
	sleep func(time.Duration)
}

func (j launchdJob) domain() string { return "gui/" + strconv.Itoa(j.uid) }
func (j launchdJob) target() string { return j.domain() + "/" + j.label }

// state reads the job with "launchctl print". A command error means not
// loaded. pid comes from the first line "pid = <n>" after its leading
// whitespace (nested blocks of the output have their own "state = " lines);
// it is 0 when there is no such line.
func (j launchdJob) state() (loaded bool, pid int) {
	out, err := j.run("print", j.target())
	if err != nil {
		return false, 0
	}
	return true, printPID(out)
}

// printPID is the pid of the first line "pid = <n>" of launchctl print
// output, or 0.
func printPID(out []byte) int {
	for _, line := range strings.Split(string(out), "\n") {
		rest, ok := strings.CutPrefix(strings.TrimLeft(line, " \t"), "pid = ")
		if !ok {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimSpace(rest)); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

func (j launchdJob) bootout() error {
	_, err := j.run("bootout", j.target())
	return err
}

func (j launchdJob) bootstrap(plistPath string) error {
	_, err := j.run("bootstrap", j.domain(), plistPath)
	return err
}

// waitGone reads the job until it is not loaded, for at most 10 s.
func (j launchdJob) waitGone() bool {
	for i := 0; ; i++ {
		if loaded, _ := j.state(); !loaded {
			return true
		}
		if i == handoverPolls {
			return false
		}
		j.sleep(handoverPoll)
	}
}

// runsStable reads the job once a second for at most 10 s and reports
// whether it showed the same non-zero pid in 3 reads in a row.
func (j launchdJob) runsStable() bool {
	last, same := 0, 0
	for i := 0; ; i++ {
		loaded, pid := j.state()
		switch {
		case !loaded || pid == 0:
			last, same = 0, 0
		case pid == last:
			same++
		default:
			last, same = pid, 1
		}
		if same >= handoverStable {
			return true
		}
		if i == handoverPolls {
			return false
		}
		j.sleep(handoverPoll)
	}
}

// handOver hands the server over to its launchd job (PLAN-DMG D3, steps 3-8,
// without the lock): read the job; when its pid is this process, serve here;
// else write the plist for the current path, unload a loaded job and wait
// until it is gone, load the plist, and confirm that the job runs.
// handed=true means the job runs and this process may exit. handed=false
// means this process serves; err is the reason, nil when this process is the
// job itself.
func handOver(j launchdJob, plistPath string, writePlist func() error, logf func(format string, args ...any)) (handed bool, err error) {
	loaded, pid := j.state()
	step := rules.ServerHandoverStep(loaded, pid != 0 && pid == j.self)
	if step == rules.HandoverServe {
		logf("server: warning: the launchd job %s runs as this process (pid %d); serving", j.label, pid)
		return false, nil
	}
	if err := writePlist(); err != nil {
		return false, err
	}
	if step == rules.HandoverBootoutThenBootstrap {
		// Also when the file did not change: the loaded definition may be
		// older than the file.
		outErr := j.bootout()
		if !j.waitGone() {
			if outErr != nil {
				return false, fmt.Errorf("the loaded job %s did not unload: %w", j.label, outErr)
			}
			return false, fmt.Errorf("the loaded job %s did not unload within 10 s", j.label)
		}
	}
	bootErr := j.bootstrap(plistPath)
	runs := bootErr == nil && j.runsStable()
	if rules.ServerHandoverDone(bootErr == nil, runs) {
		return true, nil
	}
	if bootErr != nil {
		// No unload here: a flaky launchctl must never unload a working job.
		return false, bootErr
	}
	// Loaded, but it never ran with a stable pid: unload it once, so it does
	// not run next to this process, and let it go before the lock is taken.
	if err := j.bootout(); err != nil {
		logf("server: unload the job that did not run: %v", err)
	}
	j.waitGone()
	return false, fmt.Errorf("the job %s did not run with a stable pid within 10 s", j.label)
}
