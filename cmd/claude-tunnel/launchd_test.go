//go:build !windows

package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"claude-tunnel/internal/config"
	"claude-tunnel/internal/lock"
	"claude-tunnel/internal/rules"
	"claude-tunnel/internal/sysconf"
)

const (
	testLabel = "local.claude-tunnel.server"
	testSelf  = 4242 // the pid of "this process" in the fakes
	testPlist = "/Users/x/Library/LaunchAgents/local.claude-tunnel.server.plist"
)

// printOutput is launchctl print output of a loaded job in the form seen on
// macOS: tab-indented, with nested blocks that have their own "state = "
// lines. pid 0 gives a job that is loaded but not running (no pid line).
func printOutput(pid int) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "gui/501/%s = {\n", testLabel)
	b.WriteString("\tactive count = 1\n")
	fmt.Fprintf(&b, "\tpath = %s\n", testPlist)
	b.WriteString("\ttype = LaunchAgent\n")
	if pid != 0 {
		b.WriteString("\tstate = running\n")
	} else {
		b.WriteString("\tstate = not running\n")
	}
	b.WriteString("\n\tprogram = /Volumes/Disk/TernaraTunnel Server.app/Contents/MacOS/claude-tunnel-server\n")
	b.WriteString("\tenvironment = {\n\t\tXPC_SERVICE_NAME => " + testLabel + "\n\t}\n")
	b.WriteString("\tdomain = gui/501\n")
	b.WriteString("\truns = 1\n")
	if pid != 0 {
		fmt.Fprintf(&b, "\tpid = %d\n", pid)
	}
	b.WriteString("\tlast exit code = (never exited)\n")
	b.WriteString("\tevent channels = {\n\t\t\"com.apple.fsevents.matching\" = {\n\t\t\tport = 0x0\n\t\t\tstate = active\n\t\t}\n\t}\n")
	b.WriteString("}\n")
	return []byte(b.String())
}

// fakeLaunchd is the launchd job of user 501, driven by its fields. It
// records every launchctl argument list and every sleep.
type fakeLaunchd struct {
	calls  []string
	sleeps []time.Duration

	loaded       bool
	pid          int  // the pid while loaded; 0 means no pid line
	stuck        bool // bootout does not unload the job
	bootstrapErr error
	// pidAfter is the pid of print number k (from 0) after a bootstrap; nil
	// keeps pid.
	pidAfter    func(k int) int
	onBootstrap func(plistPath string)

	booted bool
	k      int
}

func (f *fakeLaunchd) run(args ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	switch args[0] {
	case "print":
		if !f.loaded {
			return []byte("Bad request.\nCould not find service \"" + testLabel + "\" in domain for user gui: 501\n"),
				errors.New("exit status 113")
		}
		pid := f.pid
		if f.booted && f.pidAfter != nil {
			pid = f.pidAfter(f.k)
			f.k++
		}
		return printOutput(pid), nil
	case "bootout":
		if !f.loaded {
			return nil, errors.New("exit status 3: Boot-out failed: 3: No such process")
		}
		if !f.stuck {
			f.loaded, f.pid = false, 0
		}
		return nil, nil
	case "bootstrap":
		if f.onBootstrap != nil {
			f.onBootstrap(args[2])
		}
		if f.bootstrapErr != nil {
			return nil, f.bootstrapErr
		}
		f.loaded, f.booted, f.k = true, true, 0
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected launchctl %q", args)
}

func (f *fakeLaunchd) job() launchdJob {
	return launchdJob{
		run:   f.run,
		uid:   501,
		label: testLabel,
		self:  testSelf,
		sleep: func(d time.Duration) { f.sleeps = append(f.sleeps, d) },
	}
}

func (f *fakeLaunchd) count(verb string) int {
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, verb+" ") {
			n++
		}
	}
	return n
}

func repeat(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}

func seq(parts ...[]string) string {
	var all []string
	for _, p := range parts {
		all = append(all, p...)
	}
	return strings.Join(all, "\n")
}

func TestJobState(t *testing.T) {
	const target = "print gui/501/" + testLabel
	cases := []struct {
		name       string
		out        []byte
		err        error
		wantLoaded bool
		wantPID    int
	}{
		{"running", printOutput(777), nil, true, 777},
		{"loaded, not running", printOutput(0), nil, true, 0},
		{"not loaded", []byte("Bad request.\n"), errors.New("exit status 113"), false, 0},
		{"first pid line wins", []byte("x = {\n\tstate = running\n\tpid = 300\n\tsub = {\n\t\tpid = 999\n\t\tstate = active\n\t}\n}\n"), nil, true, 300},
		{"space-indented pid line", []byte("x = {\n    pid = 41\n}\n"), nil, true, 41},
		{"a line that only ends in pid", []byte("x = {\n\tparent pid = 1\n}\n"), nil, true, 0},
		{"a pid line without a number", []byte("x = {\n\tpid = none\n\tpid = 12\n}\n"), nil, true, 12},
	}
	for _, c := range cases {
		var calls []string
		j := launchdJob{run: func(args ...string) ([]byte, error) {
			calls = append(calls, strings.Join(args, " "))
			return c.out, c.err
		}, uid: 501, label: testLabel}
		loaded, pid := j.state()
		if loaded != c.wantLoaded || pid != c.wantPID {
			t.Errorf("%s: state() = %v %d, want %v %d", c.name, loaded, pid, c.wantLoaded, c.wantPID)
		}
		if len(calls) != 1 || calls[0] != target {
			t.Errorf("%s: launchctl %q, want %q", c.name, calls, target)
		}
	}
}

func TestHandOver(t *testing.T) {
	const (
		pr   = "print gui/501/" + testLabel
		out  = "bootout gui/501/" + testLabel
		boot = "bootstrap gui/501 " + testPlist
	)
	stable := func(int) int { return 700 }
	startsLate := func(k int) int {
		if k == 0 {
			return 0
		}
		return 700
	}
	crashLoop := func(k int) int { return 700 + k }

	cases := []struct {
		name       string
		fake       *fakeLaunchd
		writeErr   error
		wantCalls  string
		wantHanded bool
		wantErr    bool
		wantWrites int
	}{
		{"not loaded", &fakeLaunchd{pidAfter: startsLate},
			nil, seq([]string{pr, boot}, repeat(pr, 4)), true, false, 1},
		{"loaded with another pid", &fakeLaunchd{loaded: true, pid: 600, pidAfter: stable},
			nil, seq([]string{pr, out, pr, boot}, repeat(pr, 3)), true, false, 1},
		{"loaded, not running", &fakeLaunchd{loaded: true, pidAfter: stable},
			nil, seq([]string{pr, out, pr, boot}, repeat(pr, 3)), true, false, 1},
		{"pid is self", &fakeLaunchd{loaded: true, pid: testSelf},
			nil, pr, false, false, 0},
		{"bootstrap error", &fakeLaunchd{bootstrapErr: errors.New("exit status 5: Bootstrap failed: 5: Input/output error")},
			nil, seq([]string{pr, boot}), false, true, 1},
		{"bootstrap ok, never a stable pid", &fakeLaunchd{pidAfter: crashLoop},
			nil, seq([]string{pr, boot}, repeat(pr, handoverPolls+1), []string{out, pr}), false, true, 1},
		{"the job never disappears after bootout", &fakeLaunchd{loaded: true, pid: 600, stuck: true},
			nil, seq([]string{pr, out}, repeat(pr, handoverPolls+1)), false, true, 1},
		{"plist write error", &fakeLaunchd{loaded: true, pid: 600},
			errors.New("login item: read-only file system"), pr, false, true, 1},
	}
	for _, c := range cases {
		writes := 0
		var logs []string
		handed, err := handOver(c.fake.job(), testPlist, func() error { writes++; return c.writeErr },
			func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) })
		if got := strings.Join(c.fake.calls, "\n"); got != c.wantCalls {
			t.Errorf("%s: launchctl calls\n%s\nwant\n%s", c.name, got, c.wantCalls)
		}
		if handed != c.wantHanded || (err != nil) != c.wantErr {
			t.Errorf("%s: handed=%v err=%v, want handed=%v err=%v", c.name, handed, err, c.wantHanded, c.wantErr)
		}
		if writes != c.wantWrites {
			t.Errorf("%s: plist written %d times, want %d", c.name, writes, c.wantWrites)
		}
		if len(c.fake.sleeps) > 2*handoverPolls {
			t.Errorf("%s: %d sleeps", c.name, len(c.fake.sleeps))
		}
		for _, d := range c.fake.sleeps {
			if d != time.Second {
				t.Errorf("%s: slept %v, want 1s steps", c.name, d)
			}
		}
		if c.name == "pid is self" && (len(logs) != 1 || !strings.Contains(logs[0], "warning")) {
			t.Errorf("%s: log %q, want one warning", c.name, logs)
		}
	}

	// The cases that must never unload: this process is the job, the load
	// failed, the plist could not be written.
	for _, c := range cases {
		switch c.name {
		case "pid is self", "bootstrap error", "plist write error":
			if n := c.fake.count("bootout"); n != 0 {
				t.Errorf("%s: %d bootout calls, want none", c.name, n)
			}
		case "bootstrap ok, never a stable pid":
			if n := c.fake.count("bootout"); n != 1 {
				t.Errorf("%s: %d bootout calls, want one", c.name, n)
			}
		}
	}
}

// TestHandOverWritesPlist: the plist is written before the bootstrap and
// names the current executable, also when an older plist names another copy
// of the program.
func TestHandOverWritesPlist(t *testing.T) {
	home := t.TempDir()
	path := config.AgentPlistPath(home, testLabel)
	oldExe := "/Volumes/Disk/Old/Claude Tunnel Server.app/Contents/MacOS/claude-tunnel-server"
	exe := "/Volumes/Disk/Apps/TernaraTunnel Server.app/Contents/MacOS/claude-tunnel-server"
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(sysconf.KeepAliveAgentPlist(testLabel, oldExe)), 0o644); err != nil {
		t.Fatal(err)
	}
	logger := log.New(io.Discard, "", 0)
	checked := false
	f := &fakeLaunchd{loaded: true, pid: 600, pidAfter: func(int) int { return 700 }}
	f.onBootstrap = func(plistPath string) {
		checked = true
		if plistPath != path {
			t.Errorf("bootstrap of %q, want %q", plistPath, path)
		}
		b, err := os.ReadFile(plistPath)
		if err != nil {
			t.Fatalf("plist not written before bootstrap: %v", err)
		}
		if string(b) != sysconf.KeepAliveAgentPlist(testLabel, exe) || strings.Contains(string(b), oldExe) {
			t.Errorf("plist at bootstrap does not name the current executable:\n%s", b)
		}
	}
	handed, err := handOver(f.job(), path, func() error { return writeServerAgent(home, testLabel, exe, logger) },
		func(string, ...any) {})
	if !handed || err != nil || !checked {
		t.Fatalf("handed=%v err=%v bootstrap checked=%v", handed, err, checked)
	}
	if f.count("bootout") != 1 || f.count("bootstrap") != 1 {
		t.Errorf("calls %q", f.calls)
	}
}

func TestServerStartOrder(t *testing.T) {
	busy := fmt.Errorf("%w (%s)", lock.ErrBusy, "/Users/x/Library/Application Support/ClaudeTunnelServer")
	other := errors.New("mkdir: permission denied")
	cases := []struct {
		name      string
		plan      uint32
		lockErrs  []error // results of the lock calls, in order; missing ones succeed
		handed    bool
		hoErr     error
		wantCalls string
		wantServe bool
		wantCode  int
		wantMsg   string // a prefix
		wantNote  bool
		wantLog   []string
	}{
		{"serve", rules.StartServe, nil, false, nil,
			"lock", true, exitOK, "", false, nil},
		{"serve, busy lock", rules.StartServe, []error{busy}, false, nil,
			"lock", false, exitFail, "Сервер TernaraTunnel уже запущен: ", false, nil},
		{"refuse place", rules.StartRefusePlace, nil, false, nil,
			"", false, exitTranslocated, msgServerPlace, false, nil},
		{"hand-over, busy lock", rules.StartHandover, []error{busy}, false, nil,
			"lock", false, exitOK, msgServerRunning, true, []string{"server: already running; notice shown"}},
		{"hand-over, another lock error", rules.StartHandover, []error{other}, false, nil,
			"lock", false, exitFail, "Сервер TernaraTunnel уже запущен: ", false, nil},
		{"hand-over done", rules.StartHandover, nil, true, nil,
			"lock unlock handover", false, exitOK, "", false,
			[]string{"server: handing over to launchd (" + testLabel + ")", "server: handed over"}},
		{"hand-over failed", rules.StartHandover, nil, false, errors.New("bootstrap failed"),
			"lock unlock handover lock", true, exitOK, "", false,
			[]string{"server: handing over to launchd (" + testLabel + ")", "server: hand-over failed: bootstrap failed; serving without launchd"}},
		{"this process is the job", rules.StartHandover, nil, false, nil,
			"lock unlock handover lock", true, exitOK, "", false, nil},
		{"hand-over failed, lock now busy", rules.StartHandover, []error{nil, busy}, false, errors.New("no stable pid"),
			"lock unlock handover lock", false, exitOK, "", false, nil},
	}
	for _, c := range cases {
		var calls, logs []string
		n := 0
		s := serverStart{
			plan:  c.plan,
			label: testLabel,
			lock: func() error {
				calls = append(calls, "lock")
				var err error
				if n < len(c.lockErrs) {
					err = c.lockErrs[n]
				}
				n++
				return err
			},
			unlock:   func() { calls = append(calls, "unlock") },
			handOver: func() (bool, error) { calls = append(calls, "handover"); return c.handed, c.hoErr },
			logf:     func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) },
		}
		serve, code, msg, notice := s.run()
		if got := strings.Join(calls, " "); got != c.wantCalls {
			t.Errorf("%s: calls %q, want %q", c.name, got, c.wantCalls)
		}
		if serve != c.wantServe || code != c.wantCode || notice != c.wantNote {
			t.Errorf("%s: serve=%v code=%d notice=%v, want %v %d %v", c.name, serve, code, notice, c.wantServe, c.wantCode, c.wantNote)
		}
		if (c.wantMsg == "") != (msg == "") || !strings.HasPrefix(msg, c.wantMsg) {
			t.Errorf("%s: msg %q, want %q", c.name, msg, c.wantMsg)
		}
		for _, w := range c.wantLog {
			found := false
			for _, l := range logs {
				found = found || l == w
			}
			if !found {
				t.Errorf("%s: log %q lacks %q", c.name, logs, w)
			}
		}
	}
	if exitTranslocated != 4 {
		t.Errorf("the place exit code is %d, want 4", exitTranslocated)
	}
}

func TestServerNames(t *testing.T) {
	if probeSuffix != "" {
		t.Fatalf("probeSuffix = %q in a normal build", probeSuffix)
	}
	const home = "/Users/x"
	if got := serverLabel(probeSuffix); got != "local.claude-tunnel.server" {
		t.Errorf("label %q", got)
	}
	if config.ServerAgentLabel != "local.claude-tunnel.server" {
		t.Errorf("config.ServerAgentLabel %q", config.ServerAgentLabel)
	}
	if got := serverStateDir(home, probeSuffix); got != "/Users/x/Library/Application Support/ClaudeTunnelServer" ||
		got != config.ServerStateDir(home) {
		t.Errorf("state dir %q", got)
	}
	if got := serverLogName(probeSuffix); got != "server" {
		t.Errorf("log name %q", got)
	}
	if got := serverLabel("probe"); got != "local.claude-tunnel.server.probe" {
		t.Errorf("probe label %q", got)
	}
	if got := serverStateDir(home, "probe"); got != "/Users/x/Library/Application Support/ClaudeTunnelServer-probe" {
		t.Errorf("probe state dir %q", got)
	}
	if got := serverLogName("probe"); got != "server-probe" {
		t.Errorf("probe log name %q", got)
	}
}

func TestRealLaunchctlRefusesUnderTest(t *testing.T) {
	out, err := realLaunchctl("print", "gui/501/local.claude-tunnel.never-loaded")
	if !errors.Is(err, errLaunchctlUnderTest) || out != nil {
		t.Fatalf("realLaunchctl under go test: out=%q err=%v", out, err)
	}
}

func TestReadOnlyVolume(t *testing.T) {
	dir := t.TempDir()
	if readOnlyVolume(dir) {
		t.Error("a temp dir reads as read-only")
	}
	if readOnlyVolume(filepath.Join(dir, "missing", "claude-tunnel")) {
		t.Error("a missing path reads as read-only")
	}
	// The sealed system volume of macOS 11 and later is mounted read-only:
	// this proves that the flag bit is read.
	if !readOnlyVolume("/System") {
		t.Error("/System does not read as read-only")
	}
}

func TestExternalVolume(t *testing.T) {
	const tgt = "/Volumes/Disk/TernaraTunnel Server.app/Contents/MacOS/claude-tunnel-server"
	boom := errors.New("stat failed")
	cases := []struct {
		name string
		devs map[string]uint64
		errs map[string]error
		want bool
	}{
		{
			name: "same dev as root",
			devs: map[string]uint64{tgt: 10, "/": 10, "/Applications": 20},
			want: false,
		},
		{
			name: "same dev as /Applications",
			devs: map[string]uint64{tgt: 20, "/": 10, "/Applications": 20},
			want: false,
		},
		{
			name: "different dev from both",
			devs: map[string]uint64{tgt: 30, "/": 10, "/Applications": 20},
			want: true,
		},
		{
			name: "stat error on target",
			devs: map[string]uint64{"/": 10, "/Applications": 20},
			errs: map[string]error{tgt: boom},
			want: false,
		},
		{
			name: "stat error on both refs",
			devs: map[string]uint64{tgt: 30},
			errs: map[string]error{"/": boom, "/Applications": boom},
			want: false,
		},
	}
	for _, c := range cases {
		devOf := func(p string) (uint64, error) {
			if err := c.errs[p]; err != nil {
				return 0, err
			}
			d, ok := c.devs[p]
			if !ok {
				return 0, boom
			}
			return d, nil
		}
		if got := externalVolumeWith(tgt, devOf); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}

	if externalVolume("/Applications") {
		t.Error("externalVolume(/Applications) = true, want false")
	}
	if externalVolume(t.TempDir()) {
		t.Error("externalVolume(t.TempDir()) = true, want false")
	}
}

func TestExeStale(t *testing.T) {
	base := fileID{dev: 1, ino: 100}
	if exeStale(fileID{}, false, base, true) {
		t.Error("!startOK must return false")
	}
	if exeStale(base, true, base, true) {
		t.Error("unchanged fileID must return false")
	}
	if !exeStale(base, true, fileID{dev: 1, ino: 101}, true) {
		t.Error("changed ino must return true")
	}
	if !exeStale(base, true, fileID{dev: 2, ino: 100}, true) {
		t.Error("changed dev must return true")
	}
	if !exeStale(base, true, fileID{}, false) {
		t.Error("!curOK must return true")
	}

	// Real atomic rename replacement over a temp file.
	dir := t.TempDir()
	bin := filepath.Join(dir, "claude-tunnel")
	if err := os.WriteFile(bin, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	startID, startOK := fileIdentity(bin)
	if !startOK {
		t.Fatal("fileIdentity failed on initial file")
	}
	curID, curOK := fileIdentity(bin)
	if exeStale(startID, startOK, curID, curOK) {
		t.Fatal("exeStale true before replacement")
	}

	tmp := filepath.Join(dir, "claude-tunnel.new")
	if err := os.WriteFile(tmp, []byte("v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, bin); err != nil {
		t.Fatal(err)
	}
	curID, curOK = fileIdentity(bin)
	if !exeStale(startID, startOK, curID, curOK) {
		t.Fatal("exeStale false after atomic rename replacement")
	}
	if err := os.Remove(bin); err != nil {
		t.Fatal(err)
	}
	curID, curOK = fileIdentity(bin)
	if !exeStale(startID, startOK, curID, curOK) {
		t.Fatal("exeStale false after removal")
	}
}
