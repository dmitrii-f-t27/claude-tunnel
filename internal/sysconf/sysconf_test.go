package sysconf

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"claude-tunnel/internal/appcfg"
	"claude-tunnel/internal/config"
)

const goldenAnchor = `block return out quick inet from any to 160.79.104.0/23
block return out quick inet6 from any to 2607:6bc0::/48
`

const goldenDaemon = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>local.claude-tunnel.pf</string>
	<key>ProgramArguments</key>
	<array>
		<string>/bin/sh</string>
		<string>-c</string>
		<string>/sbin/pfctl -E; /sbin/pfctl -a com.apple/claude-tunnel -f &#39;/Library/Application Support/ClaudeTunnel/pf.anchor&#39;</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
`

const goldenAgent = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>local.claude-tunnel.client</string>
	<key>ProgramArguments</key>
	<array>
		<string>/Applications/Claude Tunnel.app/Contents/MacOS/claude-tunnel</string>
		<string>-x</string>
		<string>a&amp;b&lt;c&gt;</string>
	</array>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
`

var goldenServices = []string{"Wi-Fi", "USB 10/100 LAN", `Bob's "Net"`}

var goldenInstall = `#!/bin/sh
# Claude Tunnel: install (runs once as root)
set -e
/bin/mkdir -p '/Library/Application Support/ClaudeTunnel'
/usr/bin/printf '%s' 'block return out quick inet from any to 160.79.104.0/23
block return out quick inet6 from any to 2607:6bc0::/48
' > '/Library/Application Support/ClaudeTunnel/pf.anchor'
/usr/sbin/chown root:wheel '/Library/Application Support/ClaudeTunnel/pf.anchor'
/bin/chmod 644 '/Library/Application Support/ClaudeTunnel/pf.anchor'
/usr/bin/printf '%s' '` + goldenDaemon + `' > '/Library/LaunchDaemons/local.claude-tunnel.pf.plist'
/usr/sbin/chown root:wheel '/Library/LaunchDaemons/local.claude-tunnel.pf.plist'
/bin/chmod 644 '/Library/LaunchDaemons/local.claude-tunnel.pf.plist'
/bin/launchctl bootout 'system/local.claude-tunnel.pf' 2>/dev/null || true
/bin/launchctl bootstrap system '/Library/LaunchDaemons/local.claude-tunnel.pf.plist'
/usr/sbin/networksetup '-setautoproxyurl' 'Wi-Fi' 'http://127.0.0.1:17891/proxy.pac'
/usr/sbin/networksetup '-setautoproxyurl' 'USB 10/100 LAN' 'http://127.0.0.1:17891/proxy.pac'
/usr/sbin/networksetup '-setautoproxyurl' 'Bob'\''s "Net"' 'http://127.0.0.1:17891/proxy.pac'
`

var goldenBackup = []ServiceProxy{
	{Service: "Wi-Fi", AutoProxy: AutoProxy{}},
	{Service: "USB 10/100 LAN", AutoProxy: AutoProxy{URL: "http://corp/proxy.pac", Enabled: true}},
	{Service: `Bob's "Net"`, AutoProxy: AutoProxy{URL: "http://old/x.pac", Enabled: false}},
}

const goldenUninstall = `#!/bin/sh
# Claude Tunnel: uninstall (runs once as root)
set -e
/bin/launchctl bootout 'system/local.claude-tunnel.pf' 2>/dev/null || true
/sbin/pfctl -a 'com.apple/claude-tunnel' -F all
/bin/rm -f '/Library/LaunchDaemons/local.claude-tunnel.pf.plist' '/Library/Application Support/ClaudeTunnel/pf.anchor'
/bin/rmdir '/Library/Application Support/ClaudeTunnel' 2>/dev/null || true
/usr/sbin/networksetup '-setautoproxystate' 'Wi-Fi' 'off'
/usr/sbin/networksetup '-setautoproxyurl' 'USB 10/100 LAN' 'http://corp/proxy.pac'
/usr/sbin/networksetup '-setautoproxystate' 'USB 10/100 LAN' 'on'
/usr/sbin/networksetup '-setautoproxyurl' 'Bob'\''s "Net"' 'http://old/x.pac'
/usr/sbin/networksetup '-setautoproxystate' 'Bob'\''s "Net"' 'off'
`

func goldenPaths() Paths {
	return Paths{
		AnchorFile:  "/Library/Application Support/ClaudeTunnel/pf.anchor",
		DaemonPlist: "/Library/LaunchDaemons/local.claude-tunnel.pf.plist",
	}
}

func diff(t *testing.T, name, got, want string) {
	t.Helper()
	if got == want {
		return
	}
	gl, wl := strings.Split(got, "\n"), strings.Split(want, "\n")
	for i := 0; i < len(gl) || i < len(wl); i++ {
		var g, w string
		if i < len(gl) {
			g = gl[i]
		}
		if i < len(wl) {
			w = wl[i]
		}
		if g != w {
			t.Fatalf("%s differs at line %d:\n got: %q\nwant: %q", name, i+1, g, w)
		}
	}
	t.Fatalf("%s differs", name)
}

func TestGoldenText(t *testing.T) {
	diff(t, "anchor", PFAnchor(), goldenAnchor)
	diff(t, "daemon plist", DaemonPlist(goldenPaths().AnchorFile), goldenDaemon)
	diff(t, "agent plist", AgentPlist("local.claude-tunnel.client", "/Applications/Claude Tunnel.app/Contents/MacOS/claude-tunnel", []string{"-x", "a&b<c>"}), goldenAgent)
	diff(t, "install script", InstallScript(goldenServices, goldenPaths()), goldenInstall)
	diff(t, "uninstall script", UninstallScript(goldenBackup, goldenPaths()), goldenUninstall)
}

// shWords splits a line made only of single-quoted words and \' joins, as
// shQuote produces, back into words. Unquoted words are kept as they are.
func shWords(t *testing.T, line string) []string {
	t.Helper()
	var words []string
	var cur strings.Builder
	inWord, inQuote := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case inQuote:
			if c == '\'' {
				inQuote = false
			} else {
				cur.WriteByte(c)
			}
		case c == '\'':
			inQuote, inWord = true, true
		case c == '\\' && i+1 < len(line):
			i++
			cur.WriteByte(line[i])
			inWord = true
		case c == ' ':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if inQuote {
		t.Fatalf("unterminated quote in %q", line)
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words
}

func TestShQuoteRoundTrip(t *testing.T) {
	for _, s := range []string{"", "plain", "with space", `Bob's "Net"`, "'", "''x'", `a\b$c` + "`d`", "multi\nline"} {
		got := shWords(t, "cmd "+shQuote(s))
		if len(got) != 2 || got[1] != s {
			t.Errorf("shQuote(%q) round trip = %q", s, got)
		}
	}
	var line string
	for _, l := range strings.Split(goldenInstall, "\n") {
		if strings.Contains(l, "Bob") {
			line = l
		}
	}
	want := []string{"/usr/sbin/networksetup", "-setautoproxyurl", `Bob's "Net"`, "http://127.0.0.1:17891/proxy.pac"}
	if got := shWords(t, line); !reflect.DeepEqual(got, want) {
		t.Errorf("install line %q -> %q", line, got)
	}
}

func TestAppleScriptString(t *testing.T) {
	if got := appleScriptString(`/a b/c"d\e`); got != `"/a b/c\"d\\e"` {
		t.Fatalf("got %s", got)
	}
}

const sampleServices = "An asterisk (*) denotes that a network service is disabled.\n" +
	"Pixel 6\nUSB 10/100 LAN\nWi-Fi\n*Thunderbolt Bridge\niPhone USB\nBob's \"Net\"\n\n"

func TestParseServices(t *testing.T) {
	want := []string{"Pixel 6", "USB 10/100 LAN", "Wi-Fi", "iPhone USB", `Bob's "Net"`}
	if got := ParseServices(sampleServices); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
	if got := ParseServices("Wi-Fi\r\n"); !reflect.DeepEqual(got, []string{"Wi-Fi"}) {
		t.Fatalf("no header: got %q", got)
	}
}

func TestParseAutoProxy(t *testing.T) {
	cases := []struct {
		in   string
		want AutoProxy
	}{
		{"URL: (null)\nEnabled: No\n", AutoProxy{}},
		{"URL: http://corp/proxy.pac\nEnabled: Yes\n", AutoProxy{URL: "http://corp/proxy.pac", Enabled: true}},
		{"URL: http://x/y.pac\nEnabled: No", AutoProxy{URL: "http://x/y.pac"}},
	}
	for _, c := range cases {
		got, err := ParseAutoProxy(c.in)
		if err != nil || got != c.want {
			t.Errorf("ParseAutoProxy(%q) = %+v, %v; want %+v", c.in, got, err, c.want)
		}
	}
	if _, err := ParseAutoProxy("** Error: unknown service\n"); err == nil {
		t.Error("garbage accepted")
	}
}

func TestPACArgs(t *testing.T) {
	if got := SetPACArgs("Wi-Fi", "http://u"); !reflect.DeepEqual(got, []string{"-setautoproxyurl", "Wi-Fi", "http://u"}) {
		t.Errorf("SetPACArgs = %q", got)
	}
	if got := RestorePACArgs("Wi-Fi", AutoProxy{}); !reflect.DeepEqual(got, [][]string{{"-setautoproxystate", "Wi-Fi", "off"}}) {
		t.Errorf("restore none = %q", got)
	}
	want := [][]string{{"-setautoproxyurl", "Wi-Fi", "http://p"}, {"-setautoproxystate", "Wi-Fi", "on"}}
	if got := RestorePACArgs("Wi-Fi", AutoProxy{URL: "http://p", Enabled: true}); !reflect.DeepEqual(got, want) {
		t.Errorf("restore url = %q", got)
	}
}

func TestShouldApply(t *testing.T) {
	cases := []struct {
		flag      bool
		env       string
		serverDir bool
		want      bool
	}{
		{false, "", false, true},
		{true, "", false, false},
		{false, "1", false, false},
		{false, "0", false, false},
		{false, "", true, false},
		{true, "1", true, false},
	}
	for _, c := range cases {
		if got := ShouldApply(c.flag, c.env, c.serverDir); got != c.want {
			t.Errorf("ShouldApply(%v, %q, %v) = %v, want %v", c.flag, c.env, c.serverDir, got, c.want)
		}
	}
}

func TestRealConstructorsRefuseUnderTest(t *testing.T) {
	if r, err := NewRealRunner(); err == nil || r != nil {
		t.Fatal("NewRealRunner works under go test")
	}
	if _, err := RealPaths(""); err == nil {
		t.Fatal("RealPaths works under go test")
	}
}

// fakeRunner records every command and never executes anything.
type fakeRunner struct {
	t        *testing.T
	calls    [][]string
	scripts  []string
	services string
	proxies  map[string]string
	env      map[string]string
	adminErr error
}

func (f *fakeRunner) Run(name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	switch name {
	case networksetupBin:
		if len(args) == 1 && args[0] == "-listallnetworkservices" {
			return []byte(f.services), nil
		}
		if len(args) == 2 && args[0] == "-getautoproxyurl" {
			out, ok := f.proxies[args[1]]
			if !ok {
				f.t.Errorf("unknown service %q", args[1])
			}
			return []byte(out), nil
		}
	case osascriptBin:
		if len(args) == 2 && args[0] == "-e" {
			const pre = `do shell script "/bin/sh " & quoted form of "`
			const post = `" with administrator privileges`
			cmd := args[1]
			if !strings.HasPrefix(cmd, pre) || !strings.HasSuffix(cmd, post) {
				f.t.Fatalf("bad osascript command %q", cmd)
			}
			lit := cmd[len(pre) : len(cmd)-len(post)]
			path := strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(lit)
			data, err := os.ReadFile(path)
			if err != nil {
				f.t.Fatalf("script not readable at run time: %v", err)
			}
			f.scripts = append(f.scripts, string(data))
			return nil, f.adminErr
		}
	case launchctlBin:
		if f.env == nil {
			f.env = make(map[string]string)
		}
		if len(args) == 2 && args[0] == "getenv" {
			if v, ok := f.env[args[1]]; ok && v != "" {
				return []byte(v + "\n"), nil
			}
			return nil, nil
		}
		if len(args) == 3 && args[0] == "setenv" {
			f.env[args[1]] = args[2]
			return nil, nil
		}
		if len(args) == 2 && args[0] == "unsetenv" {
			delete(f.env, args[1])
			return nil, nil
		}
	}
	f.t.Errorf("unexpected command %s %q", name, args)
	return nil, errors.New("unexpected command")
}

const original = `{"model": "opus", "env": {"FOO": "bar"}}`

func testPaths(t *testing.T) (Paths, string) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	state := filepath.Join(home, "Library", "Application Support", "ClaudeTunnel")
	p := Paths{
		Settings:       filepath.Join(home, ".claude", "settings.json"),
		ZshEnv:         filepath.Join(home, ".zshenv"),
		StateDir:       state,
		BackupDir:      filepath.Join(state, "backup"),
		Installed:      filepath.Join(state, "installed.json"),
		AgentPlist:     filepath.Join(home, "Library", "LaunchAgents", "local.claude-tunnel.client.plist"),
		Exe:            filepath.Join(tmp, "Claude Tunnel.app", "Contents", "MacOS", "claude-tunnel"),
		ServerStateDir: filepath.Join(home, "Library", "Application Support", "ClaudeTunnelServer"),
		AnchorFile:     filepath.Join(tmp, "Library", "Application Support", "ClaudeTunnel", "pf.anchor"),
		DaemonPlist:    filepath.Join(tmp, "Library", "LaunchDaemons", "local.claude-tunnel.pf.plist"),
	}
	if err := os.MkdirAll(filepath.Dir(p.Settings), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.Settings, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	return p, tmp
}

func newFake(t *testing.T) *fakeRunner {
	return &fakeRunner{
		t:        t,
		services: "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\nUSB 10/100 LAN\n*Thunderbolt Bridge\nBob's \"Net\"\n",
		proxies: map[string]string{
			"Wi-Fi":          "URL: (null)\nEnabled: No\n",
			"USB 10/100 LAN": "URL: http://corp/proxy.pac\nEnabled: Yes\n",
			`Bob's "Net"`:    "URL: http://old/x.pac\nEnabled: No\n",
		},
		env: make(map[string]string),
	}
}

// assertLibraryOnlyInTemp fails if any "/Library" in s is outside tmp.
func assertLibraryOnlyInTemp(t *testing.T, tmp, s string) {
	t.Helper()
	s = strings.ReplaceAll(s, tmp, "<TMP>")
	for i := 0; ; {
		j := strings.Index(s[i:], "/Library")
		if j < 0 {
			return
		}
		at := i + j
		if !strings.HasSuffix(s[:at], "<TMP>") && !strings.HasSuffix(s[:at], "<TMP>/home") {
			t.Fatalf("/Library path outside the temp dir: %q", s[max(0, at-40):min(len(s), at+60)])
		}
		i = at + 1
	}
}

func semantic(t *testing.T, data []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestApplyAndUndo(t *testing.T) {
	p, tmp := testPaths(t)
	f := newFake(t)
	if err := Apply(f, p); err != nil {
		t.Fatal(err)
	}
	services := []string{"Wi-Fi", "USB 10/100 LAN", `Bob's "Net"`}
	wantCalls := [][]string{
		{networksetupBin, "-listallnetworkservices"},
		{networksetupBin, "-getautoproxyurl", "Wi-Fi"},
		{networksetupBin, "-getautoproxyurl", "USB 10/100 LAN"},
		{networksetupBin, "-getautoproxyurl", `Bob's "Net"`},
		{osascriptBin, "-e", adminCommand(filepath.Join(p.StateDir, installName))},
	}
	if !reflect.DeepEqual(f.calls, wantCalls) {
		t.Fatalf("Apply calls:\n%q\nwant:\n%q", f.calls, wantCalls)
	}
	if len(f.scripts) != 1 || f.scripts[0] != InstallScript(services, p) {
		t.Fatalf("install script:\n%v", f.scripts)
	}
	all := strings.Join(f.scripts, "\n")
	for _, c := range f.calls {
		all += "\n" + strings.Join(c, " ")
	}
	assertLibraryOnlyInTemp(t, tmp, all)

	// Effects of Apply.
	data, err := os.ReadFile(p.Settings)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"HTTPS_PROXY": "http://127.0.0.1:17890"`) {
		t.Fatalf("settings.json: %s", data)
	}
	agent, err := os.ReadFile(p.AgentPlist)
	if err != nil || string(agent) != AgentPlist("local.claude-tunnel.client", p.Exe, nil) {
		t.Fatalf("agent plist: %v\n%s", err, agent)
	}
	if !IsInstalled(p) {
		t.Fatal("installed.json missing")
	}
	backup, err := loadBackup(p)
	if err != nil || !reflect.DeepEqual(backup, goldenBackup) {
		t.Fatalf("backup %+v, %v", backup, err)
	}
	if _, err := os.Stat(filepath.Join(p.StateDir, installName)); !os.IsNotExist(err) {
		t.Fatal("install script left on disk")
	}

	// A second Apply is a no-op.
	n := len(f.calls)
	if err := Apply(f, p); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != n {
		t.Fatalf("second Apply ran %q", f.calls[n:])
	}

	// Undo.
	if err := Undo(f, p); err != nil {
		t.Fatal(err)
	}
	undoCalls := f.calls[n:]
	wantUndo := [][]string{{osascriptBin, "-e", adminCommand(filepath.Join(p.StateDir, uninstallName))}}
	if !reflect.DeepEqual(undoCalls, wantUndo) {
		t.Fatalf("Undo calls %q", undoCalls)
	}
	uninstall := f.scripts[1]
	if uninstall != UninstallScript(goldenBackup, p) {
		t.Fatalf("uninstall script:\n%s", uninstall)
	}
	assertLibraryOnlyInTemp(t, tmp, uninstall+strings.Join(undoCalls[0], " "))

	// Every install action has its reverse in the uninstall script.
	install := f.scripts[0]
	for _, svc := range services {
		set := networksetupBin + " " + shLine(SetPACArgs(svc, "http://127.0.0.1:17891/proxy.pac")...)
		if !strings.Contains(install, set) {
			t.Fatalf("install does not set PAC on %q", svc)
		}
		if !strings.Contains(uninstall, networksetupBin+" "+shQuote("-setautoproxystate")+" "+shQuote(svc)+" ") {
			t.Errorf("uninstall does not restore %q", svc)
		}
	}
	pairs := map[string]string{
		"/bin/launchctl bootstrap system " + shQuote(p.DaemonPlist): "/bin/launchctl bootout " + shQuote("system/local.claude-tunnel.pf"),
		"> " + shQuote(p.AnchorFile):                                "/sbin/pfctl -a 'com.apple/claude-tunnel' -F all",
		"> " + shQuote(p.DaemonPlist):                               "/bin/rm -f " + shQuote(p.DaemonPlist) + " " + shQuote(p.AnchorFile),
	}
	for in, out := range pairs {
		if !strings.Contains(install, in) {
			t.Errorf("install lacks %q", in)
		}
		if !strings.Contains(uninstall, out) {
			t.Errorf("uninstall lacks %q", out)
		}
	}
	if strings.Contains(uninstall, "pfctl -d") || strings.Contains(uninstall, "pfctl -X") {
		t.Error("uninstall disables pf")
	}

	// Effects of Undo.
	data, err = os.ReadFile(p.Settings)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(semantic(t, data), semantic(t, []byte(original))) {
		t.Fatalf("settings.json not restored: %s", data)
	}
	for _, f := range []string{p.AgentPlist, p.Installed, filepath.Join(p.BackupDir, proxiesName), filepath.Join(p.StateDir, uninstallName)} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("%s left after Undo", f)
		}
	}

	// A second Undo is a no-op.
	n = len(f.calls)
	if err := Undo(f, p); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != n {
		t.Fatalf("second Undo ran %q", f.calls[n:])
	}
}

func TestApplyRefusesOnServerMachine(t *testing.T) {
	p, _ := testPaths(t)
	if err := os.MkdirAll(p.ServerStateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	f := newFake(t)
	if err := Apply(f, p); !errors.Is(err, ErrServerMachine) {
		t.Fatalf("Apply err = %v, want ErrServerMachine", err)
	}
	if err := Undo(f, p); !errors.Is(err, ErrServerMachine) {
		t.Fatalf("Undo err = %v, want ErrServerMachine", err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("commands ran: %q", f.calls)
	}
	data, _ := os.ReadFile(p.Settings)
	if string(data) != original {
		t.Fatal("settings.json changed on the server machine")
	}
	if _, err := os.Stat(p.StateDir); !os.IsNotExist(err) {
		t.Fatal("state dir written on the server machine")
	}
}

func TestApplyCancelledAdminPromptKeepsBackup(t *testing.T) {
	p, _ := testPaths(t)
	f := newFake(t)
	f.adminErr = errors.New("User canceled. (-128)")
	if err := Apply(f, p); err == nil {
		t.Fatal("Apply succeeded with a failed admin prompt")
	}
	if IsInstalled(p) {
		t.Fatal("installed.json written after a failed admin prompt")
	}
	// The retry reuses the saved proxy state and does not query again.
	f.adminErr = nil
	n := len(f.calls)
	if err := Apply(f, p); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls[n:] {
		if len(c) > 1 && c[1] == "-getautoproxyurl" {
			t.Fatalf("saved service queried again: %q", c)
		}
	}
	backup, err := loadBackup(p)
	if err != nil || !reflect.DeepEqual(backup, goldenBackup) {
		t.Fatalf("backup changed: %+v, %v", backup, err)
	}
}

func TestBackupSkipsOurOwnPAC(t *testing.T) {
	p, _ := testPaths(t)
	f := newFake(t)
	f.proxies["Wi-Fi"] = "URL: http://127.0.0.1:17891/proxy.pac\nEnabled: Yes\n"
	if err := Apply(f, p); err != nil {
		t.Fatal(err)
	}
	backup, _ := loadBackup(p)
	if backup[0].Service != "Wi-Fi" || backup[0].AutoProxy != (AutoProxy{}) {
		t.Fatalf("own PAC saved as previous: %+v", backup[0])
	}
}

func TestPathsMustBeAbsolute(t *testing.T) {
	p, _ := testPaths(t)
	p.AnchorFile = "relative/pf.anchor"
	f := newFake(t)
	if err := Apply(f, p); err == nil {
		t.Fatal("relative path accepted")
	}
	if len(f.calls) != 0 {
		t.Fatalf("commands ran: %q", f.calls)
	}

	p2, _ := testPaths(t)
	p2.CodexConfig = "relative/config.toml"
	if err := Undo(f, p2); err == nil {
		t.Fatal("relative CodexConfig accepted")
	}
	p3, _ := testPaths(t)
	p3.GeminiEnv = "relative/.env"
	if err := Undo(f, p3); err == nil {
		t.Fatal("relative GeminiEnv accepted")
	}
	p4, _ := testPaths(t)
	p4.AntigravitySettings = "relative/settings.json"
	if err := Undo(f, p4); err == nil {
		t.Fatal("relative AntigravitySettings accepted")
	}
	p5, _ := testPaths(t)
	p5.ZshEnv = "relative/.zshenv"
	if err := Undo(f, p5); err == nil {
		t.Fatal("relative ZshEnv accepted")
	}
}

type fakeEnvEntry struct {
	val     string
	valType uint32
}

type fakeEnvStore struct {
	vars       map[string]fakeEnvEntry
	sets       int
	dels       int
	broadcasts int
}

func newFakeEnvStore() *fakeEnvStore {
	return &fakeEnvStore{vars: make(map[string]fakeEnvEntry)}
}

func (s *fakeEnvStore) get(name string) (string, uint32, bool, error) {
	e, ok := s.vars[name]
	return e.val, e.valType, ok, nil
}

func (s *fakeEnvStore) set(name, val string, valType uint32) error {
	s.sets++
	s.vars[name] = fakeEnvEntry{val: val, valType: valType}
	return nil
}

func (s *fakeEnvStore) del(name string) error {
	s.dels++
	delete(s.vars, name)
	return nil
}

func (s *fakeEnvStore) broadcast() {
	s.broadcasts++
}

func TestEnvProxyMergeNoProxy(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"", "localhost,127.0.0.1,::1,.local"},
		{"10.0.0.0/8, localhost , 127.0.0.1", "10.0.0.0/8,localhost,127.0.0.1,::1,.local"},
		{"LOCALHOST,.local,::1,127.0.0.1", "LOCALHOST,.local,::1,127.0.0.1"},
		{", 192.168.0.0/16 , ,", "192.168.0.0/16,localhost,127.0.0.1,::1,.local"},
	}
	for _, tc := range cases {
		if got := mergeNoProxy(tc.in); got != tc.want {
			t.Errorf("mergeNoProxy(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestEnvProxyWithFakeStore(t *testing.T) {
	backup := t.TempDir()
	st := newFakeEnvStore()

	// Fresh HKCU\Environment: sets HTTPS_PROXY & NO_PROXY, idempotent repeat, then deletes on restore.
	if err := applyEnvProxyWith(st, "http://127.0.0.1:17890", backup); err != nil {
		t.Fatal(err)
	}
	if st.vars[envHTTPSProxy].val != "http://127.0.0.1:17890" || st.vars[envNoProxy].val != "localhost,127.0.0.1,::1,.local" {
		t.Fatalf("after apply: %+v", st.vars)
	}
	if st.broadcasts != 1 {
		t.Fatalf("broadcasts = %d, want 1", st.broadcasts)
	}
	setsBefore, bcBefore := st.sets, st.broadcasts
	if err := applyEnvProxyWith(st, "http://127.0.0.1:17890", backup); err != nil {
		t.Fatal(err)
	}
	if st.sets != setsBefore || st.broadcasts != bcBefore {
		t.Fatalf("second apply not idempotent: sets %d->%d, bc %d->%d", setsBefore, st.sets, bcBefore, st.broadcasts)
	}
	if err := restoreEnvProxyWith(st, backup); err != nil {
		t.Fatal(err)
	}
	if len(st.vars) != 0 || st.broadcasts != 2 {
		t.Fatalf("after restore: vars=%+v bc=%d", st.vars, st.broadcasts)
	}
	if _, err := os.Stat(filepath.Join(backup, envProxyBackupName)); !os.IsNotExist(err) {
		t.Fatalf("backup %s left after restore", envProxyBackupName)
	}

	// Pre-existing REG_EXPAND_SZ HTTPS_PROXY and custom NO_PROXY preserved across multiple applies.
	st = newFakeEnvStore()
	st.vars[envHTTPSProxy] = fakeEnvEntry{val: "http://corp.example:3128", valType: 2}
	st.vars[envNoProxy] = fakeEnvEntry{val: "10.0.0.0/8,localhost", valType: regTypeSZ}
	if err := applyEnvProxyWith(st, "http://127.0.0.1:17890", backup); err != nil {
		t.Fatal(err)
	}
	if err := applyEnvProxyWith(st, "http://127.0.0.1:17892", backup); err != nil {
		t.Fatal(err)
	}
	if st.vars[envHTTPSProxy].val != "http://127.0.0.1:17892" {
		t.Fatalf("updated proxy = %+v", st.vars[envHTTPSProxy])
	}
	if err := restoreEnvProxyWith(st, backup); err != nil {
		t.Fatal(err)
	}
	if st.vars[envHTTPSProxy] != (fakeEnvEntry{val: "http://corp.example:3128", valType: 2}) {
		t.Fatalf("restored HTTPS_PROXY = %+v", st.vars[envHTTPSProxy])
	}
	if st.vars[envNoProxy] != (fakeEnvEntry{val: "10.0.0.0/8,localhost", valType: regTypeSZ}) {
		t.Fatalf("restored NO_PROXY = %+v", st.vars[envNoProxy])
	}

	// Manual edit guard: if user changed HTTPS_PROXY, restore leaves HTTPS_PROXY alone while reverting NO_PROXY.
	st = newFakeEnvStore()
	if err := applyEnvProxyWith(st, "http://127.0.0.1:17890", backup); err != nil {
		t.Fatal(err)
	}
	st.vars[envHTTPSProxy] = fakeEnvEntry{val: "http://manual:9999", valType: regTypeSZ}
	if err := restoreEnvProxyWith(st, backup); err != nil {
		t.Fatal(err)
	}
	if st.vars[envHTTPSProxy].val != "http://manual:9999" {
		t.Fatalf("restore clobbered manual HTTPS_PROXY: %+v", st.vars[envHTTPSProxy])
	}
	if _, ok := st.vars[envNoProxy]; ok {
		t.Fatalf("NO_PROXY should have been removed: %+v", st.vars)
	}
}

func TestUndoRestoresAntigravity(t *testing.T) {
	p, tmp := testPaths(t)
	home := filepath.Join(tmp, "home")
	p.AntigravitySettings = filepath.Join(home, "Library", "Application Support", "Antigravity", "User", "settings.json")
	_ = os.MkdirAll(filepath.Dir(p.AntigravitySettings), 0o700)
	const agOrig = "{\n  \"editor.fontSize\": 14\n}\n"
	if err := os.WriteFile(p.AntigravitySettings, []byte(agOrig), 0o600); err != nil {
		t.Fatal(err)
	}

	f := newFake(t)
	if err := Apply(f, p); err != nil {
		t.Fatal(err)
	}
	if err := appcfg.ApplyAntigravity(p.AntigravitySettings, config.ClientProxyURL, p.BackupDir); err != nil {
		t.Fatal(err)
	}
	if err := ApplyEnvProxy(f, p, config.ClientProxyURL); err != nil {
		t.Fatal(err)
	}
	if err := Undo(f, p); err != nil {
		t.Fatalf("Undo: %v", err)
	}
	if _, err := os.Stat(p.ZshEnv); !os.IsNotExist(err) {
		t.Fatalf("ZshEnv left after Undo: %v", err)
	}
	if len(f.env) != 0 {
		t.Fatalf("launchctl env left after Undo: %+v", f.env)
	}
	gotAG, _ := os.ReadFile(p.AntigravitySettings)
	var obj map[string]any
	if err := json.Unmarshal(gotAG, &obj); err != nil {
		t.Fatalf("invalid restored settings.json: %v (%q)", err, gotAG)
	}
	if _, hasProxy := obj["http.proxy"]; hasProxy || obj["editor.fontSize"] != float64(14) {
		t.Fatalf("Antigravity settings not restored: %#v", obj)
	}
}

func TestUndoRestoresCodexAndGemini(t *testing.T) {
	p, tmp := testPaths(t)
	home := filepath.Join(tmp, "home")
	p.CodexConfig = filepath.Join(home, ".codex", "config.toml")
	p.GeminiEnv = filepath.Join(home, ".gemini", ".env")
	_ = os.MkdirAll(filepath.Dir(p.CodexConfig), 0o700)
	_ = os.MkdirAll(filepath.Dir(p.GeminiEnv), 0o700)
	const codexOrig = "model = \"o3\"\n"
	const geminiOrig = "GEMINI_API_KEY=abc\n"
	if err := os.WriteFile(p.CodexConfig, []byte(codexOrig), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.GeminiEnv, []byte(geminiOrig), 0o600); err != nil {
		t.Fatal(err)
	}

	f := newFake(t)
	if err := Apply(f, p); err != nil {
		t.Fatal(err)
	}
	if err := appcfg.ApplyCodex(p.CodexConfig, p.BackupDir); err != nil {
		t.Fatal(err)
	}
	if err := appcfg.ApplyGemini(p.GeminiEnv, "http://127.0.0.1:17890", p.BackupDir); err != nil {
		t.Fatal(err)
	}

	if err := Undo(f, p); err != nil {
		t.Fatalf("Undo: %v", err)
	}
	gotCodex, _ := os.ReadFile(p.CodexConfig)
	if string(gotCodex) != codexOrig {
		t.Fatalf("CodexConfig not restored: %q", gotCodex)
	}
	gotGemini, _ := os.ReadFile(p.GeminiEnv)
	if string(gotGemini) != geminiOrig {
		t.Fatalf("GeminiEnv not restored: %q", gotGemini)
	}
}

const goldenServerAgent = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>local.claude-tunnel.server</string>
	<key>ProgramArguments</key>
	<array>
		<string>/Volumes/Disk/TernaraTunnel Server.app/Contents/MacOS/claude-tunnel-server</string>
	</array>
	<key>KeepAlive</key>
	<dict>
		<key>PathState</key>
		<dict>
			<key>/Volumes/Disk/TernaraTunnel Server.app/Contents/MacOS/claude-tunnel-server</key>
			<true/>
		</dict>
	</dict>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
`

func TestGoldenServerAgent(t *testing.T) {
	exe := "/Volumes/Disk/TernaraTunnel Server.app/Contents/MacOS/claude-tunnel-server"
	got := KeepAliveAgentPlist("local.claude-tunnel.server", exe)
	diff(t, "server agent plist", got, goldenServerAgent)
	if strings.Contains(got, "/bin/sh") || strings.Contains(got, "SuccessfulExit") {
		t.Fatal("server agent must exec the binary directly and keep alive by PathState")
	}
	if strings.Contains(goldenDaemon, "LimitLoadToSessionType") || strings.Contains(goldenDaemon, "ProcessType") {
		t.Fatal("daemon plist must not include agent session keys")
	}
}

func TestWindowsHelpers(t *testing.T) {
	if got, want := formatWindowsRunValue(`C:\TernaraTunnel\TernaraTunnel.exe`), `"C:\TernaraTunnel\TernaraTunnel.exe"`; got != want {
		t.Fatalf("formatWindowsRunValue = %q, want %q", got, want)
	}
	if strings.Contains(formatWindowsRunValue(`C:\TernaraTunnel\TernaraTunnel.exe`), `\\`) {
		t.Fatal("formatWindowsRunValue must not escape backslashes")
	}
	if got := formatWindowsRunValue(`C:\Bad"Path\app.exe`); got != `"C:\BadPath\app.exe"` {
		t.Fatalf("formatWindowsRunValue strip quotes = %q", got)
	}

	inst := windowsInstallFirewallCmd()
	if strings.Contains(inst, "if errorlevel") {
		t.Fatalf("install cmd must not use if errorlevel with & precedence trap: %s", inst)
	}
	if !strings.HasPrefix(inst, "/c netsh ") {
		t.Fatalf("install cmd unexpected prefix: %s", inst)
	}
	for _, want := range []string{
		`delete rule name="Claude Tunnel Block Direct IPv4"`,
		`delete rule name="Claude Tunnel Block Direct IPv6"`,
		`add rule name="Claude Tunnel Block Direct IPv4" dir=out action=block remoteip=` + config.BlockedV4 + ` profile=any enable=yes && netsh advfirewall firewall add rule name="Claude Tunnel Block Direct IPv6" dir=out action=block remoteip=` + config.BlockedV6 + ` profile=any enable=yes`,
	} {
		if !strings.Contains(inst, want) {
			t.Fatalf("install cmd missing %q in:\n%s", want, inst)
		}
	}

	uninst := windowsUninstallFirewallCmd()
	if !strings.HasPrefix(uninst, "/c netsh ") ||
		!strings.Contains(uninst, `delete rule name="Claude Tunnel Block Direct IPv4"`) ||
		!strings.Contains(uninst, `delete rule name="Claude Tunnel Block Direct IPv6"`) ||
		!strings.Contains(uninst, "exit /b 0") {
		t.Fatalf("uninstall cmd unexpected: %s", uninst)
	}
}

func TestSyncAutostart(t *testing.T) {
	p, tmp := testPaths(t)

	// Not installed yet -> no-op without writing AgentPlist.
	if err := SyncAutostart(p); err != nil {
		t.Fatalf("SyncAutostart uninstalled: %v", err)
	}
	if _, err := os.Stat(p.AgentPlist); !os.IsNotExist(err) {
		t.Fatalf("AgentPlist created while uninstalled")
	}

	// Installed with old exe in plist -> updated to new p.Exe without Runner.
	oldExe := filepath.Join(tmp, "Claude Tunnel.app", "Contents", "MacOS", "claude-tunnel")
	if err := os.MkdirAll(filepath.Dir(p.Installed), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.Installed, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(p.AgentPlist), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.AgentPlist, []byte(AgentPlist(config.ClientAgentLabel, oldExe, nil)), 0o644); err != nil {
		t.Fatal(err)
	}
	p.Exe = filepath.Join(tmp, "TernaraTunnel.app", "Contents", "MacOS", "claude-tunnel")
	if err := SyncAutostart(p); err != nil {
		t.Fatalf("SyncAutostart installed: %v", err)
	}
	got, err := os.ReadFile(p.AgentPlist)
	if err != nil {
		t.Fatal(err)
	}
	want := AgentPlist(config.ClientAgentLabel, p.Exe, nil)
	if string(got) != want {
		t.Fatalf("AgentPlist after SyncAutostart:\n%s\nwant:\n%s", got, want)
	}

	// Idempotent second call does not rewrite plist.
	oldTime := time.Now().Add(-2 * time.Second).Truncate(time.Second)
	if err := os.Chtimes(p.AgentPlist, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := SyncAutostart(p); err != nil {
		t.Fatalf("second SyncAutostart: %v", err)
	}
	fi, err := os.Stat(p.AgentPlist)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.ModTime().Equal(oldTime) {
		t.Fatalf("second SyncAutostart rewrote AgentPlist")
	}

	// Server machine refused.
	if err := os.MkdirAll(p.ServerStateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SyncAutostart(p); !errors.Is(err, ErrServerMachine) {
		t.Fatalf("SyncAutostart on server = %v, want ErrServerMachine", err)
	}
}

func TestReapplyPreservesBackup(t *testing.T) {
	p, tmp := testPaths(t)
	f := newFake(t)
	if err := Apply(f, p); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	proxiesPath := filepath.Join(p.BackupDir, proxiesName)
	origBackupBytes, err := os.ReadFile(proxiesPath)
	if err != nil {
		t.Fatal(err)
	}
	origBackup, err := loadBackup(p)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate upgraded client path and networksetup already returning our PAC URL.
	p.Exe = filepath.Join(tmp, "TernaraTunnel.app", "Contents", "MacOS", "claude-tunnel")
	f.proxies["Wi-Fi"] = "URL: " + config.PACURL + "\nEnabled: Yes\n"
	callsBefore := len(f.calls)

	if err := Reapply(f, p); err != nil {
		t.Fatalf("Reapply: %v", err)
	}
	// Reapply must have re-run root install script via osascript.
	ranInstall := false
	for _, c := range f.calls[callsBefore:] {
		if len(c) > 0 && c[0] == osascriptBin {
			ranInstall = true
			break
		}
	}
	if !ranInstall {
		t.Fatalf("Reapply did not run root install script: %q", f.calls[callsBefore:])
	}

	// backup/proxies.json must remain byte-for-byte intact and equal golden backup.
	afterBackupBytes, err := os.ReadFile(proxiesPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterBackupBytes) != string(origBackupBytes) {
		t.Fatalf("Reapply clobbered backup/proxies.json:\ngot:\n%s\nwant:\n%s", afterBackupBytes, origBackupBytes)
	}
	afterBackup, err := loadBackup(p)
	if err != nil || !reflect.DeepEqual(afterBackup, origBackup) {
		t.Fatalf("loadBackup after Reapply = %+v (%v), want %+v", afterBackup, err, origBackup)
	}
	agent, err := os.ReadFile(p.AgentPlist)
	if err != nil || string(agent) != AgentPlist(config.ClientAgentLabel, p.Exe, nil) {
		t.Fatalf("Reapply did not update AgentPlist: %v\n%s", err, agent)
	}
}

func TestDarwinEnvProxy(t *testing.T) {
	// 1. Fresh missing .zshenv -> creates 0600 file, sets launchctl, idempotent repeat, clean restore.
	p, _ := testPaths(t)
	f := newFake(t)
	if err := applyDarwinEnvProxy(f, p, config.ClientProxyURL); err != nil {
		t.Fatalf("fresh applyDarwinEnvProxy: %v", err)
	}
	fi, err := os.Stat(p.ZshEnv)
	if err != nil {
		t.Fatalf("stat .zshenv: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf(".zshenv perm = %v, want 0600", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(p.ZshEnv)
	if err != nil {
		t.Fatal(err)
	}
	wantFresh := zshenvFenceBegin + "\n" +
		`export HTTPS_PROXY="http://127.0.0.1:17890"` + "\n" +
		`export NO_PROXY="localhost,127.0.0.1,::1,.local"` + "\n" +
		zshenvFenceEnd + "\n"
	if string(raw) != wantFresh {
		t.Fatalf("fresh .zshenv:\ngot:\n%q\nwant:\n%q", string(raw), wantFresh)
	}
	if f.env[envHTTPSProxy] != config.ClientProxyURL || f.env[envNoProxy] != "localhost,127.0.0.1,::1,.local" {
		t.Fatalf("launchctl env after apply: %+v", f.env)
	}
	if _, err := os.Stat(filepath.Join(p.BackupDir, darwinZshEnvOrigName)); !os.IsNotExist(err) {
		t.Fatal("zshenv.orig created when .zshenv did not exist")
	}

	// Idempotent second call: no setenv and no file rewrite.
	oldTime := time.Now().Add(-2 * time.Second).Truncate(time.Second)
	if err := os.Chtimes(p.ZshEnv, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	callsBefore := len(f.calls)
	if err := applyDarwinEnvProxy(f, p, config.ClientProxyURL); err != nil {
		t.Fatalf("idempotent applyDarwinEnvProxy: %v", err)
	}
	for _, c := range f.calls[callsBefore:] {
		if len(c) > 1 && c[1] == "setenv" {
			t.Fatalf("idempotent apply ran setenv: %q", c)
		}
	}
	if fi2, err := os.Stat(p.ZshEnv); err != nil || !fi2.ModTime().Equal(oldTime) {
		t.Fatalf("idempotent apply rewrote .zshenv")
	}

	// Restore removes newly created .zshenv, unsets launchctl vars, removes backup.
	if err := restoreDarwinEnvProxy(f, p); err != nil {
		t.Fatalf("restoreDarwinEnvProxy: %v", err)
	}
	if _, err := os.Stat(p.ZshEnv); !os.IsNotExist(err) {
		t.Fatalf(".zshenv still exists after restore: %v", err)
	}
	if len(f.env) != 0 {
		t.Fatalf("launchctl env not cleared: %+v", f.env)
	}
	if _, err := os.Stat(filepath.Join(p.BackupDir, darwinEnvProxyBackupName)); !os.IsNotExist(err) {
		t.Fatal("darwin_env_proxy.json left after restore")
	}

	// 2. Existing .zshenv via symlink with user lines, literal & $-expansion NO_PROXY, and 0640 mode.
	p2, tmp2 := testPaths(t)
	f2 := newFake(t)
	realZsh := filepath.Join(tmp2, "dotfiles", "zshenv")
	if err := os.MkdirAll(filepath.Dir(realZsh), 0o700); err != nil {
		t.Fatal(err)
	}
	const userZsh = "export PATH=\"/opt/homebrew/bin:$PATH\"\nexport NO_PROXY=\"10.0.0.0/8,corp.local\"\nexport NO_PROXY=\"$NO_PROXY,ignored.local\"\n"
	if err := os.WriteFile(realZsh, []byte(userZsh), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(p2.ZshEnv), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realZsh, p2.ZshEnv); err != nil {
		t.Fatal(err)
	}
	if err := applyDarwinEnvProxy(f2, p2, config.ClientProxyURL); err != nil {
		t.Fatalf("symlink applyDarwinEnvProxy: %v", err)
	}
	lfi, err := os.Lstat(p2.ZshEnv)
	if err != nil || lfi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf(".zshenv symlink was replaced instead of preserved: %v", err)
	}
	tfi, err := os.Stat(realZsh)
	if err != nil || tfi.Mode().Perm() != 0o640 {
		t.Fatalf("target perm = %v, want 0640", tfi.Mode().Perm())
	}
	gotTarget, _ := os.ReadFile(realZsh)
	wantTarget := userZsh + "\n" +
		zshenvFenceBegin + "\n" +
		`export HTTPS_PROXY="http://127.0.0.1:17890"` + "\n" +
		`export NO_PROXY="10.0.0.0/8,corp.local,localhost,127.0.0.1,::1,.local"` + "\n" +
		zshenvFenceEnd + "\n"
	if string(gotTarget) != wantTarget {
		t.Fatalf("symlink target:\ngot:\n%q\nwant:\n%q", string(gotTarget), wantTarget)
	}
	if origBak, err := os.ReadFile(filepath.Join(p2.BackupDir, darwinZshEnvOrigName)); err != nil || string(origBak) != userZsh {
		t.Fatalf("zshenv.orig = %q, err=%v", origBak, err)
	}
	if err := restoreDarwinEnvProxy(f2, p2); err != nil {
		t.Fatalf("symlink restoreDarwinEnvProxy: %v", err)
	}
	restoredTarget, _ := os.ReadFile(realZsh)
	if string(restoredTarget) != userZsh {
		t.Fatalf("restored target = %q, want %q", string(restoredTarget), userZsh)
	}
	if tfi2, err := os.Stat(realZsh); err != nil || tfi2.Mode().Perm() != 0o640 {
		t.Fatalf("restored perm = %v, want 0640", tfi2.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(p2.BackupDir, darwinZshEnvOrigName)); !os.IsNotExist(err) {
		t.Fatal("zshenv.orig left after restore")
	}

	// 3. Reboot recovery: pre-existing launchctl env preserved in backup across simulated reboot.
	p3, _ := testPaths(t)
	f3 := newFake(t)
	f3.env[envHTTPSProxy] = "http://corp:3128"
	f3.env[envNoProxy] = "10.0.0.0/8"
	if err := os.MkdirAll(filepath.Dir(p3.ZshEnv), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p3.ZshEnv, []byte("# user comment\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := applyDarwinEnvProxy(f3, p3, config.ClientProxyURL); err != nil {
		t.Fatalf("reboot test first apply: %v", err)
	}
	// Simulate reboot: launchctl session env wiped while disk files + backup remain.
	f3.env = make(map[string]string)
	if err := applyDarwinEnvProxy(f3, p3, config.ClientProxyURL); err != nil {
		t.Fatalf("reboot recovery apply: %v", err)
	}
	if f3.env[envHTTPSProxy] != config.ClientProxyURL || f3.env[envNoProxy] != "10.0.0.0/8,localhost,127.0.0.1,::1,.local" {
		t.Fatalf("after reboot recovery env = %+v", f3.env)
	}
	if err := restoreDarwinEnvProxy(f3, p3); err != nil {
		t.Fatalf("restore after reboot recovery: %v", err)
	}
	if f3.env[envHTTPSProxy] != "http://corp:3128" || f3.env[envNoProxy] != "10.0.0.0/8" {
		t.Fatalf("original launchctl env not restored after reboot recovery: %+v", f3.env)
	}
	gotUser, _ := os.ReadFile(p3.ZshEnv)
	if string(gotUser) != "# user comment\n" {
		t.Fatalf(".zshenv after restore = %q", string(gotUser))
	}

	// 4. Manual launchctl edit guard: edited HTTPS_PROXY is preserved while NO_PROXY is reverted.
	p4, _ := testPaths(t)
	f4 := newFake(t)
	if err := applyDarwinEnvProxy(f4, p4, config.ClientProxyURL); err != nil {
		t.Fatal(err)
	}
	f4.env[envHTTPSProxy] = "http://manual:9999"
	if err := restoreDarwinEnvProxy(f4, p4); err != nil {
		t.Fatal(err)
	}
	if f4.env[envHTTPSProxy] != "http://manual:9999" {
		t.Fatalf("restore clobbered manual HTTPS_PROXY: %+v", f4.env)
	}
	if _, ok := f4.env[envNoProxy]; ok {
		t.Fatalf("NO_PROXY should have been unset: %+v", f4.env)
	}

	// 5. Server machine guard refuses before any file I/O or command.
	p5, _ := testPaths(t)
	if err := os.MkdirAll(p5.ServerStateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	f5 := newFake(t)
	if err := applyDarwinEnvProxy(f5, p5, config.ClientProxyURL); !errors.Is(err, ErrServerMachine) {
		t.Fatalf("apply on server = %v, want ErrServerMachine", err)
	}
	if err := restoreDarwinEnvProxy(f5, p5); !errors.Is(err, ErrServerMachine) {
		t.Fatalf("restore on server = %v, want ErrServerMachine", err)
	}
	if len(f5.calls) != 0 {
		t.Fatalf("server guard ran commands: %q", f5.calls)
	}

	// 6. Under-test guard refuses real home ~/.zshenv and real backup dir.
	if realHome, err := os.UserHomeDir(); err == nil && realHome != "" {
		f6 := newFake(t)
		pRealZsh, _ := testPaths(t)
		pRealZsh.ZshEnv = filepath.Join(realHome, ".zshenv")
		if err := applyDarwinEnvProxy(f6, pRealZsh, config.ClientProxyURL); !errors.Is(err, errUnderTest) {
			t.Fatalf("apply on real ~/.zshenv = %v, want errUnderTest", err)
		}
		if err := restoreDarwinEnvProxy(f6, pRealZsh); !errors.Is(err, errUnderTest) {
			t.Fatalf("restore on real ~/.zshenv = %v, want errUnderTest", err)
		}

		pRealBak, _ := testPaths(t)
		pRealBak.BackupDir = filepath.Join(config.ClientStateDir(realHome), "backup")
		if err := applyDarwinEnvProxy(f6, pRealBak, config.ClientProxyURL); !errors.Is(err, errUnderTest) {
			t.Fatalf("apply on real BackupDir = %v, want errUnderTest", err)
		}
		if len(f6.calls) != 0 {
			t.Fatalf("real-home guard ran commands: %q", f6.calls)
		}
	}
}
