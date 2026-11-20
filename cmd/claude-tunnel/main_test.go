package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"claude-tunnel/internal/config"
	"claude-tunnel/internal/report"
	"claude-tunnel/internal/rules"
	"claude-tunnel/internal/status"
	"claude-tunnel/internal/tsn"
)

func TestModeFromExe(t *testing.T) {
	cases := map[string]string{
		"/Applications/Claude Tunnel Server.app/Contents/MacOS/claude-tunnel-server": "server",
		"/Applications/Claude Tunnel.app/Contents/MacOS/claude-tunnel":               "client",
		"/x/build/claude-tunnel":       "client",
		"claude-tunnel-server":         "server",
		"/x/claude-tunnel-server-copy": "client",
	}
	for exe, want := range cases {
		if got := modeFromExe(exe); got != want {
			t.Errorf("modeFromExe(%q) = %q, want %q", exe, got, want)
		}
	}
}

func TestResolveMode(t *testing.T) {
	if m, err := resolveMode("", "/a/claude-tunnel-server"); err != nil || m != "server" {
		t.Errorf("empty flag, server exe: %q %v", m, err)
	}
	if m, err := resolveMode("client", "/a/claude-tunnel-server"); err != nil || m != "client" {
		t.Errorf("flag client over server exe: %q %v", m, err)
	}
	if m, err := resolveMode("server", "/a/claude-tunnel"); err != nil || m != "server" {
		t.Errorf("flag server: %q %v", m, err)
	}
	if _, err := resolveMode("proxy", "/a/claude-tunnel"); err == nil {
		t.Error("bad mode accepted")
	}
}

func TestSystemAllowed(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "ClaudeTunnelServer")
	present := filepath.Join(dir, "present")
	if err := os.Mkdir(present, 0o700); err != nil {
		t.Fatal(err)
	}
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == config.NoSystemEnv {
				return v
			}
			return ""
		}
	}
	const appExe = "/Applications/Claude Tunnel.app/Contents/MacOS/claude-tunnel"
	const translocated = "/private/var/folders/x/T/AppTranslocation/0B1C/d/Claude Tunnel.app/Contents/MacOS/claude-tunnel"
	cases := []struct {
		name     string
		noSystem bool
		env      string
		server   string
		exe      string
		want     bool
	}{
		{"client laptop", false, "", missing, appExe, true},
		{"-no-system", true, "", missing, appExe, false},
		{"env set", false, "1", missing, appExe, false},
		{"server machine", false, "", present, appExe, false},
		{"translocated", false, "", missing, translocated, false},
		{"all", true, "1", present, translocated, false},
	}
	for _, c := range cases {
		if got := systemAllowed(c.noSystem, env(c.env), c.server, c.exe); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPickServerAddr(t *testing.T) {
	res := t.TempDir()
	if got := pickServerAddr(options{}, res); got != config.DefaultServerAddr {
		t.Errorf("default: %q", got)
	}
	if err := os.WriteFile(filepath.Join(res, "server-addr"), []byte("100.101.102.103:8443\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := pickServerAddr(options{}, res); got != "100.101.102.103:8443" {
		t.Errorf("file: %q", got)
	}
	if got := pickServerAddr(options{serverAddr: "x:1", serverAddrSet: true}, res); got != "x:1" {
		t.Errorf("flag: %q", got)
	}
}

func TestBundleHelpers(t *testing.T) {
	exe := "/Applications/Claude Tunnel.app/Contents/MacOS/claude-tunnel"
	if !inBundle(exe) || inBundle("/x/build/claude-tunnel") {
		t.Error("inBundle")
	}
	if got := resourcesDir(exe); got != "/Applications/Claude Tunnel.app/Contents/Resources" {
		t.Errorf("resourcesDir = %q", got)
	}
}

func TestIsTranslocated(t *testing.T) {
	cases := map[string]bool{
		"/private/var/folders/ab/xyz/T/AppTranslocation/1A2B-3C/d/Claude Tunnel.app/Contents/MacOS/claude-tunnel": true,
		"/Applications/Claude Tunnel.app/Contents/MacOS/claude-tunnel":                                            false,
		"/Users/x/Downloads/Claude Tunnel/Claude Tunnel.app/Contents/MacOS/claude-tunnel":                         false,
		"/x/build/claude-tunnel": false,
	}
	for exe, want := range cases {
		if got := isTranslocated(exe); got != want {
			t.Errorf("isTranslocated(%q) = %v, want %v", exe, got, want)
		}
	}
}

func TestClientMayStart(t *testing.T) {
	id := strings.Repeat("ab", 32)
	list := []byte(strings.Repeat("cd", 32) + "\n" + id + "\n")
	cases := []struct {
		name       string
		listExists bool
		id         string
		idErr      error
		list       []byte
		want       bool
	}{
		{"no list: dev run", false, "", nil, nil, true},
		{"no list, id error", false, "", errors.New("no ioreg"), nil, true},
		{"listed", true, id, nil, list, false},
		{"id error with a list", true, "", errors.New("no ioreg"), list, false},
		{"not listed", true, strings.Repeat("ef", 32), nil, list, true},
	}
	for _, c := range cases {
		if got := clientMayStart(c.listExists, c.id, c.idErr, c.list); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestHostAllowed(t *testing.T) {
	res := t.TempDir()
	called := false
	id := func() (string, error) { called = true; return strings.Repeat("ab", 32), nil }
	if !hostAllowed(res, id) || called {
		t.Fatal("missing list: must allow without reading the host ID")
	}
	os.WriteFile(filepath.Join(res, "forbidden-hosts"), []byte(strings.Repeat("ab", 32)+"\n"+strings.Repeat("cd", 32)+"\n"), 0o644)
	if hostAllowed(res, id) {
		t.Fatal("listed host allowed")
	}
	if hostAllowed(res, func() (string, error) { return "", errors.New("ioreg failed") }) {
		t.Fatal("unreadable host ID allowed")
	}
	if !hostAllowed(res, func() (string, error) { return strings.Repeat("ef", 32), nil }) {
		t.Fatal("other host refused")
	}
}

// fakeStart records the order of the start steps.
func fakeStart(may, translocated bool, fail string) (*clientStart, *[]string) {
	var calls []string
	step := func(name string) func() error {
		return func() error {
			calls = append(calls, name)
			if name == fail {
				return errors.New(name + " failed")
			}
			return nil
		}
	}
	s := &clientStart{
		mayStart:     func() bool { calls = append(calls, "guard"); return may },
		translocated: translocated,
		ready:        step("ready"),
		lock:         step("lock"),
		listen:       step("listen"),
		seed:         func() { calls = append(calls, "seed") },
		open:         step("open"),
	}
	return s, &calls
}

func TestClientStartOrder(t *testing.T) {
	cases := []struct {
		name        string
		may, transl bool
		fail        string
		wantCalls   string
		wantDone    bool
		wantCode    int
	}{
		{"forbidden host", false, false, "", "guard", true, exitForbiddenHost},
		{"forbidden and translocated", false, true, "", "guard", true, exitForbiddenHost},
		{"translocated", true, true, "", "guard", true, exitTranslocated},
		{"real runner fails", true, false, "ready", "guard ready", true, exitFail},
		{"second instance", true, false, "lock", "guard ready lock", true, exitFail},
		{"busy port", true, false, "listen", "guard ready lock listen", true, exitFail},
		{"tsnet fails", true, false, "open", "guard ready lock listen seed open", true, exitFail},
		{"normal", true, false, "", "guard ready lock listen seed open", false, exitOK},
	}
	for _, c := range cases {
		s, calls := fakeStart(c.may, c.transl, c.fail)
		done, code, err := s.run()
		if got := strings.Join(*calls, " "); got != c.wantCalls {
			t.Errorf("%s: calls %q, want %q", c.name, got, c.wantCalls)
		}
		if done != c.wantDone || code != c.wantCode || (c.wantDone != (err != nil)) {
			t.Errorf("%s: done=%v code=%d err=%v", c.name, done, code, err)
		}
	}

	// The one-shot task (-uninstall) runs after the lock and before ports,
	// seed and tsnet.
	s, calls := fakeStart(true, false, "")
	s.oneShot = func() int { *calls = append(*calls, "uninstall"); return 7 }
	done, code, err := s.run()
	if got := strings.Join(*calls, " "); got != "guard ready lock uninstall" || !done || code != 7 || err != nil {
		t.Errorf("one-shot: calls %q done=%v code=%d err=%v", got, done, code, err)
	}
}

func TestViewOf(t *testing.T) {
	ok := checkResult{
		State: "Running", TunnelOK: true, ExitIP: "203.0.113.7", Country: "XX", CodeOK: true,
		SitesChecked: true, PAC: []status.ServicePAC{{Service: "Wi-Fi", State: status.PACOurs}},
		V4Blocked: true, V6Blocked: true, Server: serverPeer{Found: true, Online: true}, Seeded: true,
	}
	type want struct {
		title string
		lines map[int]string
		login string
		inst  bool
	}
	mod := func(f func(*checkResult)) checkResult { r := ok; f(&r); return r }
	cases := []struct {
		name string
		in   checkResult
		want want
	}{
		{"all good", ok, want{titleOK, map[int]string{
			lineTunnel: "Туннель: подключён",
			lineExit:   "Выход: 203.0.113.7, XX",
			lineCode:   "Claude Code → туннель: да",
			lineSites:  "Сайты Claude → туннель: да",
			lineDirect: "Прямой доступ к Claude: закрыт",
			lineServer: "Сервер дома: в сети",
			lineAlert:  "",
		}, "", false}},
		{"no internet: direct not proven", mod(func(r *checkResult) {
			r.TunnelOK, r.ExitIP, r.Server.Online = false, "", false
		}), want{titleNo, map[int]string{
			lineTunnel: "Туннель: нет",
			lineExit:   "Выход: —",
			lineDirect: "Прямой доступ к Claude: не проверено",
			lineServer: "Сервер дома: не в сети",
		}, "", false}},
		{"direct open", mod(func(r *checkResult) { r.V6Blocked = false }), want{titleNo, map[int]string{
			lineDirect: "Прямой доступ к Claude: ОТКРЫТ",
		}, "", false}},
		{"direct open without tunnel", mod(func(r *checkResult) { r.TunnelOK, r.V4Blocked = false, false }), want{titleNo, map[int]string{
			lineDirect: "Прямой доступ к Claude: ОТКРЫТ",
		}, "", false}},
		{"sites not ours", mod(func(r *checkResult) { r.PAC = []status.ServicePAC{{Service: "Wi-Fi", State: status.PACNone}} }), want{titleOK, map[int]string{
			lineSites: "Сайты Claude → туннель: нет",
		}, "", false}},
		{"sites unchecked", mod(func(r *checkResult) { r.SitesChecked = false }), want{titleOK, map[int]string{
			lineSites: "Сайты Claude → туннель: не проверено",
		}, "", false}},
		{"seeded needs login", mod(func(r *checkResult) {
			r.State, r.AuthURL, r.TunnelOK = "NeedsLogin", "https://login.tailscale.com/a/x", false
		}), want{titleNo, map[int]string{lineAlert: alertRebuild}, "", false}},
		{"unseeded needs login", mod(func(r *checkResult) {
			r.State, r.AuthURL, r.TunnelOK, r.Seeded = "NeedsLogin", "https://login.tailscale.com/a/x", false, false
		}), want{titleNo, map[int]string{lineAlert: ""}, "https://login.tailscale.com/a/x", false}},
		{"protection missing", mod(func(r *checkResult) { r.ProtectionMissing = true }), want{titleOK, map[int]string{
			lineAlert: alertNoProtection,
		}, "", true}},
	}
	for _, c := range cases {
		v := viewOf(c.in)
		if v.Title != c.want.title {
			t.Errorf("%s: title %q, want %q", c.name, v.Title, c.want.title)
		}
		for i, l := range c.want.lines {
			if v.Lines[i] != l {
				t.Errorf("%s: line %d = %q, want %q", c.name, i, v.Lines[i], l)
			}
		}
		if v.Login != c.want.login || v.ShowInstall != c.want.inst {
			t.Errorf("%s: login %q install %v", c.name, v.Login, v.ShowInstall)
		}
	}
}

// refAllOurs and refViewOf are status.AllOurs and viewOf as they were in Go
// before the decisions moved to t27; TestViewParity compares them.
func refAllOurs(states []status.ServicePAC) bool {
	if len(states) == 0 {
		return false
	}
	for _, s := range states {
		if s.State != status.PACOurs {
			return false
		}
	}
	return true
}

func refViewOf(r checkResult) menuView {
	var v menuView
	directBlocked := r.V4Blocked && r.V6Blocked
	v.Title = word(r.TunnelOK && directBlocked, titleOK, titleNo)

	v.Lines[lineTunnel] = "Туннель: " + word(r.TunnelOK, "подключён", "нет")
	if r.ExitIP != "" {
		v.Lines[lineExit] = "Выход: " + r.ExitIP + ", " + r.Country
	} else {
		v.Lines[lineExit] = "Выход: —"
	}
	v.Lines[lineCode] = "Claude Code → туннель: " + word(r.CodeOK, "да", "нет")
	if r.SitesChecked {
		v.Lines[lineSites] = "Сайты Claude → туннель: " + word(refAllOurs(r.PAC), "да", "нет")
	} else {
		v.Lines[lineSites] = "Сайты Claude → туннель: не проверено"
	}
	switch {
	case !directBlocked:
		v.Lines[lineDirect] = "Прямой доступ к Claude: ОТКРЫТ"
	case r.TunnelOK:
		v.Lines[lineDirect] = "Прямой доступ к Claude: закрыт"
	default:
		v.Lines[lineDirect] = "Прямой доступ к Claude: не проверено"
	}
	v.Lines[lineServer] = "Сервер дома: " + word(r.Server.Found && r.Server.Online, "в сети", "не в сети")

	needLogin := r.State == "NeedsLogin"
	var alerts []string
	if needLogin && r.Seeded {
		alerts = append(alerts, alertRebuild)
	}
	if r.ProtectionMissing {
		alerts = append(alerts, alertNoProtection)
	}
	v.Lines[lineAlert] = strings.Join(alerts, "; ")
	if needLogin && !r.Seeded {
		v.Login = r.AuthURL
	}
	v.ShowInstall = r.ProtectionMissing
	return v
}

func TestViewParity(t *testing.T) {
	const nBools = 11
	n := 0
	for mask := 0; mask < 1<<nBools; mask++ {
		bit := func(i int) bool { return mask&(1<<i) != 0 }
		for _, state := range []string{"Running", "NeedsLogin", "Starting", ""} {
			for _, exitIP := range []string{"", "203.0.113.7"} {
				r := checkResult{
					State: state, AuthURL: "https://login.example/a/x", ExitIP: exitIP, Country: "XX",
					TunnelOK: bit(0), CodeOK: bit(1), SitesChecked: bit(2),
					V4Blocked: bit(5), V6Blocked: bit(6),
					Server:            serverPeer{Found: bit(7), Online: bit(8)},
					Seeded:            bit(9),
					ProtectionMissing: bit(10),
				}
				// bits 3 and 4: services present; all of them ours.
				if bit(3) {
					r.PAC = []status.ServicePAC{{Service: "Wi-Fi", State: status.PACOurs}, {Service: "USB LAN", State: status.PACOurs}}
					if !bit(4) {
						r.PAC[1].State = status.PACOther
					}
				}
				if got, want := viewOf(r), refViewOf(r); got != want {
					t.Fatalf("viewOf(%+v)\n got %+v\nwant %+v", r, got, want)
				}
				n++
			}
		}
	}
	t.Logf("%d check results compared", n)
}

func TestMenuSpecs(t *testing.T) {
	nop := func() {}
	cs := clientSpec(nop, nop, nop, nop, nop, nop)
	titles := []string{}
	for _, a := range cs.Actions {
		titles = append(titles, a.Title)
	}
	want := map[int]string{actReconnect: "Переподключить", actCheck: "Проверить", actReport: "Скопировать отчёт",
		actInstall: "Установить защиту", actUndo: "Выключить", actQuit: "Выход"}
	if len(titles) != len(want) {
		t.Errorf("client actions %q", titles)
	}
	for i, w := range want {
		if titles[i] != w {
			t.Errorf("client action %d = %q, want %q", i, titles[i], w)
		}
	}
	for _, title := range titles {
		if title == "Выйти" || title == "Отключить и вернуть настройки" {
			t.Errorf("client action has the old title %q", title)
		}
	}
	if !cs.Actions[actInstall].Hidden || len(cs.Lines) != numLines || cs.Lines[lineAlert] != "" {
		t.Error("client spec: install must start hidden; alert line empty")
	}

	ss := serverSpec(nop, nop, nop)
	wantSrv := map[int]string{srvActDisable: "Выключить", srvActEnable: "Включить", srvActQuit: "Выход"}
	if len(ss.Actions) != len(wantSrv) {
		t.Fatalf("server actions %+v", ss.Actions)
	}
	for i, w := range wantSrv {
		if ss.Actions[i].Title != w {
			t.Errorf("server action %d = %q, want %q", i, ss.Actions[i].Title, w)
		}
	}
	if ss.Actions[srvActDisable].Hidden || !ss.Actions[srvActEnable].Hidden || ss.Actions[srvActQuit].Hidden {
		t.Error("server spec: only Включить starts hidden")
	}
	texts := append([]string(nil), ss.Lines...)
	for _, a := range ss.Actions {
		texts = append(texts, a.Title)
	}
	for _, l := range texts {
		if strings.Contains(l, "Выйти") || strings.Contains(l, "СЕРВЕР.txt") {
			t.Errorf("server menu has %q", l)
		}
	}
}

// fakeHandle records what a menu shows.
type fakeHandle struct {
	mu      sync.Mutex
	title   string
	lines   map[int]string
	login   string
	visible map[int]bool
}

func newFakeHandle() *fakeHandle {
	return &fakeHandle{lines: map[int]string{}, visible: map[int]bool{srvActDisable: true, srvActEnable: false, srvActQuit: true}}
}

func (f *fakeHandle) SetTitle(text string) { f.mu.Lock(); f.title = text; f.mu.Unlock() }
func (f *fakeHandle) SetLine(i int, text string) {
	f.mu.Lock()
	f.lines[i] = text
	f.mu.Unlock()
}
func (f *fakeHandle) SetLogin(url string) { f.mu.Lock(); f.login = url; f.mu.Unlock() }
func (f *fakeHandle) SetActionVisible(i int, v bool) {
	f.mu.Lock()
	f.visible[i] = v
	f.mu.Unlock()
}

func (f *fakeHandle) snapshot() (title string, line0 string, disable, enable bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.title, f.lines[0], f.visible[srvActDisable], f.visible[srvActEnable]
}

func TestServerView(t *testing.T) {
	boom := errors.New("boom")
	cases := []struct {
		mode         uint32
		state        string
		err          error
		title, line0 string
		login        bool
	}{
		{rules.ModeOn, "Running", nil, "CTS ✓", "Статус: подключён", false},
		{rules.ModeOn, "NeedsLogin", nil, "CTS ✗", "Статус: нужен вход", true},
		{rules.ModeOn, "NeedsMachineAuth", nil, "CTS ✗", "Статус: ждёт одобрения в консоли", false},
		{rules.ModeOn, "Starting", nil, "CTS ✗", "Статус: запуск…", false},
		{rules.ModeOn, "NoState", nil, "CTS ✗", "Статус: запуск…", false},
		{rules.ModeOn, "", nil, "CTS ✗", "Статус: запуск…", false},
		{rules.ModeOn, "Stopped", nil, "CTS ✗", "Статус: остановлен", false},
		{rules.ModeOn, "InUseOtherUser", nil, "CTS ✗", "Статус: InUseOtherUser", false},
		{rules.ModeOn, "Running", boom, "CTS ✗", "Статус: ошибка: boom", false},
		{rules.ModeOn, "NeedsLogin", boom, "CTS ✗", "Статус: ошибка: boom", false},
		{rules.ModeOff, "Running", nil, "CTS выкл", "Статус: выключен", false},
		{rules.ModeOff, "NeedsLogin", nil, "CTS выкл", "Статус: выключен", false},
		{rules.ModeOff, "Stopped", nil, "CTS выкл", "Статус: выключен", false},
		{rules.ModeOff, "Running", boom, "CTS выкл", "Статус: выключен", false},
	}
	for _, c := range cases {
		title, line0, line1, login := serverView(c.mode, c.state, "100.64.0.1", c.err)
		if title != c.title || line0 != c.line0 || line1 != "Адрес в tailnet: 100.64.0.1" || login != c.login {
			t.Errorf("serverView(%d, %q, %v) = %q %q %q %v, want %q %q %v", c.mode, c.state, c.err,
				title, line0, line1, login, c.title, c.line0, c.login)
		}
	}
	for state, code := range map[string]uint32{"Running": rules.TSRunning, "NeedsLogin": rules.TSNeedsLogin,
		"NeedsMachineAuth": rules.TSNeedsMachineAuth, "Starting": rules.TSStarting, "NoState": rules.TSStarting,
		"": rules.TSStarting, "Stopped": rules.TSStopped, "x": rules.TSOther} {
		if got := tsStateCode(state); got != code {
			t.Errorf("tsStateCode(%q) = %d, want %d", state, got, code)
		}
	}
}

// testCtl is a serverCtl with recording fakes.
func testCtl(inBundle, noSystem bool, unloadErr error) (*serverCtl, *fakeHandle, *[]string) {
	var mu sync.Mutex
	var calls []string
	record := func(c string) {
		mu.Lock()
		calls = append(calls, c)
		mu.Unlock()
	}
	h := newFakeHandle()
	ctl := &serverCtl{
		setEnabled: func(on bool) { record(fmt.Sprintf("setEnabled(%v)", on)) },
		unload:     func() error { record("unload"); return unloadErr },
		quit:       func() { record("quit") },
		logf:       func(string, ...any) {},
		inBundle:   inBundle,
		noSystem:   noSystem,
		mode:       rules.ModeOn,
		ips:        "—",
	}
	ctl.setHandle(h)
	return ctl, h, &calls
}

func TestServerDisableEnable(t *testing.T) {
	ctl, h, calls := testCtl(true, false, nil)
	ctl.update("Running", "", "100.64.0.1", nil)
	if title, _, _, _ := h.snapshot(); title != "CTS ✓" {
		t.Fatalf("title %q", title)
	}

	ctl.act(rules.ActDisable)
	if got := strings.Join(*calls, " "); got != "setEnabled(false)" {
		t.Fatalf("calls %q, want setEnabled(false) once", got)
	}
	if title, line0, dis, en := h.snapshot(); title != "CTS выкл" || line0 != "Статус: выключен" || dis || !en {
		t.Fatalf("after Выключить: %q %q Выключить shown %v, Включить shown %v", title, line0, dis, en)
	}
	ctl.update("Running", "", "100.64.0.1", nil)
	if title, line0, _, _ := h.snapshot(); title != "CTS выкл" || line0 != "Статус: выключен" {
		t.Fatalf("a status read turned the off title into %q %q", title, line0)
	}

	ctl.act(rules.ActEnable)
	if got := strings.Join(*calls, " "); got != "setEnabled(false) setEnabled(true)" {
		t.Fatalf("calls %q", got)
	}
	if title, line0, dis, en := h.snapshot(); title != "CTS ✓" || line0 != "Статус: подключён" || !dis || en {
		t.Fatalf("after Включить: %q %q Выключить shown %v, Включить shown %v", title, line0, dis, en)
	}
}

func TestServerQuit(t *testing.T) {
	cases := []struct {
		name               string
		inBundle, noSystem bool
		unloadErr          error
		want               string
	}{
		{"bundle", true, false, nil, "unload quit"},
		{"bundle, unload fails", true, false, errors.New("launchctl failed"), "unload quit"},
		{"bundle, -no-system", true, true, nil, "quit"},
		{"not in a bundle", false, false, nil, "quit"},
	}
	for _, c := range cases {
		ctl, _, calls := testCtl(c.inBundle, c.noSystem, c.unloadErr)
		ctl.act(rules.ActQuit)
		if got := strings.Join(*calls, " "); got != c.want {
			t.Errorf("%s: calls %q, want %q", c.name, got, c.want)
		}
	}
}

func TestBootoutArgs(t *testing.T) {
	got := strings.Join(bootoutArgs(501), " ")
	if want := "/bin/launchctl bootout gui/501/local.claude-tunnel.server"; got != want {
		t.Errorf("bootoutArgs(501) = %q, want %q", got, want)
	}
}

func TestFindServer(t *testing.T) {
	ip := netip.MustParseAddr("100.101.102.103")
	peers := []tsn.PeerInfo{
		{HostName: "other", DNSName: "other.example.ts.net.", IPs: []netip.Addr{netip.MustParseAddr("100.64.0.9")}, Online: true},
		{HostName: "claude-tunnel-server", DNSName: "claude-tunnel-server-1.example.ts.net.", IPs: []netip.Addr{ip}, Online: true, CurAddr: "203.0.113.5:41641"},
	}
	if s := findServer(peers, "100.101.102.103:8443"); !s.Found || !s.Online || !s.Direct {
		t.Errorf("by IP: %+v", s)
	}
	if s := findServer(peers, "claude-tunnel-server-1:8443"); !s.Found {
		t.Errorf("by DNS label: %+v", s)
	}
	if s := findServer(peers, "claude-tunnel-server:8443"); !s.Found {
		t.Errorf("by hostname fallback: %+v", s)
	}
	if s := findServer(peers[:1], "claude-tunnel-server:8443"); s.Found {
		t.Errorf("found a server that is absent: %+v", s)
	}
	relayed := []tsn.PeerInfo{{HostName: "claude-tunnel-server", IPs: []netip.Addr{ip}, Relay: "zzz"}}
	if s := findServer(relayed, "100.101.102.103:8443"); s.Direct || s.Relay != "zzz" || s.Online {
		t.Errorf("relayed: %+v", s)
	}
}

func TestReportInput(t *testing.T) {
	r := checkResult{StateErr: "tunnel not running", PAC: []status.ServicePAC{{Service: "Wi-Fi", State: status.PACOther}}, SitesChecked: true}
	in := reportInput(r, reportMeta{Version: "0.2.0"}, []string{"log"})
	if in.TSState != "ошибка: tunnel not running" || len(in.PAC) != 1 || in.PAC[0].State != report.PACOther || in.Version != "0.2.0" || in.LogTail[0] != "log" {
		t.Fatalf("%+v", in)
	}
}
