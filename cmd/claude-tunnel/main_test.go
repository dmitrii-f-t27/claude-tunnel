package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"claude-tunnel/internal/appcfg"
	"claude-tunnel/internal/bridge"
	"claude-tunnel/internal/clientacl"
	"claude-tunnel/internal/config"
	"claude-tunnel/internal/forward"
	"claude-tunnel/internal/geoip"
	"claude-tunnel/internal/lock"
	"claude-tunnel/internal/proxy"
	"claude-tunnel/internal/report"
	"claude-tunnel/internal/rules"
	"claude-tunnel/internal/status"
	"claude-tunnel/internal/sysconf"
	"claude-tunnel/internal/tsn"
	"claude-tunnel/internal/ui"
)

func TestModeFromExe(t *testing.T) {
	cases := map[string]string{
		"/Applications/TernaraTunnel Server.app/Contents/MacOS/claude-tunnel-server": "server",
		"/Applications/Claude Tunnel Server.app/Contents/MacOS/claude-tunnel-server": "server",
		"/Applications/Claude Tunnel.app/Contents/MacOS/claude-tunnel":               "client",
		"/x/build/claude-tunnel":       "client",
		"claude-tunnel-server":                     "server",
		"/x/claude-tunnel-server-copy":             "client",
		`C:\Claude Tunnel\Claude Tunnel.exe`:       "client",
		`C:\TernaraTunnel\TernaraTunnel.exe`:      "client",
		`C:\T\T.exe`:                              "client",
		`C:\Claude Tunnel\claude-tunnel-server.exe`: "server",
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
	defer func() { embeddedServerAddr = "" }()
	res := t.TempDir()
	if got, src := pickServerAddr(options{}, res); got != config.DefaultServerAddr || src != rules.AddrDefault {
		t.Errorf("default: %q source %d", got, src)
	}
	embeddedServerAddr = "100.64.0.9:8443"
	if got, src := pickServerAddr(options{}, res); got != "100.64.0.9:8443" || src != rules.AddrFromFile {
		t.Errorf("embedded: %q source %d", got, src)
	}
	if err := os.WriteFile(filepath.Join(res, "server-addr"), []byte("100.101.102.103:8443\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, src := pickServerAddr(options{}, res); got != "100.101.102.103:8443" || src != rules.AddrFromFile {
		t.Errorf("file: %q source %d", got, src)
	}
	if got, src := pickServerAddr(options{serverAddr: "x:1", serverAddrSet: true}, res); got != "x:1" || src != rules.AddrFromFlag {
		t.Errorf("flag: %q source %d", got, src)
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

	// Embedded forbidden-hosts fallback when file on disk is absent, plus fail-closed on bad base64 and disk precedence.
	origEmb := embeddedForbiddenHosts
	defer func() { embeddedForbiddenHosts = origEmb }()

	emptyRes := t.TempDir()
	embeddedForbiddenHosts = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("ab", 32) + "\n"))
	if hostAllowed(emptyRes, id) {
		t.Fatal("host in embeddedForbiddenHosts allowed")
	}
	if !hostAllowed(emptyRes, func() (string, error) { return strings.Repeat("ef", 32), nil }) {
		t.Fatal("host not in embeddedForbiddenHosts refused")
	}

	embeddedForbiddenHosts = "!!!not-base64!!!"
	if hostAllowed(emptyRes, func() (string, error) { return strings.Repeat("ef", 32), nil }) {
		t.Fatal("malformed embeddedForbiddenHosts must fail closed")
	}

	// Disk file takes precedence over embeddedForbiddenHosts.
	diskRes := t.TempDir()
	os.WriteFile(filepath.Join(diskRes, "forbidden-hosts"), []byte(strings.Repeat("cd", 32)+"\n"), 0o644)
	embeddedForbiddenHosts = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("ab", 32) + "\n"))
	if !hostAllowed(diskRes, id) {
		t.Fatal("disk forbidden-hosts did not override embeddedForbiddenHosts (ab should be allowed)")
	}
	if hostAllowed(diskRes, func() (string, error) { return strings.Repeat("cd", 32), nil }) {
		t.Fatal("host in disk forbidden-hosts allowed")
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
		V4Blocked: true, V6Blocked: true, InternetOK: true,
		Server: serverPeer{Found: true, Online: true}, Seeded: true,
	}
	const (
		tipGreen  = "T — Туннель работает"
		tipYellow = "T — Туннель не работает"
		tipGray   = "T — Нет интернета"
	)
	type want struct {
		icon    ui.Icon
		tooltip string
		lines   map[int]string
		login   string
		inst    bool
	}
	mod := func(f func(*checkResult)) checkResult { r := ok; f(&r); return r }
	cases := []struct {
		name string
		in   checkResult
		want want
	}{
		{"all good", ok, want{ui.IconTGreen, tipGreen, map[int]string{
			lineTunnel: "Туннель: подключён",
			lineExit:   "Выход: 203.0.113.7, XX",
			lineCode:   "Claude Code → туннель: да",
			lineSites:  "Сайты Claude → туннель: да",
			lineDirect: "Прямой доступ к Claude: закрыт",
			lineServer: "Сервер дома: в сети",
			lineAlert:  "",
		}, "", false}},
		{"no internet: direct not proven", mod(func(r *checkResult) {
			r.TunnelOK, r.InternetOK, r.ExitIP, r.Server.Online = false, false, "", false
		}), want{ui.IconTGray, tipGray, map[int]string{
			lineTunnel: "Туннель: нет",
			lineExit:   "Выход: —",
			lineDirect: "Прямой доступ к Claude: не проверено",
			lineServer: "Сервер дома: не в сети",
		}, "", false}},
		{"tunnel down, internet reachable", mod(func(r *checkResult) {
			r.TunnelOK, r.InternetOK, r.ExitIP, r.Server.Online = false, true, "", false
		}), want{ui.IconTYellow, tipYellow, map[int]string{
			lineTunnel: "Туннель: нет",
			lineDirect: "Прямой доступ к Claude: не проверено",
		}, "", false}},
		{"direct open", mod(func(r *checkResult) { r.V6Blocked = false }), want{ui.IconTGreen, tipGreen, map[int]string{
			lineDirect: "Прямой доступ к Claude: ОТКРЫТ",
		}, "", false}},
		{"direct open without tunnel", mod(func(r *checkResult) { r.TunnelOK, r.V4Blocked = false, false }), want{ui.IconTYellow, tipYellow, map[int]string{
			lineDirect: "Прямой доступ к Claude: ОТКРЫТ",
		}, "", false}},
		{"sites not ours", mod(func(r *checkResult) { r.PAC = []status.ServicePAC{{Service: "Wi-Fi", State: status.PACNone}} }), want{ui.IconTGreen, tipGreen, map[int]string{
			lineSites: "Сайты Claude → туннель: нет",
		}, "", false}},
		{"sites unchecked", mod(func(r *checkResult) { r.SitesChecked = false }), want{ui.IconTGreen, tipGreen, map[int]string{
			lineSites: "Сайты Claude → туннель: не проверено",
		}, "", false}},
		{"seeded needs login", mod(func(r *checkResult) {
			r.State, r.AuthURL, r.TunnelOK = "NeedsLogin", "https://login.tailscale.com/a/x", false
		}), want{ui.IconTYellow, tipYellow, map[int]string{lineAlert: alertRebuild}, "", false}},
		{"unseeded needs login", mod(func(r *checkResult) {
			r.State, r.AuthURL, r.TunnelOK, r.Seeded = "NeedsLogin", "https://login.tailscale.com/a/x", false, false
		}), want{ui.IconTYellow, tipYellow, map[int]string{lineAlert: ""}, "https://login.tailscale.com/a/x", false}},
		{"protection missing", mod(func(r *checkResult) { r.ProtectionMissing = true }), want{ui.IconTGreen, tipGreen, map[int]string{
			lineAlert: alertNoProtection,
		}, "", true}},
	}
	for _, c := range cases {
		v := viewOf(c.in)
		if v.Title != "" || v.Icon != c.want.icon || v.Tooltip != c.want.tooltip {
			t.Errorf("%s: (%q, icon=%v, tip=%q), want (\"\", %v, %q)", c.name, v.Title, v.Icon, v.Tooltip, c.want.icon, c.want.tooltip)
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
	v.Title = ""
	switch {
	case r.TunnelOK:
		v.Icon = ui.IconTGreen
		v.Tooltip = "T — Туннель работает"
	case r.InternetOK:
		v.Icon = ui.IconTYellow
		v.Tooltip = "T — Туннель не работает"
	default:
		v.Icon = ui.IconTGray
		v.Tooltip = "T — Нет интернета"
	}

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
	const nBools = 12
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
					InternetOK:        bit(11),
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
	var toggled []int
	cs := clientSpec(rules.AppDefault, func(i int) { toggled = append(toggled, i) }, nop, nop, nop, nop, nop, nop, nop)
	if cs.Title != "" || cs.Icon != ui.IconTYellow || cs.Tooltip != "T" {
		t.Errorf("client spec header = (%q, icon=%v, tip=%q), want (\"\", IconTYellow, \"T\")", cs.Title, cs.Icon, cs.Tooltip)
	}
	if cs.TogglesHeader != "Через туннель:" {
		t.Errorf("TogglesHeader = %q, want %q", cs.TogglesHeader, "Через туннель:")
	}
	wantToggles := []struct {
		idx     int
		title   string
		checked bool
	}{
		{togChrome, "Google Chrome", false},
		{togComet, "Comet", false},
		{togBrowserClaw, "BrowserClaw", false},
		{togBrowserOS, "BrowserOS", false},
		{togBrowserOSNeo, "BrowserOS neo", false},
		{togFirefox, "Firefox", false},
		{togAntigravity, "Antigravity", true},
		{togOrca, "Orca", true},
		{togClaude, "Claude", true},
		{togCodex, "Codex", true},
		{togChatGPT, "ChatGPT", true},
		{togGemini, "Gemini", true},
	}
	if len(cs.Toggles) != numToggles || len(cs.Toggles) != len(wantToggles) {
		t.Fatalf("client toggles len = %d, want %d", len(cs.Toggles), numToggles)
	}
	for _, wt := range wantToggles {
		got := cs.Toggles[wt.idx]
		if got.Title != wt.title || got.Checked != wt.checked {
			t.Errorf("toggle %d = (%q, %v), want (%q, %v)", wt.idx, got.Title, got.Checked, wt.title, wt.checked)
		}
		got.Fn()
	}
	if len(toggled) != numToggles {
		t.Errorf("toggle callbacks invoked %d times, want %d", len(toggled), numToggles)
	}
	csCustom := clientSpec(rules.AppChrome|rules.AppCodex, nil, nop, nop, nop, nop, nop, nop, nop)
	if !csCustom.Toggles[togChrome].Checked || csCustom.Toggles[togClaude].Checked || !csCustom.Toggles[togCodex].Checked {
		t.Errorf("custom mask checked states wrong: %+v", csCustom.Toggles)
	}

	titles := []string{}
	for _, a := range cs.Actions {
		titles = append(titles, a.Title)
	}
	want := map[int]string{actReconnect: "Переподключить", actCheck: "Проверить", actBridges: "Обновить мосты РФ", actReport: "Скопировать отчёт",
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
	wantFooter := "Ternara lab · v" + version
	if cs.Footer != wantFooter {
		t.Errorf("client spec Footer = %q, want %q", cs.Footer, wantFooter)
	}

	ss := serverSpec(func(int, int) {}, nop, nop, nop, nop, nop, nop)
	if ss.Title != "" || ss.Icon != ui.IconTYellow || ss.Tooltip != "T — Сервер" {
		t.Errorf("server spec header = (%q, icon=%v, tip=%q), want (\"\", IconTYellow, \"T — Сервер\")", ss.Title, ss.Icon, ss.Tooltip)
	}
	wantSrv := map[int]string{
		srvActUnblockAll:  "Разрешить всех отключённых",
		srvActAddBridge:   "Подключить мост РФ (Yandex / VK)…",
		srvActCopyBridges: "Скопировать ключ мостов для клиента",
		srvActDisable:     "Выключить",
		srvActEnable:      "Включить",
		srvActQuit:        "Выход",
	}
	if len(ss.Actions) != len(wantSrv) {
		t.Fatalf("server actions %+v", ss.Actions)
	}
	for i, w := range wantSrv {
		if ss.Actions[i].Title != w {
			t.Errorf("server action %d = %q, want %q", i, ss.Actions[i].Title, w)
		}
	}
	if !ss.Actions[srvActUnblockAll].Hidden || ss.Actions[srvActAddBridge].Hidden || !ss.Actions[srvActCopyBridges].Hidden ||
		ss.Actions[srvActDisable].Hidden || !ss.Actions[srvActEnable].Hidden || ss.Actions[srvActQuit].Hidden {
		t.Error("server spec: Разрешить всех отключённых, Скопировать ключ мостов и Включить must start hidden")
	}
	if ss.SubMenus.Slots != srvMaxClientSlots || ss.SubMenus.LinesPerSlot != srvSubLines ||
		len(ss.SubMenus.Actions) != srvSubNumActions || !ss.SubMenusOverflow {
		t.Fatalf("server submenus spec mismatch: %+v overflow=%v", ss.SubMenus, ss.SubMenusOverflow)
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
	wantSrvFooter := "Ternara lab · v" + version + " · Серверная часть"
	if ss.Footer != wantSrvFooter {
		t.Errorf("server spec Footer = %q, want %q", ss.Footer, wantSrvFooter)
	}
}

// fakeHandle records what a menu shows.
type fakeHandle struct {
	mu       sync.Mutex
	icon     ui.Icon
	title    string
	tooltip  string
	lines    map[int]string
	login    string
	subMenus map[int]ui.SubMenuView
	overflow string
	toggles  map[int]bool
	visible  map[int]bool
}

func newFakeHandle() *fakeHandle {
	return &fakeHandle{
		lines:    map[int]string{},
		subMenus: map[int]ui.SubMenuView{},
		toggles:  map[int]bool{},
		visible:  map[int]bool{srvActUnblockAll: false, srvActAddBridge: true, srvActCopyBridges: false, srvActDisable: true, srvActEnable: false, srvActQuit: true},
	}
}

func (f *fakeHandle) SetIcon(icon ui.Icon)     { f.mu.Lock(); f.icon = icon; f.mu.Unlock() }
func (f *fakeHandle) SetTitle(text string)     { f.mu.Lock(); f.title = text; f.mu.Unlock() }
func (f *fakeHandle) SetTooltip(text string)   { f.mu.Lock(); f.tooltip = text; f.mu.Unlock() }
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
func (f *fakeHandle) SetToggleChecked(i int, checked bool) {
	f.mu.Lock()
	f.toggles[i] = checked
	f.mu.Unlock()
}
func (f *fakeHandle) SetSubMenu(slot int, view ui.SubMenuView) {
	f.mu.Lock()
	f.subMenus[slot] = view
	f.mu.Unlock()
}
func (f *fakeHandle) SetSubMenuOverflow(text string) {
	f.mu.Lock()
	f.overflow = text
	f.mu.Unlock()
}

func (f *fakeHandle) snapshot() (icon ui.Icon, title string, line0 string, disable, enable bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.icon, f.title, f.lines[0], f.visible[srvActDisable], f.visible[srvActEnable]
}

func TestServerView(t *testing.T) {
	boom := errors.New("boom")
	cases := []struct {
		mode           uint32
		state          string
		err            error
		icon           ui.Icon
		tooltip, title string
		line0          string
		login          bool
	}{
		{rules.ModeOn, "Running", nil, ui.IconTGreen, "T — Сервер готов", "", "Статус: подключён", false},
		{rules.ModeOn, "NeedsLogin", nil, ui.IconTYellow, "T — Сервер не готов", "", "Статус: нужен вход", true},
		{rules.ModeOn, "NeedsMachineAuth", nil, ui.IconTYellow, "T — Сервер не готов", "", "Статус: ждёт одобрения в консоли", false},
		{rules.ModeOn, "Starting", nil, ui.IconTYellow, "T — Сервер не готов", "", "Статус: запуск…", false},
		{rules.ModeOn, "NoState", nil, ui.IconTYellow, "T — Сервер не готов", "", "Статус: запуск…", false},
		{rules.ModeOn, "", nil, ui.IconTYellow, "T — Сервер не готов", "", "Статус: запуск…", false},
		{rules.ModeOn, "Stopped", nil, ui.IconTGray, "T — Сервер не работает", "", "Статус: остановлен", false},
		{rules.ModeOn, "InUseOtherUser", nil, ui.IconTGray, "T — Сервер не работает", "", "Статус: InUseOtherUser", false},
		{rules.ModeOn, "Running", boom, ui.IconTGray, "T — Сервер не работает", "", "Статус: ошибка: boom", false},
		{rules.ModeOn, "NeedsLogin", boom, ui.IconTGray, "T — Сервер не работает", "", "Статус: ошибка: boom", false},
		{rules.ModeOff, "Running", nil, ui.IconTYellow, "T — Сервер выключен", "", "Статус: выключен", false},
		{rules.ModeOff, "NeedsLogin", nil, ui.IconTYellow, "T — Сервер выключен", "", "Статус: выключен", false},
		{rules.ModeOff, "Stopped", nil, ui.IconTYellow, "T — Сервер выключен", "", "Статус: выключен", false},
		{rules.ModeOff, "Running", boom, ui.IconTYellow, "T — Сервер выключен", "", "Статус: выключен", false},
	}
	for _, c := range cases {
		v := serverView(serverState{Mode: c.mode, State: c.state, IPs: "100.64.0.1", Err: c.err})
		if v.Icon != c.icon || v.Tooltip != c.tooltip || v.Title != c.title || v.Lines[srvLineStatus] != c.line0 ||
			v.Lines[srvLineAddr] != "Адрес в tailnet: 100.64.0.1" || v.LoginVisible != c.login {
			t.Errorf("serverView(%d, %q, %v) = icon=%v tip=%q %q %q %q %v, want icon=%v tip=%q %q %q %v",
				c.mode, c.state, c.err, v.Icon, v.Tooltip, v.Title, v.Lines[srvLineStatus], v.Lines[srvLineAddr], v.LoginVisible,
				c.icon, c.tooltip, c.title, c.line0, c.login)
		}
	}
	// Ready RF bridge makes T icon green while tailnet is still Starting; ModeOff stays yellow even with ready bridge.
	vBridgeReady := serverView(serverState{
		Mode:    rules.ModeOn,
		State:   "Starting",
		IPs:     "—",
		Bridges: []bridge.BridgeStatus{{Name: "YC", Ready: 1}},
	})
	if vBridgeReady.Icon != ui.IconTGreen || vBridgeReady.Tooltip != "T — Сервер готов" {
		t.Errorf("Starting with ready bridge = icon=%v tip=%q, want IconTGreen", vBridgeReady.Icon, vBridgeReady.Tooltip)
	}
	vBridgeOff := serverView(serverState{
		Mode:    rules.ModeOff,
		State:   "Running",
		IPs:     "100.64.0.1",
		Bridges: []bridge.BridgeStatus{{Name: "YC", Ready: 1}},
	})
	if vBridgeOff.Icon != ui.IconTYellow || vBridgeOff.Tooltip != "T — Сервер выключен" {
		t.Errorf("ModeOff with ready bridge = icon=%v tip=%q, want IconTYellow", vBridgeOff.Icon, vBridgeOff.Tooltip)
	}
	for state, code := range map[string]uint32{"Running": rules.TSRunning, "NeedsLogin": rules.TSNeedsLogin,
		"NeedsMachineAuth": rules.TSNeedsMachineAuth, "Starting": rules.TSStarting, "NoState": rules.TSStarting,
		"": rules.TSStarting, "Stopped": rules.TSStopped, "x": rules.TSOther} {
		if got := tsStateCode(state); got != code {
			t.Errorf("tsStateCode(%q) = %d, want %d", state, got, code)
		}
	}
}

func TestServerViewActivityAndGrace(t *testing.T) {
	now := time.Date(2026, 11, 25, 14, 30, 0, 0, time.UTC)

	// Active open connections -> green icon + active tunnel line.
	v := serverView(serverState{
		Mode:  rules.ModeOn,
		State: "Running",
		IPs:   "100.64.0.1",
		Now:   now,
		Stats: proxy.Stats{
			ActiveConns:  2,
			TotalConns:   5,
			BytesUp:      1229, // 1.2 КБ
			BytesDown:    2048, // 2.0 КБ
			LastActivity: now.Add(-10 * time.Second),
		},
	})
	if v.Icon != ui.IconTGreen || v.Title != "" {
		t.Fatalf("active open: icon=%v title=%q", v.Icon, v.Title)
	}
	if want := "Туннель: активен (2 соед., всего 5, ↑1.2 КБ ↓2.0 КБ)"; v.Lines[srvLineTunnel] != want {
		t.Fatalf("active open tunnel = %q, want %q", v.Lines[srvLineTunnel], want)
	}

	// Grace boundary: 74s -> active tunnel line; 75s -> idle tunnel line (icon stays green while Running).
	st74 := proxy.Stats{
		ActiveConns:  0,
		TotalConns:   5,
		BytesUp:      512,
		BytesDown:    1024,
		LastActivity: now.Add(-74 * time.Second),
	}
	v74 := serverView(serverState{Mode: rules.ModeOn, State: "Running", IPs: "100.64.0.1", Now: now, Stats: st74})
	if v74.Icon != ui.IconTGreen {
		t.Fatalf("74s grace: icon=%v, want IconTGreen", v74.Icon)
	}
	if want := "Туннель: активен (всего 5, ↑512 Б ↓1.0 КБ, посл. 14:28:46)"; v74.Lines[srvLineTunnel] != want {
		t.Fatalf("74s tunnel = %q, want %q", v74.Lines[srvLineTunnel], want)
	}

	st75 := st74
	st75.LastActivity = now.Add(-75 * time.Second)
	v75 := serverView(serverState{Mode: rules.ModeOn, State: "Running", IPs: "100.64.0.1", Now: now, Stats: st75})
	if v75.Icon != ui.IconTGreen {
		t.Fatalf("75s grace expired: icon=%v, want IconTGreen", v75.Icon)
	}
	if want := "Туннель: ожидание (всего 5, ↑512 Б ↓1.0 КБ, посл. 14:28:45)"; v75.Lines[srvLineTunnel] != want {
		t.Fatalf("75s tunnel = %q, want %q", v75.Lines[srvLineTunnel], want)
	}

	// ModeOff -> yellow standby icon; tailnet error -> gray icon, even with active stats.
	vOff := serverView(serverState{Mode: rules.ModeOff, State: "Running", IPs: "100.64.0.1", Now: now, Stats: st74})
	if vOff.Icon != ui.IconTYellow {
		t.Fatalf("ModeOff icon=%v, want IconTYellow", vOff.Icon)
	}
	if want := "Туннель: остановлен (всего 5, ↑512 Б ↓1.0 КБ)"; vOff.Lines[srvLineTunnel] != want {
		t.Fatalf("ModeOff tunnel = %q, want %q", vOff.Lines[srvLineTunnel], want)
	}
	vOffZero := serverView(serverState{Mode: rules.ModeOff, State: "Running", IPs: "100.64.0.1", Now: now})
	if vOffZero.Lines[srvLineTunnel] != "Туннель: остановлен" {
		t.Fatalf("ModeOff zero tunnel = %q", vOffZero.Lines[srvLineTunnel])
	}
	vErr := serverView(serverState{Mode: rules.ModeOn, State: "Running", Err: errors.New("down"), IPs: "100.64.0.1", Now: now, Stats: st74})
	if vErr.Icon != ui.IconTGray {
		t.Fatalf("tailnet error icon=%v, want IconTGray", vErr.Icon)
	}
}

func TestFormatBytesAndTargets(t *testing.T) {
	cases := map[int64]string{
		0:                              "0 Б",
		512:                            "512 Б",
		1229:                           "1.2 КБ",
		13002342:                       "12.4 МБ",
		int64(1.5 * 1024 * 1024 * 1024): "1.5 ГБ",
	}
	for n, want := range cases {
		if got := formatBytes(n); got != want {
			t.Errorf("formatBytes(%d) = %q, want %q", n, got, want)
		}
	}

	now := time.Date(2026, 11, 25, 14, 30, 0, 0, time.UTC)
	if got := formatTargetsLine(nil); got != "" {
		t.Errorf("empty targets = %q", got)
	}
	hosts := []proxy.HostStats{
		{Host: "z.example.com", ActiveConns: 0, LastSeen: now.Add(-time.Second)},
		{Host: "b.example.com", ActiveConns: 1, LastSeen: now.Add(-5 * time.Second)},
		{Host: "a.example.com", ActiveConns: 1, LastSeen: now.Add(-5 * time.Second)},
		{Host: "c.example.com", ActiveConns: 2, LastSeen: now.Add(-10 * time.Second)},
		{Host: "d.example.com", ActiveConns: 0, LastSeen: now},
	}
	if got, want := formatTargetsLine(hosts), "Цели: c.example.com, a.example.com, b.example.com (+2)"; got != want {
		t.Errorf("formatTargetsLine = %q, want %q", got, want)
	}
}

func TestClientCorrelationAndOverflow(t *testing.T) {
	now := time.Date(2026, 11, 25, 15, 0, 0, 0, time.UTC)
	peers := []tsn.PeerInfo{
		{
			HostName:      "offline-old",
			DNSName:       "offline-old.example.ts.net.",
			IPs:           []netip.Addr{netip.MustParseAddr("100.64.0.9")},
			Online:        false,
			LastHandshake: now.Add(-30 * time.Minute),
		},
		{
			HostName: "dual-laptop",
			DNSName:  "dual-laptop.example.ts.net.",
			IPs:      []netip.Addr{netip.MustParseAddr("fd7a:115c:a1e0::2"), netip.MustParseAddr("100.64.0.2")},
			Online:   true,
			CurAddr:  "203.0.113.5:41641",
		},
		{
			HostName: "relay-mac",
			DNSName:  "relay-mac.example.ts.net.",
			IPs:      []netip.Addr{netip.MustParseAddr("100.101.102.103")},
			Online:   true,
			Relay:    "fra",
		},
	}
	stats := proxy.Stats{
		ActiveConns:  1,
		TotalConns:   5,
		LastActivity: now.Add(-10 * time.Second),
		Peers: []proxy.PeerStats{
			// Dual-stack entries for dual-laptop: should merge!
			{IP: "100.64.0.2", ActiveConns: 1, TotalConns: 2, BytesUp: 400, BytesDown: 624, LastSeen: now.Add(-20 * time.Second)},
			{IP: "fd7a:115c:a1e0::2", ActiveConns: 1, TotalConns: 1, BytesUp: 100, BytesDown: 924, LastSeen: now.Add(-5 * time.Second)},
			// Relay peer recently active:
			{IP: "100.101.102.103", ActiveConns: 0, TotalConns: 1, BytesUp: 256, BytesDown: 256, LastSeen: now.Add(-30 * time.Second)},
			// Unmatched proxy IP:
			{IP: "192.0.2.50", ActiveConns: 0, TotalConns: 1, BytesUp: 100, BytesDown: 100, LastSeen: now.Add(-120 * time.Second)},
		},
	}

	v := serverView(serverState{Mode: rules.ModeOn, State: "Running", IPs: "100.64.0.1", Peers: peers, Stats: stats, Now: now})
	if want := "Клиенты: 4 (активны 2, в сети 2) — наведите на IP:"; v.Lines[srvLineClientsHdr] != want {
		t.Fatalf("clients hdr = %q, want %q", v.Lines[srvLineClientsHdr], want)
	}
	if v.SlotIPs[0] != "100.64.0.2" || !strings.HasPrefix(v.SubMenus[0].Title, "🟢 100.64.0.2 — … · активен (2 соед., 2.0 КБ)") {
		t.Errorf("slot0 = ip=%q title=%q", v.SlotIPs[0], v.SubMenus[0].Title)
	}
	if v.SlotIPs[1] != "100.101.102.103" || !strings.Contains(v.SubMenus[1].Title, "Германия") || !strings.Contains(v.SubMenus[1].Title, "недавно (512 Б)") {
		t.Errorf("slot1 = ip=%q title=%q", v.SlotIPs[1], v.SubMenus[1].Title)
	}
	if v.SlotIPs[2] != "192.0.2.50" || !strings.HasPrefix(v.SubMenus[2].Title, "⚫ 192.0.2.50 — … · не в сети") {
		t.Errorf("slot2 = ip=%q title=%q", v.SlotIPs[2], v.SubMenus[2].Title)
	}
	if v.SlotIPs[3] != "100.64.0.9" || !strings.HasPrefix(v.SubMenus[3].Title, "⚫ 100.64.0.9 — не в сети") {
		t.Errorf("slot3 = ip=%q title=%q", v.SlotIPs[3], v.SubMenus[3].Title)
	}
	if v.Overflow != "" {
		t.Errorf("unexpected overflow line %q", v.Overflow)
	}

	// Overflow (> 16 clients).
	var many []tsn.PeerInfo
	for i := 1; i <= 18; i++ {
		many = append(many, tsn.PeerInfo{
			HostName: fmt.Sprintf("peer-%d", i),
			IPs:      []netip.Addr{netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i))},
			Online:   true,
		})
	}
	vo := serverView(serverState{Mode: rules.ModeOn, State: "Running", IPs: "100.64.0.1", Peers: many, Now: now})
	if want := "Клиенты: 18 (активны 0, в сети 18) — наведите на IP:"; vo.Lines[srvLineClientsHdr] != want {
		t.Errorf("overflow hdr = %q, want %q", vo.Lines[srvLineClientsHdr], want)
	}
	if want := "  … и ещё 2 клиентов"; vo.Overflow != want {
		t.Errorf("overflow more = %q, want %q", vo.Overflow, want)
	}
}

func TestGraceRemaining(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	grace := 75 * time.Second
	if got := graceRemaining(proxy.Stats{ActiveConns: 1, LastActivity: now.Add(-10 * time.Second)}, now, grace); got != 0 {
		t.Errorf("active conns > 0: got %v, want 0", got)
	}
	if got := graceRemaining(proxy.Stats{}, now, grace); got != 0 {
		t.Errorf("zero LastActivity: got %v, want 0", got)
	}
	if got := graceRemaining(proxy.Stats{LastActivity: now.Add(-74 * time.Second)}, now, grace); got != time.Second {
		t.Errorf("74s elapsed: got %v, want 1s", got)
	}
	if got := graceRemaining(proxy.Stats{LastActivity: now.Add(-75 * time.Second)}, now, grace); got != 0 {
		t.Errorf("75s elapsed: got %v, want 0", got)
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
	peers := []tsn.PeerInfo{{HostName: "laptop", IPs: []netip.Addr{netip.MustParseAddr("100.64.0.2")}, Online: true}}
	ctl.update("Running", "", "100.64.0.1", nil, peers, nil, proxy.Stats{})
	if icon, title, _, _, _ := h.snapshot(); icon != ui.IconTGreen || title != "" {
		t.Fatalf("icon=%v title %q", icon, title)
	}

	// Failed peers read keeps last good peers.
	ctl.update("Running", "", "100.64.0.1", nil, nil, errors.New("peers err"), proxy.Stats{})
	h.mu.Lock()
	cHdr := h.lines[srvLineClientsHdr]
	h.mu.Unlock()
	if cHdr != "Клиенты: 1 (активны 0, в сети 1) — наведите на IP:" {
		t.Fatalf("failed peers read lost peers: %q", cHdr)
	}

	ctl.act(rules.ActDisable)
	if got := strings.Join(*calls, " "); got != "setEnabled(false)" {
		t.Fatalf("calls %q, want setEnabled(false) once", got)
	}
	if icon, title, line0, dis, en := h.snapshot(); icon != ui.IconTYellow || title != "" || line0 != "Статус: выключен" || dis || !en {
		t.Fatalf("after Выключить: icon=%v %q %q Выключить shown %v, Включить shown %v", icon, title, line0, dis, en)
	}
	h.mu.Lock()
	tipOff := h.tooltip
	h.mu.Unlock()
	if tipOff != "T — Сервер выключен" {
		t.Fatalf("after Выключить tooltip = %q", tipOff)
	}
	ctl.update("Running", "", "100.64.0.1", nil, peers, nil, proxy.Stats{})
	if icon, title, line0, _, _ := h.snapshot(); icon != ui.IconTYellow || title != "" || line0 != "Статус: выключен" {
		t.Fatalf("a status read turned the off title into icon=%v %q %q", icon, title, line0)
	}

	ctl.act(rules.ActEnable)
	if got := strings.Join(*calls, " "); got != "setEnabled(false) setEnabled(true)" {
		t.Fatalf("calls %q", got)
	}
	if icon, title, line0, dis, en := h.snapshot(); icon != ui.IconTGreen || title != "" || line0 != "Статус: подключён" || !dis || en {
		t.Fatalf("after Включить: icon=%v %q %q Выключить shown %v, Включить shown %v", icon, title, line0, dis, en)
	}
	h.mu.Lock()
	tipOn := h.tooltip
	h.mu.Unlock()
	if tipOn != "T — Сервер готов" {
		t.Fatalf("after Включить tooltip = %q", tipOn)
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

// srvPeer is a peer with the server hostname.
func srvPeer(dns string, online bool, ips ...string) tsn.PeerInfo {
	p := tsn.PeerInfo{HostName: config.ServerHostname, DNSName: dns, Online: online}
	for _, s := range ips {
		p.IPs = append(p.IPs, netip.MustParseAddr(s))
	}
	return p
}

func TestDefaultServerPeer(t *testing.T) {
	other := tsn.PeerInfo{HostName: "other", DNSName: "other.example.ts.net.", IPs: []netip.Addr{netip.MustParseAddr("100.64.0.9")}, Online: true}
	pick := func(peers ...tsn.PeerInfo) (string, bool) {
		p, ok := defaultServerPeer(peers)
		return p.DNSName, ok
	}
	if _, ok := pick(); ok {
		t.Error("no peers: found one")
	}
	if _, ok := pick(other); ok {
		t.Error("no server peer: found one")
	}
	one := srvPeer("claude-tunnel-server.example.ts.net.", false, "100.101.102.103")
	if got, ok := pick(other, one); !ok || got != one.DNSName {
		t.Errorf("one: %q %v", got, ok)
	}

	offline := srvPeer("claude-tunnel-server-1.example.ts.net.", false, "100.64.0.1")
	online := srvPeer("claude-tunnel-server-2.example.ts.net.", true, "100.64.0.2")
	for _, peers := range [][]tsn.PeerInfo{{offline, online, other}, {other, online, offline}} {
		if got, _ := pick(peers...); got != online.DNSName {
			t.Errorf("offline and online: %q, want the online one", got)
		}
	}

	low := srvPeer("claude-tunnel-server-1.example.ts.net.", true, "100.64.0.1")
	high := srvPeer("claude-tunnel-server-2.example.ts.net.", true, "100.64.0.2")
	for _, peers := range [][]tsn.PeerInfo{{low, high}, {high, low}} {
		if got, _ := pick(peers...); got != low.DNSName {
			t.Errorf("two online: %q, want the lowest DNS name", got)
		}
	}

	noIPs := srvPeer("claude-tunnel-server-0.example.ts.net.", true)
	if got, ok := pick(noIPs, offline); !ok || got != offline.DNSName {
		t.Errorf("candidate without IPs: %q %v, want it skipped", got, ok)
	}
	if _, ok := pick(noIPs); ok {
		t.Error("a server peer without IPs was picked")
	}
}

func TestDialAddr(t *testing.T) {
	other := tsn.PeerInfo{HostName: "other", DNSName: "other.example.ts.net.", IPs: []netip.Addr{netip.MustParseAddr("100.64.0.9")}, Online: true}
	peers := []tsn.PeerInfo{other, srvPeer("claude-tunnel-server-1.example.ts.net.", true, "100.101.102.103")}
	cases := []struct {
		name   string
		source int
		addr   string
		peers  []tsn.PeerInfo
		want   string
	}{
		{"flag: as given", rules.AddrFromFlag, "100.64.0.1:8443", peers, "100.64.0.1:8443"},
		{"file: as baked", rules.AddrFromFile, "100.64.0.2:8443", peers, "100.64.0.2:8443"},
		{"default: the server peer", rules.AddrDefault, config.DefaultServerAddr, peers, "100.101.102.103:8443"},
		{"default, no server peer", rules.AddrDefault, config.DefaultServerAddr, peers[:1], config.DefaultServerAddr},
		{"default, no peers", rules.AddrDefault, config.DefaultServerAddr, nil, config.DefaultServerAddr},
		{"default, IPv6 only", rules.AddrDefault, config.DefaultServerAddr,
			[]tsn.PeerInfo{srvPeer("claude-tunnel-server.example.ts.net.", true, "fd7a:115c:a1e0::9")}, "[fd7a:115c:a1e0::9]:8443"},
	}
	for _, c := range cases {
		if got := dialAddr(c.source, c.addr, c.peers); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestReportInput(t *testing.T) {
	r := checkResult{StateErr: "tunnel not running", PAC: []status.ServicePAC{{Service: "Wi-Fi", State: status.PACOther}}, SitesChecked: true}
	in := reportInput(r, reportMeta{Version: "0.2.0"}, []string{"log"})
	if in.TSState != "ошибка: tunnel not running" || len(in.PAC) != 1 || in.PAC[0].State != report.PACOther || in.Version != "0.2.0" || in.LogTail[0] != "log" {
		t.Fatalf("%+v", in)
	}
}

type fakeEnvRunner struct {
	mu  sync.Mutex
	env map[string]string
}

func (f *fakeEnvRunner) Run(name string, args ...string) ([]byte, error) {
	if name != "/bin/launchctl" {
		return nil, fmt.Errorf("unexpected command %s %v", name, args)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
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
	return nil, fmt.Errorf("unexpected launchctl args %v", args)
}

func TestClientToggleApp(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	appsPath := filepath.Join(stateDir, appcfg.AppsFileName)
	home := filepath.Join(tmp, "home")
	codexDir := filepath.Join(home, ".codex")
	geminiDir := filepath.Join(home, ".gemini")
	agDir := filepath.Join(home, "Library", "Application Support", "Antigravity", "User")
	claudeDir := filepath.Join(home, ".claude")
	for _, d := range []string{stateDir, codexDir, geminiDir, agDir, claudeDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	installedPath := filepath.Join(stateDir, "installed.json")
	if err := os.WriteFile(installedPath, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	codexCfg := filepath.Join(codexDir, "config.toml")
	if err := os.WriteFile(codexCfg, []byte("model = \"o3\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	geminiEnv := filepath.Join(geminiDir, ".env")
	if err := os.WriteFile(geminiEnv, []byte("GEMINI_API_KEY=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	agCfg := filepath.Join(agDir, "settings.json")
	if err := os.WriteFile(agCfg, []byte("{\"editor.fontSize\": 14}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	claudeSettings := filepath.Join(claudeDir, "settings.json")
	if err := os.WriteFile(claudeSettings, []byte(`{"model":"opus"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	h := newFakeHandle()
	envRunner := &fakeEnvRunner{env: make(map[string]string)}
	zshEnv := filepath.Join(home, ".zshenv")
	c := &client{
		allowed:  true,
		appsPath: appsPath,
		mask:     rules.AppDefault,
		h:        h,
		runner:   envRunner,
		paths: sysconf.Paths{
			Settings:            claudeSettings,
			CodexConfig:         codexCfg,
			GeminiEnv:           geminiEnv,
			AntigravitySettings: agCfg,
			ZshEnv:              zshEnv,
			BackupDir:           filepath.Join(stateDir, "backup"),
			Installed:           installedPath,
			ServerStateDir:      filepath.Join(home, "Library", "Application Support", "ClaudeTunnelServer"),
		},
	}
	c.syncAppConfigs(c.currentMask())

	// Initially Chrome is OFF, Codex & Gemini & Antigravity & Claude are ON.
	if b, err := os.ReadFile(codexCfg); err != nil || !strings.Contains(string(b), "respect_system_proxy = true") {
		t.Fatalf("codex not enabled on sync: %v\n%s", err, b)
	}
	if b, err := os.ReadFile(geminiEnv); err != nil || !strings.Contains(string(b), "HTTPS_PROXY="+config.ClientProxyURL) {
		t.Fatalf("gemini not enabled on sync: %v\n%s", err, b)
	}
	if b, err := os.ReadFile(agCfg); err != nil || !strings.Contains(string(b), config.ClientProxyURL) || !strings.Contains(string(b), `"override"`) {
		t.Fatalf("antigravity not enabled on sync: %v\n%s", err, b)
	}
	if runtime.GOOS == "darwin" {
		if b, err := os.ReadFile(zshEnv); err != nil || !strings.Contains(string(b), config.ClientProxyURL) {
			t.Fatalf("zshenv not enabled on sync: %v\n%s", err, b)
		}
		if envRunner.env["HTTPS_PROXY"] != config.ClientProxyURL {
			t.Fatalf("launchctl HTTPS_PROXY not set on sync: %+v", envRunner.env)
		}
	}

	// Toggle Antigravity OFF -> removes http.proxy and restores settings.json + env proxy.
	c.toggleApp(togAntigravity)
	wantMask := rules.AppDefault &^ rules.AppAntigravity
	if got := c.currentMask(); got != wantMask {
		t.Fatalf("mask after antigravity off = %d, want %d", got, wantMask)
	}
	if b, _ := os.ReadFile(agCfg); strings.Contains(string(b), "http.proxy") || !strings.Contains(string(b), "editor.fontSize") {
		t.Fatalf("antigravity config not restored after toggle off:\n%s", b)
	}
	if runtime.GOOS == "darwin" {
		if _, err := os.Stat(zshEnv); !os.IsNotExist(err) {
			t.Fatalf("zshenv not removed after antigravity off: %v", err)
		}
		if len(envRunner.env) != 0 {
			t.Fatalf("launchctl env not cleared after antigravity off: %+v", envRunner.env)
		}
	}
	c.toggleApp(togAntigravity)
	if b, _ := os.ReadFile(agCfg); !strings.Contains(string(b), config.ClientProxyURL) {
		t.Fatalf("antigravity config not re-applied after toggle on:\n%s", b)
	}
	if runtime.GOOS == "darwin" {
		if b, err := os.ReadFile(zshEnv); err != nil || !strings.Contains(string(b), config.ClientProxyURL) {
			t.Fatalf("zshenv not re-applied after toggle on: %v\n%s", err, b)
		}
		if envRunner.env["HTTPS_PROXY"] != config.ClientProxyURL {
			t.Fatalf("launchctl HTTPS_PROXY not re-applied after toggle on: %+v", envRunner.env)
		}
	}

	// Toggle Chrome ON.
	c.toggleApp(togChrome)
	h.mu.Lock()
	chromeChecked := h.toggles[togChrome]
	h.mu.Unlock()
	if !chromeChecked {
		t.Fatal("fakeHandle toggle Chrome not checked")
	}
	wantMask = rules.AppDefault | rules.AppChrome
	if got := c.currentMask(); got != wantMask {
		t.Fatalf("mask = %d, want %d", got, wantMask)
	}
	saved, err := appcfg.LoadMask(appsPath)
	if err != nil || saved != wantMask {
		t.Fatalf("saved mask = %d, %v; want %d", saved, err, wantMask)
	}

	// Toggle Codex OFF -> restores codex config.toml and updates apps.json.
	c.toggleApp(togCodex)
	h.mu.Lock()
	codexChecked := h.toggles[togCodex]
	h.mu.Unlock()
	if codexChecked {
		t.Fatal("fakeHandle toggle Codex still checked")
	}
	wantMask &^= rules.AppCodex
	if got := c.currentMask(); got != wantMask {
		t.Fatalf("mask after codex off = %d, want %d", got, wantMask)
	}
	if saved, err := appcfg.LoadMask(appsPath); err != nil || saved != wantMask {
		t.Fatalf("saved mask = %d, %v; want %d", saved, err, wantMask)
	}
	if b, _ := os.ReadFile(codexCfg); strings.Contains(string(b), "respect_system_proxy") {
		t.Fatalf("codex config not restored after toggle off:\n%s", b)
	}

	// Toggle Firefox ON.
	c.toggleApp(togFirefox)
	h.mu.Lock()
	firefoxChecked := h.toggles[togFirefox]
	h.mu.Unlock()
	if !firefoxChecked {
		t.Fatal("fakeHandle toggle Firefox not checked")
	}
	wantMask |= rules.AppFirefox
	if got := c.currentMask(); got != wantMask {
		t.Fatalf("mask after firefox on = %d, want %d", got, wantMask)
	}
	if saved, err := appcfg.LoadMask(appsPath); err != nil || saved != wantMask {
		t.Fatalf("saved mask after firefox on = %d, %v; want %d", saved, err, wantMask)
	}

	// Toggle Orca OFF and back ON.
	c.toggleApp(togOrca)
	wantMask &^= rules.AppOrca
	if got := c.currentMask(); got != wantMask {
		t.Fatalf("mask after orca off = %d, want %d", got, wantMask)
	}
	if saved, err := appcfg.LoadMask(appsPath); err != nil || saved != wantMask {
		t.Fatalf("saved mask after orca off = %d, %v; want %d", saved, err, wantMask)
	}
	c.toggleApp(togOrca)
	wantMask |= rules.AppOrca
	if got := c.currentMask(); got != wantMask {
		t.Fatalf("mask after orca on = %d, want %d", got, wantMask)
	}

	// Out-of-bounds index is a safe no-op.
	c.toggleApp(-1)
	c.toggleApp(numToggles)
	if c.currentMask() != wantMask {
		t.Fatal("out-of-bounds toggle changed mask")
	}
}

func TestServerSubMenuGeoAndDetails(t *testing.T) {
	now := time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)
	peers := []tsn.PeerInfo{
		{
			HostName: "macbook",
			OS:       "macOS",
			UserName: "Alice",
			IPs:      []netip.Addr{netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd7a:115c:a1e0::2")},
			Online:   true,
			CurAddr:  "203.0.113.10:41641",
		},
		{
			HostName: "iphone",
			OS:       "iOS",
			IPs:      []netip.Addr{netip.MustParseAddr("100.64.0.9")},
			Online:   true,
			Relay:    "sao",
		},
	}
	stats := proxy.Stats{
		ActiveConns:  1,
		TotalConns:   10,
		LastActivity: now.Add(-5 * time.Second),
		Peers: []proxy.PeerStats{
			{
				IP:          "100.64.0.2",
				ActiveConns: 1,
				TotalConns:  8,
				BytesUp:     1024,
				BytesDown:   2048,
				FirstSeen:   now.Add(-2 * time.Hour),
				LastSeen:    now.Add(-5 * time.Second),
				Hosts: []proxy.HostStats{
					{Host: "claude.ai", ActiveConns: 1, TotalConns: 5, LastSeen: now},
					{Host: "chatgpt.com", TotalConns: 3, LastSeen: now.Add(-time.Minute)},
				},
			},
			{
				IP:           "100.64.0.9",
				BlockedConns: 4,
				FirstSeen:    now.Add(-time.Hour),
				LastBlocked:  now.Add(-10 * time.Second),
			},
		},
	}
	acl := map[string]clientacl.Entry{
		"100.64.0.2": {IP: "100.64.0.2", Label: "Work Mac"},
		"100.64.0.9": {IP: "100.64.0.9", Blocked: true},
	}
	geo := map[string]geoip.Info{
		"203.0.113.10": {
			IP:          "203.0.113.10",
			CountryCode: "BR",
			CountryName: "Бразилия",
			Flag:        "🇧🇷",
			City:        "Florianopolis",
			Org:         "AS456 Net",
			Source:      "geoip",
		},
	}
	selfGeo := &geoip.Info{
		IP:          "198.51.100.1",
		CountryCode: "US",
		CountryName: "США",
		Flag:        "🇺🇸",
		City:        "Miami",
		Source:      "geoip",
	}

	v := serverView(serverState{
		Mode:    rules.ModeOn,
		State:   "Running",
		IPs:     "100.64.0.1",
		Peers:   peers,
		Stats:   stats,
		ACL:     acl,
		Geo:     geo,
		SelfGeo: selfGeo,
		Now:     now,
	})
	if v.Lines[srvLineExit] != "Выход сервера: 198.51.100.1 · 🇺🇸 США, Miami" {
		t.Fatalf("srvLineExit = %q", v.Lines[srvLineExit])
	}
	if !v.ShowUnblockAll {
		t.Fatal("ShowUnblockAll = false, want true")
	}
	if v.Lines[srvLineClientsHdr] != "Клиенты: 2 (активны 1, в сети 2, откл. 1) — наведите на IP:" {
		t.Fatalf("clients hdr = %q", v.Lines[srvLineClientsHdr])
	}
	// Slot 0: active labeled Mac.
	s0 := v.SubMenus[0]
	if s0.Title != "🟢 100.64.0.2 (Work Mac) — 🇧🇷 Бразилия · активен (1 соед., 3.0 КБ)" {
		t.Fatalf("s0.Title = %q", s0.Title)
	}
	if !strings.Contains(s0.Lines[2], "🇧🇷 Бразилия, Florianopolis") || !strings.Contains(s0.Lines[3], "203.0.113.10 (AS456 Net) · напрямую P2P") {
		t.Fatalf("s0 geo/link lines = %q", s0.Lines)
	}
	if s0.Lines[6] != "Сайты клиента: claude.ai, chatgpt.com" {
		t.Fatalf("s0 hosts line = %q", s0.Lines[6])
	}
	if s0.Actions[srvSubActDisconnect].Disabled {
		t.Fatal("disconnect disabled for active peer")
	}
	// Slot 1: blocked DERP relay iPhone.
	s1 := v.SubMenus[1]
	if s1.Title != "⛔ 100.64.0.9 — 🇧🇷 Бразилия · ОТКЛЮЧЁН" {
		t.Fatalf("s1.Title = %q", s1.Title)
	}
	if s1.Lines[0] != "Статус: ⛔ Доступ отключён (отклонено попыток: 4)" {
		t.Fatalf("s1 status = %q", s1.Lines[0])
	}
	if s1.Lines[2] != "Откуда: 🇧🇷 Сан-Паулу, Бразилия (через реле DERP sao)" {
		t.Fatalf("s1 where = %q", s1.Lines[2])
	}
	if s1.Actions[srvSubActToggleBlock].Title != "✅ Включить доступ (разрешить)" || !s1.Actions[srvSubActDisconnect].Disabled {
		t.Fatalf("s1 actions = %+v", s1.Actions)
	}
}

func TestServerCtlBlockDisconnectLabelCopyAndUnblockAll(t *testing.T) {
	dir := t.TempDir()
	acl, err := clientacl.Load(filepath.Join(dir, clientacl.FileName))
	if err != nil {
		t.Fatal(err)
	}
	h := newFakeHandle()
	var closedTargets []string
	var copied string
	var promptReply string
	var promptOK bool
	var ctl *serverCtl
	ctl = &serverCtl{
		setEnabled: func(bool) {},
		closePeer: func(ips ...string) int {
			// Verify s.mu is NOT held during closePeer.
			_ = ctl.currentMode()
			closedTargets = append([]string(nil), ips...)
			return len(ips)
		},
		acl: acl,
		prompt: func(title, message, def string) (string, bool) {
			_ = ctl.currentMode()
			return promptReply, promptOK
		},
		copyText: func(text string) error {
			_ = ctl.currentMode()
			copied = text
			return nil
		},
		unload: func() error { return nil },
		quit:   func() {},
		logf:   func(string, ...any) {},
		mode:   rules.ModeOn,
		ips:    "100.64.0.1",
	}
	ctl.setHandle(h)
	peers := []tsn.PeerInfo{
		{
			HostName: "laptop",
			IPs:      []netip.Addr{netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("fd7a:115c:a1e0::2")},
			Online:   true,
		},
	}
	stats := proxy.Stats{
		Peers: []proxy.PeerStats{{IP: "100.64.0.2", ActiveConns: 2, TotalConns: 2}},
	}
	ctl.update("Running", "", "100.64.0.1", nil, peers, nil, stats)

	// Disconnect action.
	ctl.subMenuAction(0, srvSubActDisconnect)
	if len(closedTargets) < 2 || closedTargets[0] != "100.64.0.2" {
		t.Fatalf("disconnect closedTargets = %v", closedTargets)
	}

	// Copy card action.
	ctl.subMenuAction(0, srvSubActCopy)
	if !strings.Contains(copied, "IP: 100.64.0.2") {
		t.Fatalf("copied card = %q", copied)
	}

	// Label prompt: cancel leaves empty, save stores label.
	promptOK, promptReply = false, "ignored"
	ctl.subMenuAction(0, srvSubActLabel)
	if acl.Snapshot()["100.64.0.2"].Label != "" {
		t.Fatal("cancelled prompt saved label")
	}
	promptOK, promptReply = true, "My Laptop"
	ctl.subMenuAction(0, srvSubActLabel)
	if acl.Snapshot()["100.64.0.2"].Label != "My Laptop" {
		t.Fatalf("label not saved: %+v", acl.Snapshot())
	}

	// Block toggles dual-stack ACL, calls closePeer, shows UnblockAll.
	closedTargets = nil
	ctl.subMenuAction(0, srvSubActToggleBlock)
	if !acl.IsBlocked("100.64.0.2") || !acl.IsBlocked("fd7a:115c:a1e0::2") {
		t.Fatal("dual-stack block failed via subMenuAction")
	}
	if len(closedTargets) < 2 {
		t.Fatalf("block did not close dual-stack IPs: %v", closedTargets)
	}
	h.mu.Lock()
	unblockVis := h.visible[srvActUnblockAll]
	h.mu.Unlock()
	if !unblockVis {
		t.Fatal("srvActUnblockAll not shown after block")
	}

	// UnblockAll clears block, preserves label, hides srvActUnblockAll.
	ctl.unblockAll()
	if acl.IsBlocked("100.64.0.2") || acl.Snapshot()["100.64.0.2"].Label != "My Laptop" {
		t.Fatalf("unblockAll state wrong: %+v", acl.Snapshot())
	}
	h.mu.Lock()
	unblockVisAfter := h.visible[srvActUnblockAll]
	h.mu.Unlock()
	if unblockVisAfter {
		t.Fatal("srvActUnblockAll still visible after unblockAll")
	}

	// Clear label via empty prompt.
	promptOK, promptReply = true, ""
	ctl.subMenuAction(0, srvSubActLabel)
	if len(acl.Snapshot()) != 0 {
		t.Fatalf("empty label did not clean ACL entry: %+v", acl.Snapshot())
	}
}

func TestBridgeViewAndServerCtl(t *testing.T) {
	// 1. Client viewOf with active bridge & offline Tailscale server.
	v := viewOf(checkResult{
		State:        "Starting",
		TunnelOK:     true,
		ActiveBridge: "Yandex Cloud",
		V4Blocked:    true,
		V6Blocked:    true,
		ExitIP:       "198.51.100.1",
		Country:      "US",
	})
	if v.Lines[lineTunnel] != "Туннель: подключён (мост: Yandex Cloud)" {
		t.Fatalf("lineTunnel = %q", v.Lines[lineTunnel])
	}
	if v.Lines[lineServer] != "Сервер дома: в сети (через мост)" {
		t.Fatalf("lineServer = %q", v.Lines[lineServer])
	}

	// 2. Server view: bridge line, copy action visibility, and GeoIP for unmatched public IP.
	now := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)
	sv := serverView(serverState{
		Mode:  rules.ModeOn,
		State: "Running",
		IPs:   "100.64.0.1",
		Stats: proxy.Stats{
			Peers: []proxy.PeerStats{
				{IP: "203.0.113.77", ActiveConns: 1, TotalConns: 3, BytesUp: 1024, BytesDown: 2048, LastSeen: now},
			},
		},
		Geo: map[string]geoip.Info{
			"203.0.113.77": {
				IP:          "203.0.113.77",
				CountryCode: "RU",
				CountryName: "Россия",
				Flag:        "🇷🇺",
				City:        "Москва",
				Org:         "AS123 Bridge ISP",
				Source:      "geoip",
			},
		},
		Bridges: []bridge.BridgeStatus{
			{Name: "Yandex Cloud", Ready: 4, Connected: true},
			{Name: "VK Cloud", Ready: 0, Connected: false},
		},
		Now: now,
	})
	if sv.Lines[srvLineBridges] != "Мосты РФ: Yandex Cloud (4 гот.), VK Cloud (переподкл.)" {
		t.Fatalf("srvLineBridges = %q", sv.Lines[srvLineBridges])
	}
	if !sv.ShowCopyBridges {
		t.Fatal("expected ShowCopyBridges == true")
	}
	if !strings.Contains(sv.SubMenus[0].Title, "🇷🇺 Россия") || !strings.Contains(sv.SubMenus[0].Lines[3], "через мост HTTPS") {
		t.Fatalf("unmatched public IP submenu = %+v", sv.SubMenus[0])
	}

	// 3. serverCtl.addBridge auto-connects from clipboard, auto-discovers via yc, ignores non-bridge URLs, and reuses secrets.
	dir := t.TempDir()
	h := newFakeHandle()
	pool := bridge.NewProviderPool(nil, nil, nil, nil)
	defer pool.Close()

	var copied string
	var prompts int
	var clipVal string
	var discURL string
	ctl := &serverCtl{
		setEnabled:  func(bool) {},
		bridgePool:  pool,
		bridgesFile: filepath.Join(dir, bridge.FileName),
		headless:    true,
		mode:        rules.ModeOn,
		ips:         "100.64.0.1",
		pasteText:   func() (string, error) { return clipVal, nil },
		discoverBridge: func(context.Context) (string, error) {
			if discURL == "" {
				return "", errors.New("not found")
			}
			return discURL, nil
		},
		copyText: func(s string) error { copied = s; return nil },
		prompt: func(_, _, def string) (string, bool) {
			prompts++
			return "https://app.containers.vk.ru", true
		},
	}
	ctl.setHandle(h)

	// Step A: Yandex container URL in clipboard auto-connects WITHOUT invoking prompt.
	clipVal = "https://bba1.containers.yandexcloud.net"
	ctl.addBridge()
	if prompts != 0 {
		t.Fatalf("auto-bridge from clipboard should not prompt, got prompts=%d", prompts)
	}
	saved, err := bridge.LoadFile(filepath.Join(dir, bridge.FileName))
	if err != nil || len(saved) != 1 || saved[0].Name != "Yandex Cloud" || len(saved[0].Secret) < 16 {
		t.Fatalf("saved bridges after first add = (%+v, %v)", saved, err)
	}
	if !strings.Contains(copied, "BRIDGE_SECRET="+saved[0].Secret) || !strings.Contains(copied, "ctbridge://") {
		t.Fatalf("copied memo missing secret/link: %q", copied)
	}

	// Step B: Generic non-bridge URL in clipboard (https://github.com/foo) must NOT auto-connect; uses discoverBridge when available without prompt.
	clipVal = "https://github.com/example/repo"
	if isAutoBridgeClipboard(clipVal) {
		t.Fatal("github URL mistakenly accepted by isAutoBridgeClipboard")
	}
	discURL = "https://auto123.containers.yandexcloud.net"
	ctl.addBridge()
	if prompts != 0 {
		t.Fatalf("discoverBridge auto-connect should not prompt, got prompts=%d", prompts)
	}
	savedDisc, err := bridge.LoadFile(filepath.Join(dir, bridge.FileName))
	if err != nil || len(savedDisc) != 2 || savedDisc[1].URL != discURL || savedDisc[1].Secret != saved[0].Secret {
		t.Fatalf("saved bridges after discoverBridge = (%+v, %v)", savedDisc, err)
	}

	// Step C: When neither clipboard nor discoverBridge yields a container, prompt runs and reuses secret.
	discURL = ""
	ctl.addBridge()
	if prompts != 1 {
		t.Fatalf("expected 1 prompt fallback, got %d", prompts)
	}
	saved2, err := bridge.LoadFile(filepath.Join(dir, bridge.FileName))
	if err != nil || len(saved2) != 3 || saved2[2].Name != "VK Cloud" || saved2[2].Secret != saved[0].Secret {
		t.Fatalf("saved bridges after prompt add = (%+v, %v)", saved2, err)
	}

	// Step D: ctbridge:// share link in clipboard auto-connects too.
	copied = ""
	ctl.copyBridges()
	parsedLink, err := bridge.ParseInput(copied)
	if err != nil || len(parsedLink) != 3 {
		t.Fatalf("copyBridges roundtrip = (%+v, %v) from %q", parsedLink, err, copied)
	}
	if !isAutoBridgeClipboard(copied) {
		t.Fatal("ctbridge:// share link should match isAutoBridgeClipboard")
	}

	// Also verify pickYandexContainerURL preference order.
	ycJSON := `[{"name":"other-svc","url":"https://other1.containers.yandexcloud.net"},{"name":"ternara-bridge","url":"https://pref2.containers.yandexcloud.net"}]`
	if gotURL, err := pickYandexContainerURL([]byte(ycJSON)); err != nil || gotURL != "https://pref2.containers.yandexcloud.net" {
		t.Fatalf("pickYandexContainerURL = (%q, %v)", gotURL, err)
	}
}

func TestSyncBridgesFromServerE2E(t *testing.T) {
	srvPool := bridge.NewProviderPool(nil, nil, nil, nil)
	defer srvPool.Close()
	srvPool.SetBridges([]bridge.Bridge{{
		Name:    "Yandex Cloud",
		URL:     "https://sync1.containers.yandexcloud.net",
		Secret:  "sync-secret-key-2026",
		Enabled: true,
	}})

	px := &proxy.Server{
		BridgeConfig: func() string {
			link, err := bridge.EncodeShareLink(srvPool.Bridges())
			if err != nil {
				return ""
			}
			return link
		},
	}
	pxLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pxLn.Close()
	go px.Serve(pxLn)

	fwdLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer fwdLn.Close()
	go (&forward.Forwarder{
		Dial: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", pxLn.Addr().String())
		},
		ShouldTunnel: func(net.Addr, string) bool { return true },
	}).Serve(fwdLn)

	dialer := bridge.NewClientDialer(nil)
	bridgesPath := filepath.Join(t.TempDir(), bridge.FileName)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. First sync imports server bridge and writes 0600 bridges.json.
	cnt, upd, ok := syncBridgesFromProxy(ctx, fwdLn.Addr().String(), dialer, bridgesPath, nil)
	if !ok || !upd || cnt != 1 {
		t.Fatalf("first sync = (cnt=%d, upd=%v, ok=%v), want (1, true, true)", cnt, upd, ok)
	}
	if len(dialer.Bridges()) != 1 || dialer.Bridges()[0].URL != "https://sync1.containers.yandexcloud.net" {
		t.Fatalf("dialer bridges = %+v", dialer.Bridges())
	}

	// 2. Identical repeat sync returns updated=false without rewriting.
	cnt2, upd2, ok2 := syncBridgesFromProxy(ctx, fwdLn.Addr().String(), dialer, bridgesPath, nil)
	if !ok2 || upd2 || cnt2 != 1 {
		t.Fatalf("repeat sync = (cnt=%d, upd=%v, ok=%v), want (1, false, true)", cnt2, upd2, ok2)
	}

	// 3. Server adds VK Cloud bridge -> client picks it up automatically.
	srvPool.SetBridges([]bridge.Bridge{
		{Name: "Yandex Cloud", URL: "https://sync1.containers.yandexcloud.net", Secret: "sync-secret-key-2026", Enabled: true},
		{Name: "VK Cloud", URL: "https://sync2.vkcs.ru", Secret: "sync-secret-key-2026", Enabled: true},
	})
	cnt3, upd3, ok3 := syncBridgesFromProxy(ctx, fwdLn.Addr().String(), dialer, bridgesPath, nil)
	if !ok3 || !upd3 || cnt3 != 2 || len(dialer.Bridges()) != 2 {
		t.Fatalf("updated sync = (cnt=%d, upd=%v, ok=%v, len=%d), want (2, true, true, 2)", cnt3, upd3, ok3, len(dialer.Bridges()))
	}
}

func TestFindOldClientPIDsDarwin(t *testing.T) {
	psOut := strings.Join([]string{
		"    1 /sbin/launchd",
		"  200 /Applications/Claude Tunnel.app/Contents/MacOS/claude-tunnel",
		"  201 /Applications/TernaraTunnel.app/Contents/MacOS/claude-tunnel -headless",
		"  202 /usr/local/bin/claude-tunnel -no-system",
		"  203 /Applications/TernaraTunnel Server.app/Contents/MacOS/claude-tunnel-server",
		"  204 /Applications/Claude Tunnel Server.app/Contents/MacOS/claude-tunnel-server",
		"  205 /usr/local/bin/claude-tunnel-bridge -listen :8080",
		"  206 /usr/local/bin/claude-tunnel -mode server",
		"  207 /usr/local/bin/claude-tunnel -mode=server",
		"  208 /Applications/TernaraTunnel.app/Contents/MacOS/claude-tunnel",
		"  209 grep claude-tunnel",
		"  210 /Applications/Claude Tunnel.app/Contents/MacOS/claude-tunnel-helper",
	}, "\n")
	got := findOldClientPIDsDarwin(psOut, 208)
	want := "200,201,202"
	var gotStr []string
	for _, p := range got {
		gotStr = append(gotStr, fmt.Sprintf("%d", p))
	}
	if strings.Join(gotStr, ",") != want {
		t.Fatalf("findOldClientPIDsDarwin = %v, want [%s]", got, want)
	}
}

func TestIsClientExeNameWindows(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"TernaraTunnel.exe", true},
		{`C:\Program Files\TernaraTunnel\TernaraTunnel-0.14.1.exe`, true},
		{`C:\Users\User\Downloads\TernaraTunnel-0.14.0 (1).exe`, true},
		{"Claude Tunnel.exe", true},
		{"claude-tunnel.exe", true},
		{"T.exe", true},
		{"T-0.14.1.exe", true},
		{"T-v0.14.1.exe", true},
		{"T-rex.exe", false},
		{"claude-tunnel-server.exe", false},
		{"TernaraTunnel Server.exe", false},
		{"claude-tunnel-bridge.exe", false},
		{"notepad.exe", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isClientExeNameWindows(tc.name); got != tc.want {
			t.Errorf("isClientExeNameWindows(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestAcquireLockWithTakeover(t *testing.T) {
	fakeLk := &lock.Lock{}
	busyErr := fmt.Errorf("wrap: %w", lock.ErrBusy)

	// 1. Immediate success without eviction.
	var evicts []bool
	lk, taken, err := acquireLockWithTakeover(
		func() (*lock.Lock, error) { return fakeLk, nil },
		true,
		func(force bool) { evicts = append(evicts, force) },
		func(time.Duration) {},
		4*time.Second,
	)
	if err != nil || taken || lk != fakeLk || len(evicts) != 0 {
		t.Fatalf("immediate = (%p, %v, %v, evicts=%v)", lk, taken, err, evicts)
	}

	// 2. allowTakeover=false returns ErrBusy immediately without evict.
	evicts = nil
	lk, taken, err = acquireLockWithTakeover(
		func() (*lock.Lock, error) { return nil, busyErr },
		false,
		func(force bool) { evicts = append(evicts, force) },
		func(time.Duration) {},
		4*time.Second,
	)
	if !errors.Is(err, lock.ErrBusy) || taken || lk != nil || len(evicts) != 0 {
		t.Fatalf("no-takeover = (%p, %v, %v, evicts=%v)", lk, taken, err, evicts)
	}

	// 3. Soft eviction succeeds on 3rd attempt (force=false only).
	attempts := 0
	evicts = nil
	lk, taken, err = acquireLockWithTakeover(
		func() (*lock.Lock, error) {
			attempts++
			if attempts <= 2 {
				return nil, busyErr
			}
			return fakeLk, nil
		},
		true,
		func(force bool) { evicts = append(evicts, force) },
		func(time.Duration) {},
		4*time.Second,
	)
	if err != nil || !taken || lk != fakeLk || len(evicts) != 1 || evicts[0] {
		t.Fatalf("soft takeover = (%p, %v, %v, evicts=%v)", lk, taken, err, evicts)
	}

	// 4. Escalates to evict(true) after 2.5s soft window and succeeds.
	attempts = 0
	evicts = nil
	lk, taken, err = acquireLockWithTakeover(
		func() (*lock.Lock, error) {
			attempts++
			if attempts <= 26 { // 1 initial + 25 soft polls (2.5s)
				return nil, busyErr
			}
			return fakeLk, nil
		},
		true,
		func(force bool) { evicts = append(evicts, force) },
		func(time.Duration) {},
		4*time.Second,
	)
	if err != nil || !taken || lk != fakeLk || len(evicts) != 2 || evicts[0] || !evicts[1] {
		t.Fatalf("force escalation = (%p, %v, %v, evicts=%v)", lk, taken, err, evicts)
	}

	// 5. Persistent ErrBusy expires after timeout with soft + force evictions.
	evicts = nil
	_, taken, err = acquireLockWithTakeover(
		func() (*lock.Lock, error) { return nil, busyErr },
		true,
		func(force bool) { evicts = append(evicts, force) },
		func(time.Duration) {},
		4*time.Second,
	)
	if !errors.Is(err, lock.ErrBusy) || taken || len(evicts) != 2 || evicts[0] || !evicts[1] {
		t.Fatalf("timeout = (%v, %v, evicts=%v)", taken, err, evicts)
	}
}

func TestCleanupLegacyClientApp(t *testing.T) {
	appsDir := t.TempDir()
	newExe := filepath.Join(appsDir, "TernaraTunnel.app", "Contents", "MacOS", "claude-tunnel")
	if err := os.MkdirAll(filepath.Dir(newExe), 0o755); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(appsDir, "Claude Tunnel.app", "Contents", "MacOS")
	if err := os.MkdirAll(legacy, 0o755); err != nil {
		t.Fatal(err)
	}
	legacyApp := filepath.Join(appsDir, "Claude Tunnel.app")

	// Running from outside TernaraTunnel.app does NOT remove legacy app.
	outsideExe := filepath.Join(appsDir, "Other.app", "Contents", "MacOS", "claude-tunnel")
	cleanupLegacyClientApp(outsideExe, appsDir, nil)
	if _, err := os.Stat(legacyApp); err != nil {
		t.Fatalf("legacy app deleted when running outside TernaraTunnel.app: %v", err)
	}

	// Running from TernaraTunnel.app removes legacy Claude Tunnel.app.
	cleanupLegacyClientApp(newExe, appsDir, nil)
	if _, err := os.Stat(legacyApp); !os.IsNotExist(err) {
		t.Fatalf("legacy app still exists after cleanup: %v", err)
	}
}
