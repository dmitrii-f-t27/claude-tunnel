package report

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func goodInput() Input {
	return Input{
		Time:                time.Date(2026, 11, 17, 21, 0, 0, 0, time.UTC),
		Version:             "0.2.0",
		BuildDate:           "2026-11-17T20:00Z",
		GOARCH:              "amd64",
		MacOS:               "14.6.1",
		Seeded:              true,
		TSState:             "Running",
		TailnetIP:           "100.64.0.2",
		ServerFound:         true,
		ServerOnline:        true,
		ServerLastHandshake: time.Date(2026, 11, 17, 20, 59, 50, 0, time.UTC),
		ServerRelay:         "zzz",
		TunnelOK:            true,
		ExitIP:              "203.0.113.7",
		ExitCountry:         "XX",
		ClaudeCodeSet:       true,
		PACChecked:          true,
		PAC:                 []PACEntry{{"Wi-Fi", PACOurs}, {"USB LAN", PACOther}, {"iPhone USB", PACNone}},
		DirectV4Blocked:     true,
		DirectV6Blocked:     true,
		DaemonPlist:         true,
		Installed:           true,
		LogTail:             []string{"2026/11/17 20:59:00 client: state dir /Users/x/Library/Application Support/ClaudeTunnel", "2026/11/17 20:59:01 client: system changes applied"},
	}
}

const goldenGood = `Claude Tunnel — отчёт
Время: 2026-11-17 21:00:00 +0000
Версия: 0.2.0, сборка 2026-11-17T20:00Z, amd64, macOS 14.6.1
Запуск из временной папки (App Translocation): нет
Сборка с ключом: да
Tailscale: Running, адрес 100.64.0.2
Сервер: найден, в сети, последнее рукопожатие 2026-11-17 20:59:50 +0000, путь через ретранслятор zzz
Проверка туннеля: работает
Выход: 203.0.113.7, XX
Claude Code → туннель: да
Сайты (PAC): Wi-Fi — наш; USB LAN — чужой; iPhone USB — нет
Прямой доступ IPv4 закрыт: да
Прямой доступ IPv6 закрыт: да
Служба pf (LaunchDaemon): да
installed.json: да
--- журнал, последние 2 строк ---
2026/11/17 20:59:00 client: state dir /Users/x/Library/Application Support/ClaudeTunnel
2026/11/17 20:59:01 client: system changes applied
`

func TestGoldenReport(t *testing.T) {
	got := Build(goodInput())
	if got != goldenGood {
		gl, wl := strings.Split(got, "\n"), strings.Split(goldenGood, "\n")
		for i := range gl {
			if i >= len(wl) || gl[i] != wl[i] {
				t.Fatalf("line %d:\n got: %q\nwant: %q", i+1, gl[i], wl[min(i, len(wl)-1)])
			}
		}
		t.Fatalf("report differs:\n%s", got)
	}
}

func TestDirectPathAndMissingServer(t *testing.T) {
	in := goodInput()
	in.ServerDirect = true
	if !strings.Contains(Build(in), "путь прямой") {
		t.Error("direct path not shown")
	}
	in.ServerFound = false
	if !strings.Contains(Build(in), "Сервер: не найден в tailnet") {
		t.Error("missing server not shown")
	}
	in.PACChecked = false
	if !strings.Contains(Build(in), "Сайты (PAC): не проверено") {
		t.Error("unchecked PAC not shown")
	}
}

func TestFailingTunnelReport(t *testing.T) {
	in := goodInput()
	in.TunnelOK = false
	in.TunnelErr = `Get "https://api.anthropic.com/": proxyconnect tcp: dial tcp 127.0.0.1:17890: connect: connection refused`
	in.ExitIP, in.ExitCountry, in.ExitErr = "", "", "нет туннеля"
	got := Build(in)
	for _, want := range []string{
		"Проверка туннеля: не работает: " + in.TunnelErr,
		"Выход: не определён: нет туннеля",
		"Прямой доступ IPv4 закрыт: да (без работающего туннеля это не доказательство)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("report lacks %q:\n%s", want, got)
		}
	}
}

func TestRedact(t *testing.T) {
	secrets := []string{
		"https://login.tailscale.com/a/1a2b3c4d5e6f",
		"tskey-auth-kAbCdEf1CNTRL-0123456789abcdef",
		"nodekey:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"privkey:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
		"aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd29y+/==",
		strings.Repeat("0f", 32),
	}
	for _, s := range secrets {
		line := "2026/11/17 20:00:00 tsnet: To authenticate, visit: " + s + " now"
		got := Redact(line)
		if strings.Contains(got, s) {
			t.Errorf("secret kept: %q", got)
		}
		if !strings.HasPrefix(got, "2026/11/17 20:00:00 tsnet: To authenticate, visit: ") || !strings.HasSuffix(got, " now") {
			t.Errorf("surrounding text lost: %q", got)
		}
	}
	// The same secrets inside a whole report are removed too.
	in := goodInput()
	in.LogTail = secrets
	in.TunnelErr = secrets[0]
	got := Build(in)
	for _, s := range secrets {
		if strings.Contains(got, s) {
			t.Errorf("report keeps %q", s)
		}
	}

	normal := []string{
		"2026/11/17 20:59:00 client: state dir /Users/alice/Library/Application Support/ClaudeTunnel, server 100.101.102.103:8443",
		`check: tunnel: Get "https://api.anthropic.com/": proxyconnect tcp: dial tcp 127.0.0.1:17890: connect: connection refused`,
		"forward: dial tunnel: tsnet: backend in state NeedsLogin",
		"Сайты (PAC): Wi-Fi — наш; USB 10/100 LAN — нет",
		"proxy: 100.64.0.2 CONNECT api.anthropic.com:443 -> 200 160.79.104.10:443",
	}
	for _, l := range normal {
		if got := Redact(l); got != l {
			t.Errorf("normal line changed:\n got: %q\nwant: %q", got, l)
		}
	}
}

func TestSaveAndTail(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Logs", "ClaudeTunnel")
	path := filepath.Join(dir, "report.txt")
	var copied string
	if err := Save(path, "report text", func(s string) error { copied = s; return nil }); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "report text" || copied != "report text" {
		t.Fatalf("file %q, copied %q, %v", data, copied, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	if err := Save(path, "x", func(string) error { return errors.New("no pbcopy") }); err == nil {
		t.Fatal("copy error not returned")
	}

	var lines []string
	for i := 1; i <= 40; i++ {
		lines = append(lines, "line "+string(rune('a'+i%26)))
	}
	logPath := filepath.Join(dir, "client.log")
	os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	got := Tail(logPath, 30)
	if len(got) != 30 || got[0] != lines[10] || got[29] != lines[39] {
		t.Fatalf("Tail = %d lines, first %q, last %q", len(got), got[0], got[len(got)-1])
	}
	if Tail(filepath.Join(dir, "missing.log"), 30) != nil {
		t.Fatal("missing log gave lines")
	}
}

func TestFormatWindowsVersion(t *testing.T) {
	in := goodInput()
	in.MacOS = "Windows 10.0.22631"
	got := Build(in)
	wantLine := "Версия: 0.2.0, сборка 2026-11-17T20:00Z, amd64, Windows 10.0.22631"
	if !strings.Contains(got, wantLine) {
		t.Fatalf("missing Windows line %q in:\n%s", wantLine, got)
	}
	if strings.Contains(got, "macOS Windows") {
		t.Fatalf("unexpected macOS prefix in:\n%s", got)
	}
}

func TestReportRouteBridgesAndRedact(t *testing.T) {
	in := Input{
		Time:      time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC),
		Version:   "0.11.0",
		BuildDate: "2026-12-05T18:00Z",
		GOARCH:    "arm64",
		TunnelOK:  true,
		Route:     "мост: Yandex Cloud",
		Bridges:   []string{"Yandex Cloud (bridge.yandexcloud.net)"},
		LogTail: []string{
			"imported ctbridge://eyJ1cmwiOiJodHRwczovL2EueWFuZGV4Y2xvdWQubmV0In0",
			"Authorization: Bearer super-secret-bridge-token",
			"pasted https://a.yandexcloud.net#super-secret-fragment",
			"pasted wss://bridge.example.com#mysecret",
		},
	}
	got := Build(in)
	if !strings.Contains(got, "Маршрут: мост: Yandex Cloud") {
		t.Fatalf("missing Route line in:\n%s", got)
	}
	if !strings.Contains(got, "Мосты РФ: Yandex Cloud (bridge.yandexcloud.net)") {
		t.Fatalf("missing Bridges line in:\n%s", got)
	}
	for _, secret := range []string{"eyJ1cmwi", "super-secret-bridge-token", "super-secret-fragment", "mysecret"} {
		if strings.Contains(got, secret) {
			t.Fatalf("secret %q leaked in report:\n%s", secret, got)
		}
	}
	for _, want := range []string{"ctbridge://[скрыто]", "Bearer [скрыто]", "[ссылка моста скрыта]"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing redaction marker %q in:\n%s", want, got)
		}
	}
}
