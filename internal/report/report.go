// Package report builds the client's diagnostic report: the text the user
// copies from the menu and sends to the owner. Build and Redact are pure;
// the whole report always goes through Redact.
package report

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// PAC states of one network service, as in package status.
const (
	PACOurs  = "ours"
	PACOther = "other"
	PACNone  = "none"
)

// PACEntry is the auto-proxy state of one network service. A foreign URL
// is never part of it.
type PACEntry struct {
	Service string
	State   string // PACOurs, PACOther or PACNone
}

// Input holds only booleans, short strings and times, plus the log tail.
// It never holds the content of settings or state files.
type Input struct {
	Time      time.Time
	Version   string
	BuildDate string
	GOARCH    string
	MacOS     string

	Translocated bool
	Seeded       bool

	TSState   string
	TailnetIP string

	ServerFound         bool
	ServerOnline        bool
	ServerLastHandshake time.Time
	ServerDirect        bool   // a direct WireGuard path (CurAddr set)
	ServerRelay         string // DERP region when not direct

	TunnelOK  bool
	TunnelErr string
	Route     string
	Bridges   []string

	ExitIP      string
	ExitCountry string
	ExitErr     string

	ClaudeCodeSet bool

	PACChecked bool
	PAC        []PACEntry

	DirectV4Blocked bool
	DirectV6Blocked bool

	DaemonPlist bool
	Installed   bool

	LogTail []string
}

func yesNo(b bool) string {
	if b {
		return "да"
	}
	return "нет"
}

func timeText(t time.Time) string {
	if t.IsZero() {
		return "не было"
	}
	return t.Format("2006-01-02 15:04:05 -0700")
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

var pacWords = map[string]string{PACOurs: "наш", PACOther: "чужой", PACNone: "нет"}

// Build returns the redacted report text.
func Build(in Input) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	line("Claude Tunnel — отчёт")
	line("Время: %s", timeText(in.Time))
	osLine := "macOS " + orDash(in.MacOS)
	if strings.HasPrefix(in.MacOS, "Windows ") {
		osLine = in.MacOS
	}
	line("Версия: %s, сборка %s, %s, %s", orDash(in.Version), orDash(in.BuildDate), orDash(in.GOARCH), osLine)
	line("Запуск из временной папки (App Translocation): %s", yesNo(in.Translocated))
	line("Сборка с ключом: %s", yesNo(in.Seeded))
	line("Tailscale: %s, адрес %s", orDash(in.TSState), orDash(in.TailnetIP))

	switch {
	case !in.ServerFound:
		line("Сервер: не найден в tailnet")
	default:
		path := "через ретранслятор " + orDash(in.ServerRelay)
		if in.ServerDirect {
			path = "прямой"
		}
		online := "не в сети"
		if in.ServerOnline {
			online = "в сети"
		}
		line("Сервер: найден, %s, последнее рукопожатие %s, путь %s", online, timeText(in.ServerLastHandshake), path)
	}

	if in.TunnelOK {
		line("Проверка туннеля: работает")
	} else {
		line("Проверка туннеля: не работает: %s", orDash(in.TunnelErr))
	}
	if in.Route != "" {
		line("Маршрут: %s", in.Route)
	}
	if len(in.Bridges) > 0 {
		line("Мосты РФ: %s", strings.Join(in.Bridges, ", "))
	}
	if in.ExitIP != "" {
		line("Выход: %s, %s", in.ExitIP, orDash(in.ExitCountry))
	} else {
		line("Выход: не определён: %s", orDash(in.ExitErr))
	}
	line("Claude Code → туннель: %s", yesNo(in.ClaudeCodeSet))

	if !in.PACChecked {
		line("Сайты (PAC): не проверено")
	} else if len(in.PAC) == 0 {
		line("Сайты (PAC): нет сетевых служб")
	} else {
		var parts []string
		for _, p := range in.PAC {
			w, ok := pacWords[p.State]
			if !ok {
				w = "?"
			}
			parts = append(parts, p.Service+" — "+w)
		}
		line("Сайты (PAC): %s", strings.Join(parts, "; "))
	}

	note := ""
	if !in.TunnelOK {
		note = " (без работающего туннеля это не доказательство)"
	}
	line("Прямой доступ IPv4 закрыт: %s%s", yesNo(in.DirectV4Blocked), note)
	line("Прямой доступ IPv6 закрыт: %s%s", yesNo(in.DirectV6Blocked), note)
	line("Служба pf (LaunchDaemon): %s", yesNo(in.DaemonPlist))
	line("installed.json: %s", yesNo(in.Installed))

	line("--- журнал, последние %d строк ---", len(in.LogTail))
	for _, l := range in.LogTail {
		line("%s", l)
	}
	return Redact(b.String())
}

var redactions = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`https://login\.tailscale\.com/\S*`), "[ссылка входа скрыта]"},
	{regexp.MustCompile(`tskey-[A-Za-z0-9_-]*`), "[ключ скрыт]"},
	{regexp.MustCompile(`(nodekey|privkey):[A-Za-z0-9+/=_-]*`), "$1:[скрыт]"},
	{regexp.MustCompile(`ctbridge://[A-Za-z0-9+/=_-]*`), "ctbridge://[скрыто]"},
	{regexp.MustCompile(`(?i)Bearer\s+\S+`), "Bearer [скрыто]"},
	{regexp.MustCompile(`(?:https?|wss?)://\S+#\S+`), "[ссылка моста скрыта]"},
	{regexp.MustCompile(`[A-Za-z0-9+/=_-]{40,}`), "[скрыто]"},
}

// Redact removes Tailscale login URLs, auth keys, node and private keys,
// and any run of 40 or more base64 or hex characters.
func Redact(s string) string {
	for _, r := range redactions {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

// Tail returns the last n lines of the file at path; nil if it cannot be
// read.
func Tail(path string, n int) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
		if len(lines) > n {
			lines = lines[1:]
		}
	}
	return lines
}

// Save writes text to path (mode 0600) and passes it to copyText, which
// puts it on the clipboard.
func Save(path, text string, copyText func(string) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		return err
	}
	return copyText(text)
}
