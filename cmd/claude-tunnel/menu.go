package main

import (
	"net"
	"net/netip"
	"strings"
	"time"

	"claude-tunnel/internal/config"
	"claude-tunnel/internal/report"
	"claude-tunnel/internal/rules"
	"claude-tunnel/internal/status"
	"claude-tunnel/internal/tsn"
	"claude-tunnel/internal/ui"
)

// Client menu status lines.
const (
	lineTunnel = iota
	lineExit
	lineCode
	lineSites
	lineDirect
	lineServer
	lineAlert // hidden unless there is something to fix
	numLines
)

// Client menu actions.
const (
	actReconnect = iota
	actCheck
	actReport
	actInstall // hidden unless the protection is missing
	actUndo
	actQuit
)

// Server menu actions.
const (
	srvActDisable = iota
	srvActEnable  // hidden while the server is on
	srvActQuit
)

const (
	titleOK = "Claude: OK"
	titleNo = "Claude: НЕТ"

	alertRebuild      = "Нужна новая сборка от владельца"
	alertNoProtection = "Защита не установлена"
	reportCopied      = "Отчёт скопирован — вставьте его в сообщение владельцу"
	reportFailed      = "Не удалось скопировать отчёт"

	msgForbiddenHost = "Эта программа для другого ноутбука."
	msgTranslocated  = "Переместите Claude Tunnel в папку «Программы» и откройте снова."
)

// serverPeer is what the client knows about the server node.
type serverPeer struct {
	Found         bool
	Online        bool
	LastHandshake time.Time
	Direct        bool
	Relay         string
}

// checkResult is one run of every client check.
type checkResult struct {
	State    string // tsnet backend state
	StateErr string
	AuthURL  string
	SelfIP   string
	Server   serverPeer

	TunnelOK  bool
	TunnelErr string

	ExitIP  string
	Country string
	ExitErr string

	CodeOK bool

	SitesChecked bool
	PAC          []status.ServicePAC

	V4Blocked bool
	V6Blocked bool

	Seeded            bool
	ProtectionMissing bool
	DaemonPlist       bool
	Installed         bool
}

// menuView is what the client menu shows for one checkResult.
type menuView struct {
	Title       string
	Lines       [numLines]string
	Login       string // login URL to offer, or ""
	ShowInstall bool
}

func word(ok bool, yes, no string) string {
	if ok {
		return yes
	}
	return no
}

// sitesWord is the text of a rules.Sites* code.
func sitesWord(code int) string {
	switch code {
	case rules.SitesYes:
		return "да"
	case rules.SitesNo:
		return "нет"
	}
	return "не проверено"
}

// directWord is the text of a rules.Direct* code; an unknown code reads
// as open.
func directWord(code int) string {
	switch code {
	case rules.DirectClosed:
		return "закрыт"
	case rules.DirectUnchecked:
		return "не проверено"
	}
	return "ОТКРЫТ"
}

// viewOf maps check results to the menu title and lines. The decisions are
// in specs/client_rules.t27; this function only adds the texts. The title
// is "Claude: OK" only when the tunnel works and direct access is blocked.
// "закрыт" needs a working tunnel in the same run: without internet a
// failed direct dial proves nothing.
func viewOf(r checkResult) menuView {
	var v menuView
	v.Title = word(rules.ClientTitleOK(r.TunnelOK, r.V4Blocked, r.V6Blocked), titleOK, titleNo)

	v.Lines[lineTunnel] = "Туннель: " + word(r.TunnelOK, "подключён", "нет")
	if r.ExitIP != "" {
		v.Lines[lineExit] = "Выход: " + r.ExitIP + ", " + r.Country
	} else {
		v.Lines[lineExit] = "Выход: —"
	}
	v.Lines[lineCode] = "Claude Code → туннель: " + word(r.CodeOK, "да", "нет")
	v.Lines[lineSites] = "Сайты Claude → туннель: " + sitesWord(rules.ClientSites(r.SitesChecked, status.AllOurs(r.PAC)))
	v.Lines[lineDirect] = "Прямой доступ к Claude: " + directWord(rules.ClientDirect(r.TunnelOK, r.V4Blocked, r.V6Blocked))
	v.Lines[lineServer] = "Сервер дома: " + word(rules.ClientServerOnline(r.Server.Found, r.Server.Online), "в сети", "не в сети")

	needLogin := r.State == "NeedsLogin"
	bits := rules.ClientAlerts(needLogin, r.Seeded, r.ProtectionMissing)
	var alerts []string
	if bits&rules.AlertRebuild != 0 {
		alerts = append(alerts, alertRebuild)
	}
	if bits&rules.AlertNoProtection != 0 {
		alerts = append(alerts, alertNoProtection)
	}
	v.Lines[lineAlert] = strings.Join(alerts, "; ")
	if rules.ClientShowLogin(needLogin, r.Seeded) {
		v.Login = r.AuthURL
	}
	v.ShowInstall = r.ProtectionMissing
	return v
}

// clientSpec is the client menu. Order must match the act* constants.
func clientSpec(reconnect, check, copyReport, install, undo, quit func()) ui.Spec {
	return ui.Spec{
		Title: titleNo,
		Lines: []string{
			"Туннель: проверка…",
			"Выход: проверка…",
			"Claude Code → туннель: проверка…",
			"Сайты Claude → туннель: проверка…",
			"Прямой доступ к Claude: проверка…",
			"Сервер дома: проверка…",
			"",
		},
		Actions: []ui.Action{
			{Title: "Переподключить", Fn: reconnect},
			{Title: "Проверить", Fn: check},
			{Title: "Скопировать отчёт", Fn: copyReport},
			{Title: "Установить защиту", Fn: install, Hidden: true},
			{Title: "Выключить", Fn: undo},
			{Title: "Выход", Fn: quit},
		},
	}
}

// serverSpec is the server menu. Order must match the srvAct* constants.
// "Выключить" stops serving and "Включить" serves again; the tailnet node
// stays up. "Выход" unloads the server's launchd job and exits, so launchd
// does not start it again until the next login.
func serverSpec(disable, enable, quit func()) ui.Spec {
	return ui.Spec{
		Title: "CTS …",
		Lines: []string{"Статус: запуск…", "Адрес в tailnet: —"},
		Actions: []ui.Action{
			{Title: "Выключить", Fn: disable},
			{Title: "Включить", Fn: enable, Hidden: true},
			{Title: "Выход", Fn: quit},
		},
	}
}

// findServer picks the server node among the peers: by the IP or DNS
// name in serverAddr first, else by the server hostname.
func findServer(peers []tsn.PeerInfo, serverAddr string) serverPeer {
	host := serverAddr
	if h, _, err := net.SplitHostPort(serverAddr); err == nil {
		host = h
	}
	ip, ipErr := netip.ParseAddr(host)
	exact := func(p tsn.PeerInfo) bool {
		if ipErr == nil {
			for _, a := range p.IPs {
				if a == ip {
					return true
				}
			}
			return false
		}
		name := strings.TrimSuffix(p.DNSName, ".")
		first, _, _ := strings.Cut(name, ".")
		return name != "" && (strings.EqualFold(name, host) || strings.EqualFold(first, host))
	}
	pick := func(p tsn.PeerInfo) serverPeer {
		return serverPeer{Found: true, Online: p.Online, LastHandshake: p.LastHandshake, Direct: p.CurAddr != "", Relay: p.Relay}
	}
	for _, p := range peers {
		if exact(p) {
			return pick(p)
		}
	}
	for _, p := range peers {
		if p.HostName == config.ServerHostname {
			return pick(p)
		}
	}
	return serverPeer{}
}

// reportMeta is the fixed part of the report.
type reportMeta struct {
	Time         time.Time
	Version      string
	BuildDate    string
	GOARCH       string
	MacOS        string
	Translocated bool
}

// reportInput turns one check into report input.
func reportInput(r checkResult, m reportMeta, logTail []string) report.Input {
	in := report.Input{
		Time:                m.Time,
		Version:             m.Version,
		BuildDate:           m.BuildDate,
		GOARCH:              m.GOARCH,
		MacOS:               m.MacOS,
		Translocated:        m.Translocated,
		Seeded:              r.Seeded,
		TSState:             r.State,
		TailnetIP:           r.SelfIP,
		ServerFound:         r.Server.Found,
		ServerOnline:        r.Server.Online,
		ServerLastHandshake: r.Server.LastHandshake,
		ServerDirect:        r.Server.Direct,
		ServerRelay:         r.Server.Relay,
		TunnelOK:            r.TunnelOK,
		TunnelErr:           r.TunnelErr,
		ExitIP:              r.ExitIP,
		ExitCountry:         r.Country,
		ExitErr:             r.ExitErr,
		ClaudeCodeSet:       r.CodeOK,
		PACChecked:          r.SitesChecked,
		DirectV4Blocked:     r.V4Blocked,
		DirectV6Blocked:     r.V6Blocked,
		DaemonPlist:         r.DaemonPlist,
		Installed:           r.Installed,
		LogTail:             logTail,
	}
	if r.StateErr != "" {
		in.TSState = "ошибка: " + r.StateErr
	}
	for _, p := range r.PAC {
		in.PAC = append(in.PAC, report.PACEntry{Service: p.Service, State: p.State})
	}
	return in
}
