package main

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"claude-tunnel/internal/config"
	"claude-tunnel/internal/proxy"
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

// Client menu app toggles. Order must match clientToggles.
const (
	togChrome = iota
	togAntigravity
	togClaude
	togCodex
	togChatGPT
	togGemini
	numToggles
)

var clientToggles = []struct {
	title string
	bit   uint32
}{
	{title: "Google Chrome", bit: rules.AppChrome},
	{title: "Antigravity", bit: rules.AppAntigravity},
	{title: "Claude", bit: rules.AppClaude},
	{title: "Codex", bit: rules.AppCodex},
	{title: "ChatGPT", bit: rules.AppChatGPT},
	{title: "Gemini", bit: rules.AppGemini},
}

// Server menu actions.
const (
	srvActDisable = iota
	srvActEnable  // hidden while the server is on
	srvActQuit
)

// Server menu status lines.
const (
	srvLineStatus = iota
	srvLineAddr
	srvLineTunnel
	srvLineTargets
	srvLineClientsHdr
	srvLineClient0
	srvLineClient1
	srvLineClient2
	srvLineClient3
	srvLineClient4
	srvLineClient5
	srvLineClientMore
	srvNumLines
	srvMaxClients = srvLineClientMore - srvLineClient0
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

	msgServerPlace   = "Скопируйте «Claude Tunnel Server» в папку «Программы» и откройте оттуда."
	msgServerRunning = "Сервер Claude Tunnel уже работает. Его значок «CTS» — вверху экрана."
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

// clientSpec is the client menu. Order must match the act* and tog* constants.
func clientSpec(initialMask uint32, toggle func(int), reconnect, check, copyReport, install, undo, quit func()) ui.Spec {
	toggles := make([]ui.Toggle, len(clientToggles))
	for i, d := range clientToggles {
		idx := i
		toggles[i] = ui.Toggle{
			Title:   d.title,
			Checked: initialMask&d.bit != 0,
			Fn: func() {
				if toggle != nil {
					toggle(idx)
				}
			},
		}
	}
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
		TogglesHeader: "Через туннель:",
		Toggles:       toggles,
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
		Lines: []string{
			"Статус: запуск…",
			"Адрес в tailnet: —",
			"Туннель: ожидание (нет подключений)",
			"",
			"Клиенты: нет",
			"",
			"",
			"",
			"",
			"",
			"",
			"",
		},
		Actions: []ui.Action{
			{Title: "Выключить", Fn: disable},
			{Title: "Включить", Fn: enable, Hidden: true},
			{Title: "Выход", Fn: quit},
		},
	}
}

type serverState struct {
	Mode  uint32
	State string
	IPs   string
	Err   error
	Peers []tsn.PeerInfo
	Stats proxy.Stats
	Now   time.Time
}

type serverMenuView struct {
	Title        string
	Icon         ui.Icon
	Lines        [srvNumLines]string
	LoginVisible bool
}

type clientRow struct {
	name          string
	ip            string
	online        bool
	activeConns   int
	recent        bool
	totalConns    uint64
	bytesUp       int64
	bytesDown     int64
	lastSeen      time.Time
	lastHandshake time.Time
	curAddr       string
	relay         string
}

func peerDisplayName(p tsn.PeerInfo, fallbackIP string) string {
	if p.HostName != "" {
		return p.HostName
	}
	if p.DNSName != "" {
		name := strings.TrimSuffix(p.DNSName, ".")
		first, _, _ := strings.Cut(name, ".")
		if first != "" {
			return first
		}
	}
	return fallbackIP
}

func peerPrimaryIP(p tsn.PeerInfo) string {
	var first string
	for _, a := range p.IPs {
		u := a.Unmap()
		if first == "" {
			first = u.String()
		}
		if u.Is4() {
			return u.String()
		}
	}
	return first
}

func correlateClients(peers []tsn.PeerInfo, statsPeers []proxy.PeerStats, now time.Time) []clientRow {
	byIP := make(map[string]proxy.PeerStats, len(statsPeers))
	for _, ps := range statsPeers {
		ip := ps.IP
		if a, err := netip.ParseAddr(ip); err == nil {
			ip = a.Unmap().String()
		}
		byIP[ip] = ps
	}
	matched := make(map[string]bool, len(statsPeers))
	rows := make([]clientRow, 0, len(peers)+len(statsPeers))

	for _, p := range peers {
		ip := peerPrimaryIP(p)
		row := clientRow{
			name:          peerDisplayName(p, ip),
			ip:            ip,
			online:        p.Online,
			lastHandshake: p.LastHandshake,
			curAddr:       p.CurAddr,
			relay:         p.Relay,
		}
		for _, a := range p.IPs {
			norm := a.Unmap().String()
			if ps, ok := byIP[norm]; ok && !matched[norm] {
				matched[norm] = true
				row.activeConns += ps.ActiveConns
				row.totalConns += ps.TotalConns
				row.bytesUp += ps.BytesUp
				row.bytesDown += ps.BytesDown
				if ps.LastSeen.After(row.lastSeen) {
					row.lastSeen = ps.LastSeen
				}
			}
		}
		row.recent = row.activeConns == 0 && !row.lastSeen.IsZero() &&
			rules.ServerProxyActive(0, true, elapsedSec(now, row.lastSeen))
		rows = append(rows, row)
	}

	for _, ps := range statsPeers {
		ip := ps.IP
		if a, err := netip.ParseAddr(ip); err == nil {
			ip = a.Unmap().String()
		}
		if matched[ip] {
			continue
		}
		matched[ip] = true
		rows = append(rows, clientRow{
			name:        ip,
			ip:          ip,
			activeConns: ps.ActiveConns,
			recent:      ps.ActiveConns == 0 && !ps.LastSeen.IsZero() && rules.ServerProxyActive(0, true, elapsedSec(now, ps.LastSeen)),
			totalConns:  ps.TotalConns,
			bytesUp:     ps.BytesUp,
			bytesDown:   ps.BytesDown,
			lastSeen:    ps.LastSeen,
		})
	}

	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		aHasActive, bHasActive := a.activeConns > 0, b.activeConns > 0
		if aHasActive != bHasActive {
			return aHasActive
		}
		if a.activeConns != b.activeConns {
			return a.activeConns > b.activeConns
		}
		if a.recent != b.recent {
			return a.recent
		}
		if a.online != b.online {
			return a.online
		}
		aHasTotal, bHasTotal := a.totalConns > 0, b.totalConns > 0
		if aHasTotal != bHasTotal {
			return aHasTotal
		}
		if aHasTotal && !a.lastSeen.Equal(b.lastSeen) {
			return a.lastSeen.After(b.lastSeen)
		}
		if !a.lastHandshake.Equal(b.lastHandshake) {
			return a.lastHandshake.After(b.lastHandshake)
		}
		if a.name != b.name {
			return a.name < b.name
		}
		return a.ip < b.ip
	})
	return rows
}

func formatClientRow(c clientRow) string {
	var b strings.Builder
	b.WriteString("  • ")
	b.WriteString(c.name)
	if c.ip != "" && c.name != c.ip {
		b.WriteString(" (")
		b.WriteString(c.ip)
		b.WriteString(")")
	}
	b.WriteString(" — ")
	switch {
	case c.activeConns > 0:
		fmt.Fprintf(&b, "активен, %d соед.", c.activeConns)
	case c.recent:
		b.WriteString("активен недавно")
	case c.online:
		b.WriteString("в сети")
	default:
		b.WriteString("не в сети")
	}

	if c.online || c.activeConns > 0 || c.recent {
		if c.curAddr != "" {
			b.WriteString(", напрямую")
		} else if c.relay != "" {
			b.WriteString(", relay ")
			b.WriteString(c.relay)
		}
	}
	if c.totalConns > 0 {
		b.WriteString(", ")
		b.WriteString(formatBytes(c.bytesUp + c.bytesDown))
	}
	if c.activeConns == 0 && !c.lastSeen.IsZero() {
		b.WriteString(", посл. ")
		b.WriteString(c.lastSeen.Format("15:04:05"))
	} else if !c.online && c.totalConns == 0 && !c.lastHandshake.IsZero() {
		b.WriteString(", был ")
		b.WriteString(c.lastHandshake.Format("15:04"))
	}
	return b.String()
}

func formatTargetsLine(hosts []proxy.HostStats) string {
	if len(hosts) == 0 {
		return ""
	}
	sorted := append([]proxy.HostStats(nil), hosts...)
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if a.ActiveConns != b.ActiveConns {
			return a.ActiveConns > b.ActiveConns
		}
		if !a.LastSeen.Equal(b.LastSeen) {
			return a.LastSeen.After(b.LastSeen)
		}
		return a.Host < b.Host
	})
	limit := 3
	if len(sorted) < limit {
		limit = len(sorted)
	}
	names := make([]string, limit)
	for i := 0; i < limit; i++ {
		names[i] = sorted[i].Host
	}
	out := "Цели: " + strings.Join(names, ", ")
	if len(sorted) > limit {
		out += fmt.Sprintf(" (+%d)", len(sorted)-limit)
	}
	return out
}

func formatBytes(n int64) string {
	if n < 0 {
		n = 0
	}
	if n < 1024 {
		return fmt.Sprintf("%d Б", n)
	}
	units := []string{"КБ", "МБ", "ГБ", "ТБ"}
	v := float64(n) / 1024
	for i, u := range units {
		if v < 1024 || i == len(units)-1 {
			return fmt.Sprintf("%.1f %s", v, u)
		}
		v /= 1024
	}
	return fmt.Sprintf("%d Б", n)
}

func elapsedSec(now, last time.Time) uint32 {
	if last.IsZero() {
		return 0
	}
	d := now.Sub(last)
	if d <= 0 {
		return 0
	}
	sec := d / time.Second
	if sec > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(sec)
}

func graceRemaining(st proxy.Stats, now time.Time, grace time.Duration) time.Duration {
	if st.ActiveConns > 0 || st.LastActivity.IsZero() || grace <= 0 {
		return 0
	}
	elapsed := now.Sub(st.LastActivity)
	if elapsed < 0 {
		elapsed = 0
	}
	if elapsed >= grace {
		return 0
	}
	return grace - elapsed
}

// serverView is the server menu for a mode, tailnet status, peers, and
// proxy telemetry (specs/server_rules.t27). After a failed read the state
// counts as other.
func serverView(s serverState) serverMenuView {
	var v serverMenuView
	ts := tsStateCode(s.State)
	if s.Err != nil {
		ts = rules.TSOther
	}
	now := s.Now
	if now.IsZero() {
		now = time.Now()
	}
	openConns := uint32(0)
	if s.Stats.ActiveConns > 0 {
		openConns = uint32(s.Stats.ActiveConns)
	}
	active := rules.ServerProxyActive(openConns, !s.Stats.LastActivity.IsZero(), elapsedSec(now, s.Stats.LastActivity))

	switch rules.ServerIcon(s.Mode, ts, active) {
	case rules.IconActive:
		v.Icon = ui.IconCheckGreen
	case rules.IconIdle:
		v.Icon = ui.IconCheckTemplate
	default:
		v.Icon = ui.IconNone
	}

	switch rules.ServerTitle(s.Mode, ts) {
	case rules.TitleOK:
		v.Title = "CTS"
	case rules.TitleOff:
		v.Title = "CTS выкл"
	default:
		v.Title = "CTS ✗"
	}

	switch {
	case rules.ServerStatus(s.Mode, ts) == rules.StatusOff:
		v.Lines[srvLineStatus] = "Статус: выключен"
	case s.Err != nil:
		v.Lines[srvLineStatus] = "Статус: ошибка: " + s.Err.Error()
	default:
		v.Lines[srvLineStatus] = "Статус: " + ruState(s.State)
	}
	v.Lines[srvLineAddr] = "Адрес в tailnet: " + s.IPs

	st := s.Stats
	switch {
	case s.Mode != rules.ModeOn:
		if st.TotalConns > 0 {
			v.Lines[srvLineTunnel] = fmt.Sprintf("Туннель: остановлен (всего %d, ↑%s ↓%s)",
				st.TotalConns, formatBytes(st.BytesUp), formatBytes(st.BytesDown))
		} else {
			v.Lines[srvLineTunnel] = "Туннель: остановлен"
		}
	case active:
		if st.ActiveConns > 0 {
			v.Lines[srvLineTunnel] = fmt.Sprintf("Туннель: активен (%d соед., всего %d, ↑%s ↓%s)",
				st.ActiveConns, st.TotalConns, formatBytes(st.BytesUp), formatBytes(st.BytesDown))
		} else {
			last := "—"
			if !st.LastActivity.IsZero() {
				last = st.LastActivity.Format("15:04:05")
			}
			v.Lines[srvLineTunnel] = fmt.Sprintf("Туннель: активен (всего %d, ↑%s ↓%s, посл. %s)",
				st.TotalConns, formatBytes(st.BytesUp), formatBytes(st.BytesDown), last)
		}
	default:
		if st.TotalConns > 0 {
			last := "—"
			if !st.LastActivity.IsZero() {
				last = st.LastActivity.Format("15:04:05")
			}
			v.Lines[srvLineTunnel] = fmt.Sprintf("Туннель: ожидание (всего %d, ↑%s ↓%s, посл. %s)",
				st.TotalConns, formatBytes(st.BytesUp), formatBytes(st.BytesDown), last)
		} else {
			v.Lines[srvLineTunnel] = "Туннель: ожидание (нет подключений)"
		}
	}

	v.Lines[srvLineTargets] = formatTargetsLine(st.Hosts)

	clients := correlateClients(s.Peers, st.Peers, now)
	if len(clients) == 0 {
		v.Lines[srvLineClientsHdr] = "Клиенты: нет"
	} else {
		onlineCount, activeCount := 0, 0
		for _, c := range clients {
			if c.online {
				onlineCount++
			}
			if c.activeConns > 0 || c.recent {
				activeCount++
			}
		}
		if activeCount > 0 {
			v.Lines[srvLineClientsHdr] = fmt.Sprintf("Клиенты: %d (в сети %d, активны %d)", len(clients), onlineCount, activeCount)
		} else {
			v.Lines[srvLineClientsHdr] = fmt.Sprintf("Клиенты: %d (в сети %d)", len(clients), onlineCount)
		}
		shown := len(clients)
		if shown > srvMaxClients {
			shown = srvMaxClients
		}
		for i := 0; i < shown; i++ {
			v.Lines[srvLineClient0+i] = formatClientRow(clients[i])
		}
		if len(clients) > srvMaxClients {
			v.Lines[srvLineClientMore] = fmt.Sprintf("  … и ещё %d", len(clients)-srvMaxClients)
		}
	}

	v.LoginVisible = rules.ServerShowLogin(s.Mode, ts)
	return v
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

// defaultServerPeer picks the server peer for the default address: a peer
// with the server hostname and at least one tailnet IP. Of several, the
// candidates are taken in DNS-name order and rules.ClientPrefers decides, so
// the first online one wins, else the first one. The peer list comes from a
// map, so its order must not matter.
func defaultServerPeer(peers []tsn.PeerInfo) (tsn.PeerInfo, bool) {
	var cands []tsn.PeerInfo
	for _, p := range peers {
		if p.HostName == config.ServerHostname && len(p.IPs) > 0 {
			cands = append(cands, p)
		}
	}
	if len(cands) == 0 {
		return tsn.PeerInfo{}, false
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].DNSName != cands[j].DNSName {
			return cands[i].DNSName < cands[j].DNSName
		}
		return cands[i].IPs[0].Less(cands[j].IPs[0])
	})
	best := cands[0]
	for _, c := range cands[1:] {
		if rules.ClientPrefers(c.Online, best.Online) {
			best = c
		}
	}
	return best, true
}

// dialAddr is the address the client dials: when rules.ClientDialPeer
// allows it, the first tailnet IP of the default server peer with the
// server port; else serverAddr as it is.
func dialAddr(source int, serverAddr string, peers []tsn.PeerInfo) string {
	p, found := defaultServerPeer(peers)
	if !rules.ClientDialPeer(source, found) {
		return serverAddr
	}
	_, port, err := net.SplitHostPort(config.ServerListenAddr)
	if err != nil {
		return serverAddr
	}
	return net.JoinHostPort(p.IPs[0].String(), port)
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
