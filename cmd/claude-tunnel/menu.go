package main

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"claude-tunnel/internal/bridge"
	"claude-tunnel/internal/clientacl"
	"claude-tunnel/internal/config"
	"claude-tunnel/internal/geoip"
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
	actBridges
	actReport
	actInstall // hidden unless the protection is missing
	actUndo
	actQuit
)

// Client menu app toggles. Order must match clientToggles.
const (
	togChrome = iota
	togComet
	togBrowserClaw
	togBrowserOS
	togBrowserOSNeo
	togFirefox
	togAntigravity
	togOrca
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
	{title: "Comet", bit: rules.AppComet},
	{title: "BrowserClaw", bit: rules.AppBrowserClaw},
	{title: "BrowserOS", bit: rules.AppBrowserOS},
	{title: "BrowserOS neo", bit: rules.AppBrowserOSNeo},
	{title: "Firefox", bit: rules.AppFirefox},
	{title: "Antigravity", bit: rules.AppAntigravity},
	{title: "Orca", bit: rules.AppOrca},
	{title: "Claude", bit: rules.AppClaude},
	{title: "Codex", bit: rules.AppCodex},
	{title: "ChatGPT", bit: rules.AppChatGPT},
	{title: "Gemini", bit: rules.AppGemini},
}

// Server menu actions.
const (
	srvActUnblockAll = iota // hidden unless at least one client is blocked
	srvActAddBridge
	srvActCopyBridges // hidden unless at least one bridge is enabled
	srvActDisable
	srvActEnable // hidden while the server is on
	srvActQuit
)

// Server menu status lines.
const (
	srvLineStatus = iota
	srvLineExit
	srvLineAddr
	srvLineTunnel
	srvLineTargets
	srvLineBridges
	srvLineClientsHdr
	srvNumLines
)

// Server per-IP submenu constants.
const (
	srvMaxClientSlots = 16
	srvSubLines       = 7
)

// Server per-IP submenu actions.
const (
	srvSubActToggleBlock = iota
	srvSubActDisconnect
	srvSubActLabel
	srvSubActCopy
	srvSubNumActions
)

const (
	titleOK = "Claude: OK"
	titleNo = "Claude: НЕТ"

	alertRebuild      = "Нужна новая сборка от владельца"
	alertNoProtection = "Защита не установлена"
	reportCopied      = "Отчёт скопирован — вставьте его в сообщение владельцу"
	reportFailed      = "Не удалось скопировать отчёт"

	msgForbiddenHost = "Эта программа для другого ноутбука."
	msgTranslocated  = "Переместите TernaraTunnel в папку «Программы» и откройте снова."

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

	TunnelOK     bool
	TunnelErr    string
	ActiveBridge string
	Bridges      []string

	ExitIP  string
	Country string
	ExitErr string

	CodeOK bool

	SitesChecked bool
	PAC          []status.ServicePAC

	V4Blocked  bool
	V6Blocked  bool
	InternetOK bool

	Seeded            bool
	ProtectionMissing bool
	DaemonPlist       bool
	Installed         bool
}

// menuView is what the client menu shows for one checkResult.
type menuView struct {
	Icon        ui.Icon
	Title       string
	Tooltip     string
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

// viewOf maps check results to the menu icon, tooltip, and lines. The
// decisions are in specs/client_rules.t27; this function only adds the texts.
// Green ("T — Туннель работает") needs a working tunnel and proven direct IPv4+IPv6
// blocking; "закрыт" needs a working tunnel in the same run.
func viewOf(r checkResult) menuView {
	var v menuView
	v.Title = ""
	switch rules.ClientIcon(r.TunnelOK, r.V4Blocked, r.V6Blocked, r.InternetOK) {
	case rules.ClientIconGreen:
		v.Icon = ui.IconTGreen
		v.Tooltip = "T — Туннель работает"
	case rules.ClientIconYellow:
		v.Icon = ui.IconTYellow
		v.Tooltip = "T — Туннель не работает"
	default:
		v.Icon = ui.IconTGray
		v.Tooltip = "T — Нет интернета"
	}

	if r.TunnelOK && r.ActiveBridge != "" {
		v.Lines[lineTunnel] = "Туннель: подключён (мост: " + r.ActiveBridge + ")"
	} else {
		v.Lines[lineTunnel] = "Туннель: " + word(r.TunnelOK, "подключён", "нет")
	}
	if r.ExitIP != "" {
		v.Lines[lineExit] = "Выход: " + r.ExitIP + ", " + r.Country
	} else {
		v.Lines[lineExit] = "Выход: —"
	}
	v.Lines[lineCode] = "Claude Code → туннель: " + word(r.CodeOK, "да", "нет")
	v.Lines[lineSites] = "Сайты Claude → туннель: " + sitesWord(rules.ClientSites(r.SitesChecked, status.AllOurs(r.PAC)))
	v.Lines[lineDirect] = "Прямой доступ к Claude: " + directWord(rules.ClientDirect(r.TunnelOK, r.V4Blocked, r.V6Blocked))
	if r.TunnelOK && r.ActiveBridge != "" && !rules.ClientServerOnline(r.Server.Found, r.Server.Online) {
		v.Lines[lineServer] = "Сервер дома: в сети (через мост)"
	} else {
		v.Lines[lineServer] = "Сервер дома: " + word(rules.ClientServerOnline(r.Server.Found, r.Server.Online), "в сети", "не в сети")
	}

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

func menuFooter() string   { return "Ternara lab · v" + version }
func serverFooter() string { return menuFooter() + " · Серверная часть" }

// clientSpec is the client menu. Order must match the act* and tog* constants.
func clientSpec(initialMask uint32, toggle func(int), reconnect, check, bridges, copyReport, install, undo, quit func()) ui.Spec {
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
		Icon:    ui.IconTYellow,
		Title:   "",
		Tooltip: "T",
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
			{Title: "Обновить мосты РФ", Fn: bridges},
			{Title: "Скопировать отчёт", Fn: copyReport},
			{Title: "Установить защиту", Fn: install, Hidden: true},
			{Title: "Выключить", Fn: undo},
			{Title: "Выход", Fn: quit},
		},
		Footer: menuFooter(),
	}
}

// serverSpec is the server menu. Order must match the srvAct* and srvSubAct* constants.
// "Выключить" stops serving and "Включить" serves again; the tailnet node
// stays up. "Выход" unloads the server's launchd job and exits, so launchd
// does not start it again until the next login.
func serverSpec(subAction func(slot, act int), unblockAll, addBridge, copyBridges, disable, enable, quit func()) ui.Spec {
	return ui.Spec{
		Icon:    ui.IconTYellow,
		Title:   "",
		Tooltip: "T — Сервер",
		Lines: []string{
			"Статус: запуск…",
			"",
			"Адрес в tailnet: —",
			"Туннель: ожидание (нет подключений)",
			"",
			"Мосты РФ: нет",
			"Клиенты: нет",
		},
		SubMenus: ui.SubMenuSpec{
			Slots:        srvMaxClientSlots,
			LinesPerSlot: srvSubLines,
			Actions: []ui.SubMenuAction{
				{Title: "⛔ Отключить доступ (заблокировать)", Fn: func(slot int) {
					if subAction != nil {
						subAction(slot, srvSubActToggleBlock)
					}
				}},
				{Title: "🔄 Разорвать текущие соединения", Fn: func(slot int) {
					if subAction != nil {
						subAction(slot, srvSubActDisconnect)
					}
				}},
				{Title: "✏️ Задать имя (метку)…", Fn: func(slot int) {
					if subAction != nil {
						subAction(slot, srvSubActLabel)
					}
				}},
				{Title: "📋 Скопировать данные клиента", Fn: func(slot int) {
					if subAction != nil {
						subAction(slot, srvSubActCopy)
					}
				}},
			},
		},
		SubMenusOverflow: true,
		Actions: []ui.Action{
			{Title: "Разрешить всех отключённых", Fn: unblockAll, Hidden: true},
			{Title: "Подключить мост РФ (Yandex / VK)…", Fn: addBridge},
			{Title: "Скопировать ключ мостов для клиента", Fn: copyBridges, Hidden: true},
			{Title: "Выключить", Fn: disable},
			{Title: "Включить", Fn: enable, Hidden: true},
			{Title: "Выход", Fn: quit},
		},
		Footer: serverFooter(),
	}
}

type serverState struct {
	Mode    uint32
	State   string
	IPs     string
	Err     error
	Peers   []tsn.PeerInfo
	Stats   proxy.Stats
	ACL     map[string]clientacl.Entry
	Geo     map[string]geoip.Info
	SelfGeo *geoip.Info
	Bridges []bridge.BridgeStatus
	Now     time.Time
}

type serverMenuView struct {
	Title           string
	Tooltip         string
	Icon            ui.Icon
	Lines           [srvNumLines]string
	LoginVisible    bool
	SubMenus        [srvMaxClientSlots]ui.SubMenuView
	Overflow        string
	ShowUnblockAll  bool
	ShowCopyBridges bool
	SlotIPs        [srvMaxClientSlots]string
	SlotAllIPs     [srvMaxClientSlots][]string
	SlotLabels     [srvMaxClientSlots]string
	SlotBlocked    [srvMaxClientSlots]bool
	SlotCards      [srvMaxClientSlots]string
}

type clientRow struct {
	name              string
	ip                string
	allIPs            []string
	os                string
	userName          string
	userLogin         string
	online            bool
	activeConns       int
	recent            bool
	totalConns        uint64
	blockedConns      uint64
	bytesUp           int64
	bytesDown         int64
	firstSeen         time.Time
	lastSeen          time.Time
	lastBlocked       time.Time
	lastHandshake     time.Time
	tailscaleLastSeen time.Time
	curAddr           string
	relay             string
	publicIP          string
	geo               *geoip.Info
	geoPending        bool
	blocked           bool
	label             string
	hosts             []proxy.HostStats
	stateCode         uint32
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

func normalizeMenuIP(raw string) string {
	s := strings.TrimSpace(raw)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return s
}

func uniqueIPs(lists ...[]string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, list := range lists {
		for _, raw := range list {
			n := normalizeMenuIP(raw)
			if n == "" {
				continue
			}
			if _, ok := seen[n]; ok {
				continue
			}
			seen[n] = struct{}{}
			out = append(out, n)
		}
	}
	return out
}

func resolveClientGeo(p tsn.PeerInfo, publicIP string, geo map[string]geoip.Info) (*geoip.Info, bool) {
	if publicIP != "" && geo != nil {
		if g, ok := geo[publicIP]; ok {
			cp := g
			return &cp, false
		}
	}
	geoPending := publicIP != ""
	if p.LocationCountryCode != "" || p.LocationCountry != "" || p.LocationCity != "" {
		cc := strings.ToUpper(strings.TrimSpace(p.LocationCountryCode))
		country := geoip.CountryRU(cc)
		if country == "" {
			country = p.LocationCountry
		}
		return &geoip.Info{
			IP:          publicIP,
			CountryCode: cc,
			CountryName: country,
			Flag:        geoip.Flag(cc),
			City:        p.LocationCity,
			Source:      "tailscale",
		}, geoPending
	}
	if p.Relay != "" {
		if d, ok := geoip.DERPLocation(p.Relay); ok {
			return &d, geoPending
		}
	}
	return nil, geoPending
}

func mergeHostLists(lists ...[]proxy.HostStats) []proxy.HostStats {
	merged := make(map[string]proxy.HostStats)
	for _, list := range lists {
		for _, hs := range list {
			cur, ok := merged[hs.Host]
			if !ok {
				merged[hs.Host] = hs
				continue
			}
			cur.ActiveConns += hs.ActiveConns
			cur.TotalConns += hs.TotalConns
			if hs.LastSeen.After(cur.LastSeen) {
				cur.LastSeen = hs.LastSeen
			}
			merged[hs.Host] = cur
		}
	}
	if len(merged) == 0 {
		return nil
	}
	out := make([]proxy.HostStats, 0, len(merged))
	for _, hs := range merged {
		out = append(out, hs)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.ActiveConns != b.ActiveConns {
			return a.ActiveConns > b.ActiveConns
		}
		if !a.LastSeen.Equal(b.LastSeen) {
			return a.LastSeen.After(b.LastSeen)
		}
		return a.Host < b.Host
	})
	return out
}

func mergePeerStatsIntoRow(row *clientRow, ps proxy.PeerStats) {
	row.activeConns += ps.ActiveConns
	row.totalConns += ps.TotalConns
	row.blockedConns += ps.BlockedConns
	row.bytesUp += ps.BytesUp
	row.bytesDown += ps.BytesDown
	if !ps.FirstSeen.IsZero() && (row.firstSeen.IsZero() || ps.FirstSeen.Before(row.firstSeen)) {
		row.firstSeen = ps.FirstSeen
	}
	if ps.LastSeen.After(row.lastSeen) {
		row.lastSeen = ps.LastSeen
	}
	if ps.LastBlocked.After(row.lastBlocked) {
		row.lastBlocked = ps.LastBlocked
	}
	if len(ps.Hosts) > 0 {
		row.hosts = mergeHostLists(row.hosts, ps.Hosts)
	}
}

func clientSortTier(c clientRow) int {
	switch c.stateCode {
	case rules.ClientActive:
		return 0
	case rules.ClientRecent:
		return 1
	case rules.ClientBlocked:
		return 2
	case rules.ClientOnline:
		return 3
	default:
		if c.totalConns > 0 || c.blockedConns > 0 || c.label != "" || strings.HasPrefix(c.name, config.ClientHostname) {
			return 4
		}
		return 5
	}
}

func correlateClients(peers []tsn.PeerInfo, statsPeers []proxy.PeerStats, acl map[string]clientacl.Entry, geo map[string]geoip.Info, now time.Time) []clientRow {
	byIP := make(map[string]proxy.PeerStats, len(statsPeers))
	for _, ps := range statsPeers {
		byIP[normalizeMenuIP(ps.IP)] = ps
	}
	matchedStats := make(map[string]bool, len(statsPeers))
	matchedACL := make(map[string]bool, len(acl))
	rows := make([]clientRow, 0, len(peers)+len(statsPeers)+len(acl))

	for _, p := range peers {
		ip := peerPrimaryIP(p)
		var ipStrs []string
		for _, a := range p.IPs {
			ipStrs = append(ipStrs, a.Unmap().String())
		}
		pubIP := geoip.ExtractPublicIP(p.CurAddr, p.Addrs)
		geoInfo, geoPending := resolveClientGeo(p, pubIP, geo)
		row := clientRow{
			name:              peerDisplayName(p, ip),
			ip:                ip,
			allIPs:            uniqueIPs([]string{ip}, ipStrs),
			os:                p.OS,
			userName:          p.UserName,
			userLogin:         p.UserLogin,
			online:            p.Online,
			lastHandshake:     p.LastHandshake,
			tailscaleLastSeen: p.LastSeen,
			curAddr:           p.CurAddr,
			relay:             p.Relay,
			publicIP:          pubIP,
			geo:               geoInfo,
			geoPending:        geoPending,
		}
		for _, cand := range row.allIPs {
			if ps, ok := byIP[cand]; ok && !matchedStats[cand] {
				matchedStats[cand] = true
				mergePeerStatsIntoRow(&row, ps)
			}
			if ae, ok := acl[cand]; ok && !matchedACL[cand] {
				matchedACL[cand] = true
				if ae.Blocked {
					row.blocked = true
				}
				if row.label == "" && ae.Label != "" {
					row.label = ae.Label
				}
				row.allIPs = uniqueIPs(row.allIPs, []string{ae.IP}, ae.ExtraIPs)
			}
		}
		// Fallback check if an ACL entry references one of row.allIPs via ExtraIPs.
		if !row.blocked || row.label == "" {
			ipSet := make(map[string]bool, len(row.allIPs))
			for _, x := range row.allIPs {
				ipSet[x] = true
			}
			for k, ae := range acl {
				if matchedACL[k] {
					continue
				}
				hit := ipSet[normalizeMenuIP(ae.IP)]
				if !hit {
					for _, ex := range ae.ExtraIPs {
						if ipSet[normalizeMenuIP(ex)] {
							hit = true
							break
						}
					}
				}
				if hit {
					matchedACL[k] = true
					if ae.Blocked {
						row.blocked = true
					}
					if row.label == "" && ae.Label != "" {
						row.label = ae.Label
					}
					row.allIPs = uniqueIPs(row.allIPs, []string{ae.IP}, ae.ExtraIPs)
				}
			}
		}
		row.recent = row.activeConns == 0 && !row.lastSeen.IsZero() &&
			rules.ServerProxyActive(0, true, elapsedSec(now, row.lastSeen))
		row.stateCode = rules.ServerClientState(row.blocked, uint32(row.activeConns), row.recent, row.online)
		rows = append(rows, row)
	}

	for _, ps := range statsPeers {
		ip := normalizeMenuIP(ps.IP)
		if matchedStats[ip] {
			continue
		}
		matchedStats[ip] = true
		var pubIP string
		var geoInfo *geoip.Info
		var geoPending bool
		if geoip.IsPublicIP(ip) {
			pubIP = ip
			if g, ok := geo[ip]; ok {
				cp := g
				geoInfo = &cp
			} else {
				geoPending = true
			}
		}
		row := clientRow{
			name:       ip,
			ip:         ip,
			allIPs:     []string{ip},
			publicIP:   pubIP,
			geo:        geoInfo,
			geoPending: geoPending,
		}
		mergePeerStatsIntoRow(&row, ps)
		if ae, ok := acl[ip]; ok && !matchedACL[ip] {
			matchedACL[ip] = true
			row.blocked = ae.Blocked
			row.label = ae.Label
			row.allIPs = uniqueIPs(row.allIPs, []string{ae.IP}, ae.ExtraIPs)
		}
		row.recent = row.activeConns == 0 && !row.lastSeen.IsZero() &&
			rules.ServerProxyActive(0, true, elapsedSec(now, row.lastSeen))
		row.stateCode = rules.ServerClientState(row.blocked, uint32(row.activeConns), row.recent, false)
		rows = append(rows, row)
	}

	for k, ae := range acl {
		if matchedACL[k] {
			continue
		}
		matchedACL[k] = true
		ip := normalizeMenuIP(ae.IP)
		if ip == "" {
			ip = normalizeMenuIP(k)
		}
		if ip == "" {
			continue
		}
		row := clientRow{
			name:      ip,
			ip:        ip,
			allIPs:    uniqueIPs([]string{ip}, ae.ExtraIPs),
			blocked:   ae.Blocked,
			label:     ae.Label,
			stateCode: rules.ServerClientState(ae.Blocked, 0, false, false),
		}
		rows = append(rows, row)
	}

	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		ta, tb := clientSortTier(a), clientSortTier(b)
		if ta != tb {
			return ta < tb
		}
		if a.stateCode == rules.ClientActive && a.activeConns != b.activeConns {
			return a.activeConns > b.activeConns
		}
		if a.stateCode == rules.ClientOnline {
			aPri := a.totalConns > 0 || strings.HasPrefix(a.name, config.ClientHostname)
			bPri := b.totalConns > 0 || strings.HasPrefix(b.name, config.ClientHostname)
			if aPri != bPri {
				return aPri
			}
		}
		aHasTotal, bHasTotal := a.totalConns > 0, b.totalConns > 0
		if aHasTotal != bHasTotal {
			return aHasTotal
		}
		if aHasTotal && !a.lastSeen.Equal(b.lastSeen) {
			return a.lastSeen.After(b.lastSeen)
		}
		if !a.lastBlocked.Equal(b.lastBlocked) {
			return a.lastBlocked.After(b.lastBlocked)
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

func formatLocationPart(flag, first, second string) string {
	var parts []string
	if first != "" {
		parts = append(parts, first)
	}
	if second != "" && second != first {
		parts = append(parts, second)
	}
	text := strings.Join(parts, ", ")
	if flag != "" && text != "" {
		return flag + " " + text
	}
	if text != "" {
		return text
	}
	return flag
}

func formatCountryShort(c clientRow) string {
	if c.geo != nil {
		name := c.geo.CountryName
		if name == "" {
			name = c.geo.CountryCode
		}
		if c.geo.Flag != "" && name != "" {
			return c.geo.Flag + " " + name
		}
		return name
	}
	if c.geoPending {
		return "…"
	}
	return ""
}

func formatClientParentTitle(c clientRow) string {
	badge := "⚫"
	switch c.stateCode {
	case rules.ClientActive, rules.ClientRecent:
		badge = "🟢"
	case rules.ClientBlocked:
		badge = "⛔"
	case rules.ClientOnline:
		badge = "⚪"
	}
	head := badge + " " + c.ip
	if c.label != "" {
		head += " (" + c.label + ")"
	}
	loc := formatCountryShort(c)
	prefix := head + " — "
	if loc != "" {
		prefix += loc + " · "
	}
	switch c.stateCode {
	case rules.ClientActive:
		return fmt.Sprintf("%sактивен (%d соед., %s)", prefix, c.activeConns, formatBytes(c.bytesUp+c.bytesDown))
	case rules.ClientRecent:
		return fmt.Sprintf("%sнедавно (%s)", prefix, formatBytes(c.bytesUp+c.bytesDown))
	case rules.ClientBlocked:
		return prefix + "ОТКЛЮЧЁН"
	case rules.ClientOnline:
		if c.label == "" && c.name != "" && c.name != c.ip {
			return prefix + c.name + " · в сети"
		}
		return prefix + "в сети"
	default:
		return prefix + "не в сети"
	}
}

func formatClientWho(c clientRow) string {
	var parts []string
	if c.label != "" {
		parts = append(parts, "«"+c.label+"»")
	}
	if c.name != "" && c.name != c.ip {
		parts = append(parts, c.name)
	}
	if c.os != "" {
		parts = append(parts, c.os)
	}
	if c.userName != "" && c.userLogin != "" && c.userLogin != c.userName {
		parts = append(parts, c.userName+" ("+c.userLogin+")")
	} else if c.userName != "" {
		parts = append(parts, c.userName)
	} else if c.userLogin != "" {
		parts = append(parts, c.userLogin)
	}
	if len(parts) == 0 {
		return c.ip
	}
	return strings.Join(parts, " · ")
}

func formatClientWhere(c clientRow) string {
	if c.geo != nil {
		if c.geo.Source == "derp" {
			loc := formatLocationPart(c.geo.Flag, c.geo.City, c.geo.CountryName)
			return loc + " (через реле DERP " + c.relay + ")"
		}
		return formatLocationPart(c.geo.Flag, c.geo.CountryName, c.geo.City)
	}
	if c.geoPending {
		return "определяется…"
	}
	return "неизвестно"
}

func formatClientLink(c clientRow) string {
	var link string
	switch {
	case c.curAddr != "":
		link = "напрямую P2P"
	case c.relay != "":
		link = "через реле DERP " + c.relay
	case c.publicIP != "" && (c.activeConns > 0 || c.recent):
		link = "через мост HTTPS"
	case c.online:
		link = "в сети (без трафика)"
	default:
		link = "не в сети"
	}
	var ipPart string
	if c.publicIP != "" {
		ipPart = c.publicIP
		if c.geo != nil && c.geo.Org != "" {
			ipPart += " (" + c.geo.Org + ")"
		}
	} else if c.relay != "" {
		ipPart = "скрыт NAT"
	}
	if ipPart != "" {
		return ipPart + " · " + link
	}
	return link
}

func formatClientTime(c clientRow) string {
	var parts []string
	if !c.firstSeen.IsZero() {
		parts = append(parts, "первый "+c.firstSeen.Format("02.01 15:04"))
	}
	if !c.lastSeen.IsZero() {
		parts = append(parts, "посл. "+c.lastSeen.Format("15:04:05"))
	}
	if !c.lastBlocked.IsZero() {
		parts = append(parts, "блок. "+c.lastBlocked.Format("15:04:05"))
	}
	if c.lastSeen.IsZero() {
		if !c.lastHandshake.IsZero() {
			parts = append(parts, "рукопожатие "+c.lastHandshake.Format("15:04:05"))
		} else if !c.tailscaleLastSeen.IsZero() {
			parts = append(parts, "в сети "+c.tailscaleLastSeen.Format("02.01 15:04"))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "Время: " + strings.Join(parts, " · ")
}

func formatClientHostsLine(hosts []proxy.HostStats) string {
	if len(hosts) == 0 {
		return ""
	}
	limit := 4
	if len(hosts) < limit {
		limit = len(hosts)
	}
	names := make([]string, limit)
	for i := 0; i < limit; i++ {
		names[i] = hosts[i].Host
	}
	out := "Сайты клиента: " + strings.Join(names, ", ")
	if len(hosts) > limit {
		out += fmt.Sprintf(" (+%d)", len(hosts)-limit)
	}
	return out
}

func buildClientSubMenu(c clientRow) (ui.SubMenuView, string) {
	var statusLine string
	switch c.stateCode {
	case rules.ClientActive:
		statusLine = fmt.Sprintf("Статус: 🟢 Активен (открыто %d соед., всего %d)", c.activeConns, c.totalConns)
	case rules.ClientRecent:
		statusLine = fmt.Sprintf("Статус: 🟢 Активен недавно (всего %d соед.)", c.totalConns)
	case rules.ClientBlocked:
		statusLine = fmt.Sprintf("Статус: ⛔ Доступ отключён (отклонено попыток: %d)", c.blockedConns)
	case rules.ClientOnline:
		statusLine = "Статус: ⚪ В сети (ожидание)"
	default:
		statusLine = "Статус: ⚫ Не в сети"
	}

	trafficLine := "Трафик: нет переданных данных"
	if c.totalConns > 0 || c.bytesUp > 0 || c.bytesDown > 0 {
		trafficLine = fmt.Sprintf("Трафик: ↑ %s · ↓ %s (всего %s)",
			formatBytes(c.bytesUp), formatBytes(c.bytesDown), formatBytes(c.bytesUp+c.bytesDown))
	}

	lines := []string{
		statusLine,
		"Кто: " + formatClientWho(c),
		"Откуда: " + formatClientWhere(c),
		"Внешний IP и связь: " + formatClientLink(c),
		trafficLine,
		formatClientTime(c),
		formatClientHostsLine(c.hosts),
	}

	toggleTitle := "⛔ Отключить доступ (заблокировать)"
	if c.blocked {
		toggleTitle = "✅ Включить доступ (разрешить)"
	}
	labelTitle := "✏️ Задать имя (метку)…"
	if c.label != "" {
		labelTitle = fmt.Sprintf("✏️ Изменить имя («%s»)…", c.label)
	}
	actions := []ui.SubMenuActionView{
		{Title: toggleTitle},
		{Title: "🔄 Разорвать текущие соединения", Disabled: c.activeConns == 0},
		{Title: labelTitle},
		{Title: "📋 Скопировать данные клиента"},
	}

	var cardLines []string
	cardLines = append(cardLines, "IP: "+c.ip)
	if len(c.allIPs) > 1 {
		var extra []string
		for _, x := range c.allIPs {
			if x != c.ip {
				extra = append(extra, x)
			}
		}
		if len(extra) > 0 {
			cardLines = append(cardLines, "Доп. IP: "+strings.Join(extra, ", "))
		}
	}
	for _, l := range lines {
		if l != "" {
			cardLines = append(cardLines, l)
		}
	}
	return ui.SubMenuView{
		Title:   formatClientParentTitle(c),
		Lines:   lines,
		Actions: actions,
	}, strings.Join(cardLines, "\n")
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
	bridgesReady := false
	for _, b := range s.Bridges {
		if b.Ready > 0 {
			bridgesReady = true
			break
		}
	}

	v.Title = ""
	switch rules.ServerIcon(s.Mode, ts, bridgesReady) {
	case rules.ServerIconGreen:
		v.Icon = ui.IconTGreen
		v.Tooltip = "T — Сервер готов"
	case rules.ServerIconYellow:
		v.Icon = ui.IconTYellow
		v.Tooltip = word(s.Mode != rules.ModeOn, "T — Сервер выключен", "T — Сервер не готов")
	default:
		v.Icon = ui.IconTGray
		v.Tooltip = "T — Сервер не работает"
	}

	switch {
	case rules.ServerStatus(s.Mode, ts) == rules.StatusOff:
		v.Lines[srvLineStatus] = "Статус: выключен"
	case s.Err != nil:
		v.Lines[srvLineStatus] = "Статус: ошибка: " + s.Err.Error()
	default:
		v.Lines[srvLineStatus] = "Статус: " + ruState(s.State)
	}
	if s.SelfGeo != nil && s.SelfGeo.IP != "" {
		loc := formatLocationPart(s.SelfGeo.Flag, s.SelfGeo.CountryName, s.SelfGeo.City)
		if loc != "" {
			v.Lines[srvLineExit] = "Выход сервера: " + s.SelfGeo.IP + " · " + loc
		} else {
			v.Lines[srvLineExit] = "Выход сервера: " + s.SelfGeo.IP
		}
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
	v.Lines[srvLineBridges] = formatBridgesLine(s.Bridges)

	clients := correlateClients(s.Peers, st.Peers, s.ACL, s.Geo, now)
	blockedTotal := 0
	for _, ae := range s.ACL {
		if ae.Blocked {
			blockedTotal++
		}
	}
	if len(clients) == 0 {
		v.Lines[srvLineClientsHdr] = "Клиенты: нет"
	} else {
		onlineCount, activeCount, blockedCount := 0, 0, 0
		for _, c := range clients {
			if c.online {
				onlineCount++
			}
			if c.stateCode == rules.ClientActive || c.stateCode == rules.ClientRecent {
				activeCount++
			}
			if c.blocked {
				blockedCount++
			}
		}
		if blockedCount > blockedTotal {
			blockedTotal = blockedCount
		}
		hdr := fmt.Sprintf("Клиенты: %d (активны %d, в сети %d", len(clients), activeCount, onlineCount)
		if blockedCount > 0 {
			hdr += fmt.Sprintf(", откл. %d", blockedCount)
		}
		v.Lines[srvLineClientsHdr] = hdr + ") — наведите на IP:"

		shown := len(clients)
		if shown > srvMaxClientSlots {
			shown = srvMaxClientSlots
		}
		for i := 0; i < shown; i++ {
			c := clients[i]
			sub, card := buildClientSubMenu(c)
			v.SubMenus[i] = sub
			v.SlotIPs[i] = c.ip
			v.SlotAllIPs[i] = append([]string(nil), c.allIPs...)
			v.SlotLabels[i] = c.label
			v.SlotBlocked[i] = c.blocked
			v.SlotCards[i] = card
		}
		if len(clients) > srvMaxClientSlots {
			v.Overflow = fmt.Sprintf("  … и ещё %d клиентов", len(clients)-srvMaxClientSlots)
		}
	}

	v.ShowUnblockAll = rules.ServerShowUnblockAll(uint32(blockedTotal))
	v.ShowCopyBridges = rules.ServerShowCopyBridges(uint32(len(s.Bridges)))
	v.LoginVisible = rules.ServerShowLogin(s.Mode, ts)
	return v
}

func formatBridgesLine(bridges []bridge.BridgeStatus) string {
	if len(bridges) == 0 {
		return "Мосты РФ: нет"
	}
	parts := make([]string, 0, len(bridges))
	for _, b := range bridges {
		name := b.Name
		if name == "" {
			name = b.Host
		}
		if b.Ready > 0 {
			parts = append(parts, fmt.Sprintf("%s (%d гот.)", name, b.Ready))
		} else {
			parts = append(parts, fmt.Sprintf("%s (переподкл.)", name))
		}
	}
	return "Мосты РФ: " + strings.Join(parts, ", ")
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
		Bridges:             append([]string(nil), r.Bridges...),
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
	if r.TunnelOK {
		if r.ActiveBridge != "" {
			in.Route = "мост: " + r.ActiveBridge
		} else {
			in.Route = "Tailscale"
		}
	}
	if r.StateErr != "" {
		in.TSState = "ошибка: " + r.StateErr
	}
	for _, p := range r.PAC {
		in.PAC = append(in.PAC, report.PACEntry{Service: p.Service, State: p.State})
	}
	return in
}
