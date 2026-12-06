//go:build cgo

// Package rules holds the decisions of Claude Tunnel, written in t27.
//
// The decisions live in specs/*.t27. scripts/gen-rules.sh compiles each
// spec to C with t27c into a header in this directory; the headers are
// committed, so a build needs only Go and a C compiler. This file is the
// only cgo file of the package and has no //export, so the function bodies
// in the headers are compiled once. No other package uses C.
//
// The rules return codes and booleans; the callers keep the I/O and map
// the codes to their texts.
package rules

/*
// t27c writes every condition in double parentheses: if ((a == b)).
#pragma clang diagnostic ignored "-Wparentheses-equality"
#include "proxy_rules.h"
#include "pac_rules.h"
#include "client_rules.h"
#include "server_rules.h"
*/
import "C"

import "net/netip"

// ---------------------------------------------------------------- proxy

// Ports of the server proxy.
const (
	// ServerListenPort is the tailnet port of the server proxy.
	ServerListenPort int = C.PX_LISTEN_PORT
	// TLSPort is the only port a CONNECT may ask for.
	TLSPort int = C.PX_PORT_TLS
)

// Proxy verdicts: ProxyGo to go on, else the HTTP status to reply.
const (
	ProxyGo               int = C.PX_GO
	ProxyBadRequest       int = C.PX_BAD_REQUEST
	ProxyForbidden        int = C.PX_FORBIDDEN
	ProxyMethodNotAllowed int = C.PX_METHOD_NOT_ALLOWED
	ProxyBadGateway       int = C.PX_BAD_GATEWAY
)

// ProxyRequest is the verdict on a request line. port is the port parsed
// strictly (0 when it is not a canonical decimal port).
func ProxyRequest(isConnect, hostOK bool, port uint32) int {
	return int(C.px_request(C.bool(isConnect), C.bool(hostOK), C.uint32_t(port)))
}

// ProxyAfterResolve is the verdict after name resolution; allowed is the
// number of resolved addresses that may be dialed.
func ProxyAfterResolve(resolved bool, allowed int) int {
	if allowed < 0 {
		allowed = 0
	}
	return int(C.px_after_resolve(C.bool(resolved), C.uint32_t(allowed)))
}

// ProxyAfterDial is the verdict after dialing the allowed addresses.
func ProxyAfterDial(connected bool) int {
	return int(C.px_after_dial(C.bool(connected)))
}

// AddrAllowed reports whether a resolved address may be dialed. An invalid
// address is never allowed.
func AddrAllowed(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	if a.Is4() {
		b := a.As4()
		return bool(C.px_v4_allowed(C.uint8_t(b[0]), C.uint8_t(b[1]), C.uint8_t(b[2]), C.uint8_t(b[3])))
	}
	b := a.As16()
	var ip [16]C.uint8_t
	for i, v := range b {
		ip[i] = C.uint8_t(v)
	}
	return bool(C.px_v6_allowed(&ip[0]))
}

// ---------------------------------------------------------------- PAC

// PACHostMax is the longest host PACHostMatches reads, in bytes.
const PACHostMax int = C.PAC_HOST_MAX

// PACDomains returns the Claude domains, in order. Each also covers its
// subdomains.
func PACDomains() []string {
	n := int(C.pac_domain_count())
	out := make([]string, 0, n)
	for d := 0; d < n; d++ {
		l := int(C.pac_domain_len(C.uint32_t(d)))
		b := make([]byte, l)
		for i := range b {
			b[i] = byte(C.pac_domain_byte(C.uint32_t(d), C.uint32_t(i)))
		}
		out = append(out, string(b))
	}
	return out
}

// PACHostMatches reports whether host is a Claude host: after one trailing
// dot is dropped and A-Z is lowered, equal to a domain or ending in "." +
// domain. A host longer than PACHostMax is not.
func PACHostMatches(host string) bool {
	if len(host) > PACHostMax {
		return false
	}
	var buf [C.PAC_HOST_MAX]C.uint8_t
	for i := 0; i < len(host); i++ {
		buf[i] = C.uint8_t(host[i])
	}
	return bool(C.pac_host_matches(&buf[0], C.uint32_t(len(host))))
}

// ---------------------------------------------------------------- client

// Client local ports, exit codes and the check cadence.
const (
	ClientProxyPort int = C.CL_PROXY_PORT
	ClientPACPort   int = C.CL_PAC_PORT

	ExitOK            int = C.CL_EXIT_OK
	ExitFail          int = C.CL_EXIT_FAIL
	ExitForbiddenHost int = C.CL_EXIT_FORBIDDEN_HOST
	ExitTranslocated  int = C.CL_EXIT_TRANSLOCATED

	// WatchEvery is how many 5 s ticks pass between full checks.
	WatchEvery int = C.CL_WATCH_EVERY
)

// -mode flag codes.
const (
	ModeFlagNone   int = C.CL_MODE_FLAG_NONE
	ModeFlagServer int = C.CL_MODE_FLAG_SERVER
	ModeFlagClient int = C.CL_MODE_FLAG_CLIENT
)

// Server address sources.
const (
	AddrFromFlag int = C.CL_ADDR_FLAG
	AddrFromFile int = C.CL_ADDR_FILE
	AddrDefault  int = C.CL_ADDR_DEFAULT
)

// PAC state of one network service.
const (
	PACStateNone  int = C.CL_PAC_NONE
	PACStateOurs  int = C.CL_PAC_OURS
	PACStateOther int = C.CL_PAC_OTHER
)

// Client menu line codes and alert bits.
const (
	DirectOpen      int = C.CL_DIRECT_OPEN
	DirectClosed    int = C.CL_DIRECT_CLOSED
	DirectUnchecked int = C.CL_DIRECT_UNCHECKED

	SitesNo        int = C.CL_SITES_NO
	SitesYes       int = C.CL_SITES_YES
	SitesUnchecked int = C.CL_SITES_UNCHECKED

	AlertRebuild      int = C.CL_ALERT_REBUILD
	AlertNoProtection int = C.CL_ALERT_NO_PROTECTION
)

// Client tray icon codes (specs/client_rules.t27).
const (
	ClientIconGray   uint32 = C.CL_ICON_GRAY
	ClientIconYellow uint32 = C.CL_ICON_YELLOW
	ClientIconGreen  uint32 = C.CL_ICON_GREEN
)

// App bitmask and process kind constants (specs/client_rules.t27).
const (
	AppChrome       uint32 = C.CL_APP_CHROME
	AppAntigravity  uint32 = C.CL_APP_ANTIGRAVITY
	AppClaude       uint32 = C.CL_APP_CLAUDE
	AppCodex        uint32 = C.CL_APP_CODEX
	AppChatGPT      uint32 = C.CL_APP_CHATGPT
	AppGemini       uint32 = C.CL_APP_GEMINI
	AppComet        uint32 = C.CL_APP_COMET
	AppBrowserClaw  uint32 = C.CL_APP_BROWSERCLAW
	AppBrowserOS    uint32 = C.CL_APP_BROWSEROS
	AppBrowserOSNeo uint32 = C.CL_APP_BROWSEROS_NEO
	AppFirefox      uint32 = C.CL_APP_FIREFOX
	AppOrca         uint32 = C.CL_APP_ORCA
	AppAll          uint32 = C.CL_APP_ALL
	AppDefault      uint32 = C.CL_APP_DEFAULT

	ProcOther          uint32 = C.CL_PROC_OTHER
	ProcSelf           uint32 = C.CL_PROC_SELF
	ProcChrome         uint32 = C.CL_PROC_CHROME
	ProcAntigravity    uint32 = C.CL_PROC_ANTIGRAVITY
	ProcClaude         uint32 = C.CL_PROC_CLAUDE
	ProcCodex          uint32 = C.CL_PROC_CODEX
	ProcChatGPT        uint32 = C.CL_PROC_CHATGPT
	ProcGemini         uint32 = C.CL_PROC_GEMINI
	ProcComet          uint32 = C.CL_PROC_COMET
	ProcBrowserClaw    uint32 = C.CL_PROC_BROWSERCLAW
	ProcBrowserOS      uint32 = C.CL_PROC_BROWSEROS
	ProcBrowserOSNeo   uint32 = C.CL_PROC_BROWSEROS_NEO
	ProcBrowserClawNeo uint32 = C.CL_PROC_BROWSERCLAW_NEO
	ProcFirefox        uint32 = C.CL_PROC_FIREFOX
	ProcOrca           uint32 = C.CL_PROC_ORCA
)

// ClientMayStart is the host-guard decision.
func ClientMayStart(listExists, idError, listed bool) bool {
	return bool(C.cl_may_start(C.bool(listExists), C.bool(idError), C.bool(listed)))
}

// ClientGate is the start gate: ExitOK to go on, else the exit code.
func ClientGate(mayStart, translocated bool) int {
	return int(C.cl_gate(C.bool(mayStart), C.bool(translocated)))
}

// ClientShouldApply reports whether client system changes are allowed.
func ClientShouldApply(noSystemFlag, envSet, serverDirExists bool) bool {
	return bool(C.cl_should_apply(C.bool(noSystemFlag), C.bool(envSet), C.bool(serverDirExists)))
}

// ClientSystemAllowed is ClientShouldApply and not translocated.
func ClientSystemAllowed(noSystemFlag, envSet, serverDirExists, translocated bool) bool {
	return bool(C.cl_system_allowed(C.bool(noSystemFlag), C.bool(envSet), C.bool(serverDirExists), C.bool(translocated)))
}

// ClientModeIsServer applies the -mode flag code over the executable name.
func ClientModeIsServer(flag int, exeIsServer bool) bool {
	return bool(C.cl_mode_is_server(C.uint32_t(flag), C.bool(exeIsServer)))
}

// ClientAddrSource picks where the server address comes from.
func ClientAddrSource(flagSet, fileHasText bool) int {
	return int(C.cl_addr_source(C.bool(flagSet), C.bool(fileHasText)))
}

// ClientPACState is the PAC state of one service.
func ClientPACState(enabled, urlIsOurs, urlEmpty bool) int {
	return int(C.cl_pac_state(C.bool(enabled), C.bool(urlIsOurs), C.bool(urlEmpty)))
}

// ClientAllOurs reports whether there is at least one service and all use
// our PAC URL.
func ClientAllOurs(total, ours int) bool {
	return bool(C.cl_all_ours(C.uint32_t(total), C.uint32_t(ours)))
}

// ClientTitleOK reports whether the client title is OK.
func ClientTitleOK(tunnelOK, v4Blocked, v6Blocked bool) bool {
	return bool(C.cl_title_ok(C.bool(tunnelOK), C.bool(v4Blocked), C.bool(v6Blocked)))
}

// ClientIcon returns the client tray icon code (ClientIconGray,
// ClientIconYellow, or ClientIconGreen).
func ClientIcon(tunnelOK, v4Blocked, v6Blocked, internetOK bool) uint32 {
	return uint32(C.cl_client_icon(C.bool(tunnelOK), C.bool(v4Blocked), C.bool(v6Blocked), C.bool(internetOK)))
}

// ClientDirect is the direct-access line code.
func ClientDirect(tunnelOK, v4Blocked, v6Blocked bool) int {
	return int(C.cl_direct(C.bool(tunnelOK), C.bool(v4Blocked), C.bool(v6Blocked)))
}

// ClientSites is the Claude sites line code.
func ClientSites(checked, allOurs bool) int {
	return int(C.cl_sites(C.bool(checked), C.bool(allOurs)))
}

// ClientServerOnline reports whether the home server is shown online.
func ClientServerOnline(found, online bool) bool {
	return bool(C.cl_server_online(C.bool(found), C.bool(online)))
}

// ClientAlerts returns the alert bits.
func ClientAlerts(needsLogin, seeded, protectionMissing bool) int {
	return int(C.cl_alerts(C.bool(needsLogin), C.bool(seeded), C.bool(protectionMissing)))
}

// ClientShowLogin reports whether the login link is offered.
func ClientShowLogin(needsLogin, seeded bool) bool {
	return bool(C.cl_show_login(C.bool(needsLogin), C.bool(seeded)))
}

// ClientWatchChecks reports whether watch tick runs the full check.
func ClientWatchChecks(stateChanged bool, tick uint32) bool {
	return bool(C.cl_watch_checks(C.bool(stateChanged), C.uint32_t(tick)))
}

// ClientAutoApply reports whether the system changes are applied on start.
func ClientAutoApply(allowed, installed bool) bool {
	return bool(C.cl_auto_apply(C.bool(allowed), C.bool(installed)))
}

// ClientDisableQuits reports whether "Выключить" ends the program.
func ClientDisableQuits(allowed, undoOK bool) bool {
	return bool(C.cl_disable_quits(C.bool(allowed), C.bool(undoOK)))
}

// ClientBadPlace reports whether the client runs from a bad place: a
// translocated path, or a bundle on a read-only or external/network volume.
func ClientBadPlace(translocated, inBundle, readOnly, externalVol bool) bool {
	return bool(C.cl_bad_place(C.bool(translocated), C.bool(inBundle), C.bool(readOnly), C.bool(externalVol)))
}

// ClientDialPeer reports whether the client dials the server peer found by
// its hostname instead of the address from source.
func ClientDialPeer(source int, peerFound bool) bool {
	return bool(C.cl_dial_peer(C.uint32_t(source), C.bool(peerFound)))
}

// ClientPrefers reports whether a candidate server peer replaces the best
// one so far.
func ClientPrefers(candOnline, bestOnline bool) bool {
	return bool(C.cl_prefers(C.bool(candOnline), C.bool(bestOnline)))
}

// ClientShouldTunnel reports whether a connection from procKind targeting
// domainApp should be routed through the tunnel under mask.
func ClientShouldTunnel(mask, procKind, domainApp uint32) bool {
	return bool(C.cl_should_tunnel(C.uint32_t(mask), C.uint32_t(procKind), C.uint32_t(domainApp)))
}

// ClientShouldProbeTunnel reports whether the client should probe the tunnel
// via Tailscale or configured HTTPS bridges.
func ClientShouldProbeTunnel(tsRunning, hasBridges bool) bool {
	return bool(C.cl_should_probe_tunnel(C.bool(tsRunning), C.bool(hasBridges)))
}

// ClientTryTSFirst reports whether the client should try Tailscale before
// falling back to HTTPS bridges.
func ClientTryTSFirst(tsRunning, hasBridges bool) bool {
	return bool(C.cl_try_ts_first(C.bool(tsRunning), C.bool(hasBridges)))
}

// ClientSeedReplace reports whether an embedded seed should overwrite
// tailscaled.state inside stateDir.
func ClientSeedReplace(stateExists, markerMatches bool) bool {
	return bool(C.cl_seed_replace(C.bool(stateExists), C.bool(markerMatches)))
}

// ---------------------------------------------------------------- server

// Server modes and menu actions.
const (
	ModeOn  uint32 = C.SV_MODE_ON
	ModeOff uint32 = C.SV_MODE_OFF

	ActDisable uint32 = C.SV_ACT_DISABLE
	ActEnable  uint32 = C.SV_ACT_ENABLE
	ActQuit    uint32 = C.SV_ACT_QUIT
)

// Tailnet state codes, the off status, and the server title codes.
const (
	TSOther            uint32 = C.SV_TS_OTHER
	TSRunning          uint32 = C.SV_TS_RUNNING
	TSNeedsLogin       uint32 = C.SV_TS_NEEDS_LOGIN
	TSNeedsMachineAuth uint32 = C.SV_TS_NEEDS_MACHINE_AUTH
	TSStarting         uint32 = C.SV_TS_STARTING
	TSStopped          uint32 = C.SV_TS_STOPPED
	StatusOff          uint32 = C.SV_ST_OFF

	TitleNo  uint32 = C.SV_TITLE_NO
	TitleOK  uint32 = C.SV_TITLE_OK
	TitleOff uint32 = C.SV_TITLE_OFF

	ServerIconGray       uint32 = C.SV_ICON_GRAY
	ServerIconYellow     uint32 = C.SV_ICON_YELLOW
	ServerIconGreen      uint32 = C.SV_ICON_GREEN
	ServerActiveGraceSec uint32 = C.SV_ACTIVE_GRACE_SEC
)

// Server start plans and hand-over steps.
const (
	StartServe       uint32 = C.SV_START_SERVE
	StartHandover    uint32 = C.SV_START_HANDOVER
	StartRefusePlace uint32 = C.SV_START_REFUSE_PLACE

	HandoverServe                uint32 = C.SV_HO_SERVE
	HandoverBootstrap            uint32 = C.SV_HO_BOOTSTRAP
	HandoverBootoutThenBootstrap uint32 = C.SV_HO_BOOTOUT_THEN_BOOTSTRAP

	ClientOffline uint32 = C.SV_CL_OFFLINE
	ClientOnline  uint32 = C.SV_CL_ONLINE
	ClientRecent  uint32 = C.SV_CL_RECENT
	ClientActive  uint32 = C.SV_CL_ACTIVE
	ClientBlocked uint32 = C.SV_CL_BLOCKED
)

// ServerNextMode is the mode after a menu action.
func ServerNextMode(mode, action uint32) uint32 {
	return uint32(C.sv_next_mode(C.uint32_t(mode), C.uint32_t(action)))
}

// ServerAccepts reports whether the proxy serves in mode.
func ServerAccepts(mode uint32) bool {
	return bool(C.sv_accepts(C.uint32_t(mode)))
}

// ServerShowDisable reports whether "Выключить" is shown in mode.
func ServerShowDisable(mode uint32) bool {
	return bool(C.sv_show_disable(C.uint32_t(mode)))
}

// ServerShowEnable reports whether "Включить" is shown in mode.
func ServerShowEnable(mode uint32) bool {
	return bool(C.sv_show_enable(C.uint32_t(mode)))
}

// ServerExits reports whether an action ends the program.
func ServerExits(action uint32) bool {
	return bool(C.sv_exits(C.uint32_t(action)))
}

// ServerTitle is the server title code.
func ServerTitle(mode, ts uint32) uint32 {
	return uint32(C.sv_title(C.uint32_t(mode), C.uint32_t(ts)))
}

// ServerProxyActive reports whether the server proxy is active: either
// openConns > 0 or hasActivity with sinceLastSec < ServerActiveGraceSec.
func ServerProxyActive(openConns uint32, hasActivity bool, sinceLastSec uint32) bool {
	return bool(C.sv_proxy_active(C.uint32_t(openConns), C.bool(hasActivity), C.uint32_t(sinceLastSec)))
}

// ServerIcon is the server 3-color tray icon code: ServerIconGray,
// ServerIconYellow or ServerIconGreen.
func ServerIcon(mode, ts uint32, bridgesReady bool) uint32 {
	return uint32(C.sv_icon(C.uint32_t(mode), C.uint32_t(ts), C.bool(bridgesReady)))
}

// ServerStatus is the server status code: StatusOff, or the tailnet state.
func ServerStatus(mode, ts uint32) uint32 {
	return uint32(C.sv_status(C.uint32_t(mode), C.uint32_t(ts)))
}

// ServerShowLogin reports whether the server offers the login link.
func ServerShowLogin(mode, ts uint32) bool {
	return bool(C.sv_show_login(C.uint32_t(mode), C.uint32_t(ts)))
}

// ServerWritesAgent reports whether the server writes its launchd job.
func ServerWritesAgent(inBundle, noSystem bool) bool {
	return bool(C.sv_writes_agent(C.bool(inBundle), C.bool(noSystem)))
}

// ServerQuitUnloadsAgent reports whether "Выход" unloads the launchd job.
func ServerQuitUnloadsAgent(inBundle, noSystem bool) bool {
	return bool(C.sv_quit_unloads_agent(C.bool(inBundle), C.bool(noSystem)))
}

// ServerBadPlace reports whether the server runs from a bad place: a
// translocated path, a read-only volume, or an external/network volume.
func ServerBadPlace(translocated, readOnly, externalVol bool) bool {
	return bool(C.sv_bad_place(C.bool(translocated), C.bool(readOnly), C.bool(externalVol)))
}

// ServerStartPlan is the start plan: StartServe, StartHandover or
// StartRefusePlace.
func ServerStartPlan(envIsLabel, inBundle, noSystem, devFlags, badPlace bool) uint32 {
	return uint32(C.sv_start_plan(C.bool(envIsLabel), C.bool(inBundle), C.bool(noSystem), C.bool(devFlags), C.bool(badPlace)))
}

// ServerBusyIsNotice reports whether a busy lock is shown as a calm notice
// for plan.
func ServerBusyIsNotice(plan uint32) bool {
	return bool(C.sv_busy_is_notice(C.uint32_t(plan)))
}

// ServerHandoverStep is the hand-over step for the state of the loaded job.
func ServerHandoverStep(jobLoaded, jobPIDIsSelf bool) uint32 {
	return uint32(C.sv_handover_step(C.bool(jobLoaded), C.bool(jobPIDIsSelf)))
}

// ServerHandoverDone reports whether the hand-over to launchd is done.
func ServerHandoverDone(bootstrapOK, jobRuns bool) bool {
	return bool(C.sv_handover_done(C.bool(bootstrapOK), C.bool(jobRuns)))
}

// ServerPeerAllowed reports whether a peer is allowed to open new connections in mode.
func ServerPeerAllowed(mode uint32, peerBlocked bool) bool {
	return bool(C.sv_peer_allowed(C.uint32_t(mode), C.bool(peerBlocked)))
}

// ServerClientState returns the display state code for one client peer.
func ServerClientState(blocked bool, openConns uint32, recent, online bool) uint32 {
	return uint32(C.sv_client_state(C.bool(blocked), C.uint32_t(openConns), C.bool(recent), C.bool(online)))
}

// ServerShowUnblockAll reports whether the global unblock-all action is shown.
func ServerShowUnblockAll(blockedCount uint32) bool {
	return bool(C.sv_show_unblock_all(C.uint32_t(blockedCount)))
}

// ServerShowCopyBridges reports whether the copy-bridge-key action is shown.
func ServerShowCopyBridges(bridgeCount uint32) bool {
	return bool(C.sv_show_copy_bridges(C.uint32_t(bridgeCount)))
}
