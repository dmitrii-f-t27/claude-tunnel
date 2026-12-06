//go:build !cgo

// Package rules holds the decisions of Claude Tunnel, written in t27.
//
// When CGO is disabled (e.g., cross-compiling for Windows), this file
// exports the package API by delegating to the pure-Go mirrors in pure.go,
// which parity_test.go proves identical to the compiled t27 C headers.
package rules

import "net/netip"

// ---------------------------------------------------------------- proxy

// Ports of the server proxy.
const (
	// ServerListenPort is the tailnet port of the server proxy.
	ServerListenPort int = purePXListenPort
	// TLSPort is the only port a CONNECT may ask for.
	TLSPort int = purePXPortTLS
)

// Proxy verdicts: ProxyGo to go on, else the HTTP status to reply.
const (
	ProxyGo               int = purePXGo
	ProxyBadRequest       int = purePXBadRequest
	ProxyForbidden        int = purePXForbidden
	ProxyMethodNotAllowed int = purePXMethodNotAllowed
	ProxyBadGateway       int = purePXBadGateway
)

// ProxyRequest is the verdict on a request line. port is the port parsed
// strictly (0 when it is not a canonical decimal port).
func ProxyRequest(isConnect, hostOK bool, port uint32) int {
	return pureProxyRequest(isConnect, hostOK, port)
}

// ProxyAfterResolve is the verdict after name resolution; allowed is the
// number of resolved addresses that may be dialed.
func ProxyAfterResolve(resolved bool, allowed int) int {
	return pureProxyAfterResolve(resolved, allowed)
}

// ProxyAfterDial is the verdict after dialing the allowed addresses.
func ProxyAfterDial(connected bool) int {
	return pureProxyAfterDial(connected)
}

// AddrAllowed reports whether a resolved address may be dialed. An invalid
// address is never allowed.
func AddrAllowed(a netip.Addr) bool {
	return pureAddrAllowed(a)
}

// ---------------------------------------------------------------- PAC

// PACHostMax is the longest host PACHostMatches reads, in bytes.
const PACHostMax int = purePACHostMax

// PACDomains returns the Claude domains, in order. Each also covers its
// subdomains.
func PACDomains() []string {
	return purePACDomains()
}

// PACHostMatches reports whether host is a Claude host: after one trailing
// dot is dropped and A-Z is lowered, equal to a domain or ending in "." +
// domain. A host longer than PACHostMax is not.
func PACHostMatches(host string) bool {
	return purePACHostMatches(host)
}

// ---------------------------------------------------------------- client

// Client local ports, exit codes and the check cadence.
const (
	ClientProxyPort int = pureCLProxyPort
	ClientPACPort   int = pureCLPACPort

	ExitOK            int = pureCLExitOK
	ExitFail          int = pureCLExitFail
	ExitForbiddenHost int = pureCLExitForbiddenHost
	ExitTranslocated  int = pureCLExitTranslocated

	// WatchEvery is how many 5 s ticks pass between full checks.
	WatchEvery int = pureCLWatchEvery
)

// -mode flag codes.
const (
	ModeFlagNone   int = pureCLModeFlagNone
	ModeFlagServer int = pureCLModeFlagServer
	ModeFlagClient int = pureCLModeFlagClient
)

// Server address sources.
const (
	AddrFromFlag int = pureCLAddrFlag
	AddrFromFile int = pureCLAddrFile
	AddrDefault  int = pureCLAddrDefault
)

// PAC state of one network service.
const (
	PACStateNone  int = pureCLPACNone
	PACStateOurs  int = pureCLPACOurs
	PACStateOther int = pureCLPACOther
)

// Client menu line codes and alert bits.
const (
	DirectOpen      int = pureCLDirectOpen
	DirectClosed    int = pureCLDirectClosed
	DirectUnchecked int = pureCLDirectUnchecked

	SitesNo        int = pureCLSitesNo
	SitesYes       int = pureCLSitesYes
	SitesUnchecked int = pureCLSitesUnchecked

	AlertRebuild      int = pureCLAlertRebuild
	AlertNoProtection int = pureCLAlertNoProtection
)

// Client tray icon codes (specs/client_rules.t27).
const (
	ClientIconGray   uint32 = pureCLIconGray
	ClientIconYellow uint32 = pureCLIconYellow
	ClientIconGreen  uint32 = pureCLIconGreen
)

// App bitmask and process kind constants (specs/client_rules.t27).
const (
	AppChrome       uint32 = pureCLAppChrome
	AppAntigravity  uint32 = pureCLAppAntigravity
	AppClaude       uint32 = pureCLAppClaude
	AppCodex        uint32 = pureCLAppCodex
	AppChatGPT      uint32 = pureCLAppChatGPT
	AppGemini       uint32 = pureCLAppGemini
	AppComet        uint32 = pureCLAppComet
	AppBrowserClaw  uint32 = pureCLAppBrowserClaw
	AppBrowserOS    uint32 = pureCLAppBrowserOS
	AppBrowserOSNeo uint32 = pureCLAppBrowserOSNeo
	AppFirefox      uint32 = pureCLAppFirefox
	AppOrca         uint32 = pureCLAppOrca
	AppAll          uint32 = pureCLAppAll
	AppDefault      uint32 = pureCLAppDefault

	ProcOther          uint32 = pureCLProcOther
	ProcSelf           uint32 = pureCLProcSelf
	ProcChrome         uint32 = pureCLProcChrome
	ProcAntigravity    uint32 = pureCLProcAntigravity
	ProcClaude         uint32 = pureCLProcClaude
	ProcCodex          uint32 = pureCLProcCodex
	ProcChatGPT        uint32 = pureCLProcChatGPT
	ProcGemini         uint32 = pureCLProcGemini
	ProcComet          uint32 = pureCLProcComet
	ProcBrowserClaw    uint32 = pureCLProcBrowserClaw
	ProcBrowserOS      uint32 = pureCLProcBrowserOS
	ProcBrowserOSNeo   uint32 = pureCLProcBrowserOSNeo
	ProcBrowserClawNeo uint32 = pureCLProcBrowserClawNeo
	ProcFirefox        uint32 = pureCLProcFirefox
	ProcOrca           uint32 = pureCLProcOrca
)

// ClientMayStart is the host-guard decision.
func ClientMayStart(listExists, idError, listed bool) bool {
	return pureClientMayStart(listExists, idError, listed)
}

// ClientGate is the start gate: ExitOK to go on, else the exit code.
func ClientGate(mayStart, translocated bool) int {
	return pureClientGate(mayStart, translocated)
}

// ClientShouldApply reports whether client system changes are allowed.
func ClientShouldApply(noSystemFlag, envSet, serverDirExists bool) bool {
	return pureClientShouldApply(noSystemFlag, envSet, serverDirExists)
}

// ClientSystemAllowed is ClientShouldApply and not translocated.
func ClientSystemAllowed(noSystemFlag, envSet, serverDirExists, translocated bool) bool {
	return pureClientSystemAllowed(noSystemFlag, envSet, serverDirExists, translocated)
}

// ClientModeIsServer applies the -mode flag code over the executable name.
func ClientModeIsServer(flag int, exeIsServer bool) bool {
	return pureClientModeIsServer(flag, exeIsServer)
}

// ClientAddrSource picks where the server address comes from.
func ClientAddrSource(flagSet, fileHasText bool) int {
	return pureClientAddrSource(flagSet, fileHasText)
}

// ClientPACState is the PAC state of one service.
func ClientPACState(enabled, urlIsOurs, urlEmpty bool) int {
	return pureClientPACState(enabled, urlIsOurs, urlEmpty)
}

// ClientAllOurs reports whether there is at least one service and all use
// our PAC URL.
func ClientAllOurs(total, ours int) bool {
	return pureClientAllOurs(total, ours)
}

// ClientTitleOK reports whether the client title is OK.
func ClientTitleOK(tunnelOK, v4Blocked, v6Blocked bool) bool {
	return pureClientTitleOK(tunnelOK, v4Blocked, v6Blocked)
}

// ClientIcon returns the client tray icon code (ClientIconGray,
// ClientIconYellow, or ClientIconGreen).
func ClientIcon(tunnelOK, v4Blocked, v6Blocked, internetOK bool) uint32 {
	return pureClientIcon(tunnelOK, v4Blocked, v6Blocked, internetOK)
}

// ClientDirect is the direct-access line code.
func ClientDirect(tunnelOK, v4Blocked, v6Blocked bool) int {
	return pureClientDirect(tunnelOK, v4Blocked, v6Blocked)
}

// ClientSites is the Claude sites line code.
func ClientSites(checked, allOurs bool) int {
	return pureClientSites(checked, allOurs)
}

// ClientServerOnline reports whether the home server is shown online.
func ClientServerOnline(found, online bool) bool {
	return pureClientServerOnline(found, online)
}

// ClientAlerts returns the alert bits.
func ClientAlerts(needsLogin, seeded, protectionMissing bool) int {
	return pureClientAlerts(needsLogin, seeded, protectionMissing)
}

// ClientShowLogin reports whether the login link is offered.
func ClientShowLogin(needsLogin, seeded bool) bool {
	return pureClientShowLogin(needsLogin, seeded)
}

// ClientWatchChecks reports whether watch tick runs the full check.
func ClientWatchChecks(stateChanged bool, tick uint32) bool {
	return pureClientWatchChecks(stateChanged, tick)
}

// ClientAutoApply reports whether the system changes are applied on start.
func ClientAutoApply(allowed, installed bool) bool {
	return pureClientAutoApply(allowed, installed)
}

// ClientDisableQuits reports whether "Выключить" ends the program.
func ClientDisableQuits(allowed, undoOK bool) bool {
	return pureClientDisableQuits(allowed, undoOK)
}

// ClientBadPlace reports whether the client runs from a bad place: a
// translocated path, or a bundle on a read-only or external/network volume.
func ClientBadPlace(translocated, inBundle, readOnly, externalVol bool) bool {
	return pureClientBadPlace(translocated, inBundle, readOnly, externalVol)
}

// ClientDialPeer reports whether the client dials the server peer found by
// its hostname instead of the address from source.
func ClientDialPeer(source int, peerFound bool) bool {
	return pureClientDialPeer(source, peerFound)
}

// ClientPrefers reports whether a candidate server peer replaces the best
// one so far.
func ClientPrefers(candOnline, bestOnline bool) bool {
	return pureClientPrefers(candOnline, bestOnline)
}

// ClientShouldTunnel reports whether a connection from procKind targeting
// domainApp should be routed through the tunnel under mask.
func ClientShouldTunnel(mask, procKind, domainApp uint32) bool {
	return pureClientShouldTunnel(mask, procKind, domainApp)
}

// ClientShouldProbeTunnel reports whether the client should probe the tunnel
// via Tailscale or configured HTTPS bridges.
func ClientShouldProbeTunnel(tsRunning, hasBridges bool) bool {
	return pureClientShouldProbeTunnel(tsRunning, hasBridges)
}

// ClientTryTSFirst reports whether the client should try Tailscale before
// falling back to HTTPS bridges.
func ClientTryTSFirst(tsRunning, hasBridges bool) bool {
	return pureClientTryTSFirst(tsRunning, hasBridges)
}

// ClientSeedReplace reports whether an embedded seed should overwrite
// tailscaled.state inside stateDir.
func ClientSeedReplace(stateExists, markerMatches bool) bool {
	return pureClientSeedReplace(stateExists, markerMatches)
}

// ---------------------------------------------------------------- server

// Server modes and menu actions.
const (
	ModeOn  uint32 = pureSVModeOn
	ModeOff uint32 = pureSVModeOff

	ActDisable uint32 = pureSVActDisable
	ActEnable  uint32 = pureSVActEnable
	ActQuit    uint32 = pureSVActQuit
)

// Tailnet state codes, the off status, and the server title codes.
const (
	TSOther            uint32 = pureSVTSOther
	TSRunning          uint32 = pureSVTSRunning
	TSNeedsLogin       uint32 = pureSVTSNeedsLogin
	TSNeedsMachineAuth uint32 = pureSVTSNeedsMachineAuth
	TSStarting         uint32 = pureSVTSStarting
	TSStopped          uint32 = pureSVTSStopped
	StatusOff          uint32 = pureSVStatusOff

	TitleNo  uint32 = pureSVTitleNo
	TitleOK  uint32 = pureSVTitleOK
	TitleOff uint32 = pureSVTitleOff

	ServerIconGray       uint32 = pureSVIconGray
	ServerIconYellow     uint32 = pureSVIconYellow
	ServerIconGreen      uint32 = pureSVIconGreen
	ServerActiveGraceSec uint32 = pureSVServerActiveGraceSec
)

// Server start plans and hand-over steps.
const (
	StartServe       uint32 = pureSVStartServe
	StartHandover    uint32 = pureSVStartHandover
	StartRefusePlace uint32 = pureSVStartRefusePlace

	HandoverServe                uint32 = pureSVHandoverServe
	HandoverBootstrap            uint32 = pureSVHandoverBootstrap
	HandoverBootoutThenBootstrap uint32 = pureSVHandoverBootoutThenBootstrap

	ClientOffline uint32 = pureSVClientOffline
	ClientOnline  uint32 = pureSVClientOnline
	ClientRecent  uint32 = pureSVClientRecent
	ClientActive  uint32 = pureSVClientActive
	ClientBlocked uint32 = pureSVClientBlocked
)

// ServerNextMode is the mode after a menu action.
func ServerNextMode(mode, action uint32) uint32 {
	return pureServerNextMode(mode, action)
}

// ServerAccepts reports whether the proxy serves in mode.
func ServerAccepts(mode uint32) bool {
	return pureServerAccepts(mode)
}

// ServerShowDisable reports whether "Выключить" is shown in mode.
func ServerShowDisable(mode uint32) bool {
	return pureServerShowDisable(mode)
}

// ServerShowEnable reports whether "Включить" is shown in mode.
func ServerShowEnable(mode uint32) bool {
	return pureServerShowEnable(mode)
}

// ServerExits reports whether an action ends the program.
func ServerExits(action uint32) bool {
	return pureServerExits(action)
}

// ServerTitle is the server title code.
func ServerTitle(mode, ts uint32) uint32 {
	return pureServerTitle(mode, ts)
}

// ServerProxyActive reports whether the server proxy is active: either
// openConns > 0 or hasActivity with sinceLastSec < ServerActiveGraceSec.
func ServerProxyActive(openConns uint32, hasActivity bool, sinceLastSec uint32) bool {
	return pureServerProxyActive(openConns, hasActivity, sinceLastSec)
}

// ServerIcon is the server 3-color tray icon code: ServerIconGray,
// ServerIconYellow or ServerIconGreen.
func ServerIcon(mode, ts uint32, bridgesReady bool) uint32 {
	return pureServerIcon(mode, ts, bridgesReady)
}

// ServerStatus is the server status code: StatusOff, or the tailnet state.
func ServerStatus(mode, ts uint32) uint32 {
	return pureServerStatus(mode, ts)
}

// ServerShowLogin reports whether the server offers the login link.
func ServerShowLogin(mode, ts uint32) bool {
	return pureServerShowLogin(mode, ts)
}

// ServerWritesAgent reports whether the server writes its launchd job.
func ServerWritesAgent(inBundle, noSystem bool) bool {
	return pureServerWritesAgent(inBundle, noSystem)
}

// ServerQuitUnloadsAgent reports whether "Выход" unloads the launchd job.
func ServerQuitUnloadsAgent(inBundle, noSystem bool) bool {
	return pureServerQuitUnloadsAgent(inBundle, noSystem)
}

// ServerBadPlace reports whether the server runs from a bad place: a
// translocated path, a read-only volume, or an external/network volume.
func ServerBadPlace(translocated, readOnly, externalVol bool) bool {
	return pureServerBadPlace(translocated, readOnly, externalVol)
}

// ServerStartPlan is the start plan: StartServe, StartHandover or
// StartRefusePlace.
func ServerStartPlan(envIsLabel, inBundle, noSystem, devFlags, badPlace bool) uint32 {
	return pureServerStartPlan(envIsLabel, inBundle, noSystem, devFlags, badPlace)
}

// ServerBusyIsNotice reports whether a busy lock is shown as a calm notice
// for plan.
func ServerBusyIsNotice(plan uint32) bool {
	return pureServerBusyIsNotice(plan)
}

// ServerHandoverStep is the hand-over step for the state of the loaded job.
func ServerHandoverStep(jobLoaded, jobPIDIsSelf bool) uint32 {
	return pureServerHandoverStep(jobLoaded, jobPIDIsSelf)
}

// ServerHandoverDone reports whether the hand-over to launchd is done.
func ServerHandoverDone(bootstrapOK, jobRuns bool) bool {
	return pureServerHandoverDone(bootstrapOK, jobRuns)
}

// ServerPeerAllowed reports whether a peer is allowed to open new connections in mode.
func ServerPeerAllowed(mode uint32, peerBlocked bool) bool {
	return pureServerPeerAllowed(mode, peerBlocked)
}

// ServerClientState returns the display state code for one client peer.
func ServerClientState(blocked bool, openConns uint32, recent, online bool) uint32 {
	return pureServerClientState(blocked, openConns, recent, online)
}

// ServerShowUnblockAll reports whether the global unblock-all action is shown.
func ServerShowUnblockAll(blockedCount uint32) bool {
	return pureServerShowUnblockAll(blockedCount)
}

// ServerShowCopyBridges reports whether the copy-bridge-key action is shown.
func ServerShowCopyBridges(bridgeCount uint32) bool {
	return pureServerShowCopyBridges(bridgeCount)
}
