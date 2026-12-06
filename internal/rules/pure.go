package rules

import "net/netip"

// Pure Go mirrors of specs/*.t27. Both the cgo and !cgo builds compile this
// file: under !cgo, rules_nocgo.go exports these functions directly; under
// cgo, parity_test.go asserts that every constant and function matches C.

// ---------------------------------------------------------------- proxy

const (
	purePXListenPort int = 8443
	purePXPortTLS    int = 443

	purePXGo               int = 0
	purePXBadRequest       int = 400
	purePXForbidden        int = 403
	purePXMethodNotAllowed int = 405
	purePXBadGateway       int = 502
)

func pureProxyRequest(isConnect, hostOK bool, port uint32) int {
	if !isConnect {
		return purePXMethodNotAllowed
	}
	if !hostOK {
		return purePXBadRequest
	}
	if port != uint32(purePXPortTLS) {
		return purePXForbidden
	}
	return purePXGo
}

func pureProxyAfterResolve(resolved bool, allowed int) int {
	if allowed < 0 {
		allowed = 0
	}
	if !resolved {
		return purePXBadGateway
	}
	if allowed == 0 {
		return purePXForbidden
	}
	return purePXGo
}

func pureProxyAfterDial(connected bool) int {
	if !connected {
		return purePXBadGateway
	}
	return purePXGo
}

func pureV4Allowed(a, b, c, d uint8) bool {
	_ = c
	_ = d
	if a == 0 {
		return false
	}
	if a == 10 {
		return false
	}
	if a == 100 && (b&192) == 64 {
		return false
	}
	if a == 127 {
		return false
	}
	if a == 169 && b == 254 {
		return false
	}
	if a == 172 && (b&240) == 16 {
		return false
	}
	if a == 192 && b == 168 {
		return false
	}
	if (a & 240) == 224 {
		return false
	}
	return true
}

func pureV6Allowed(ip [16]uint8) bool {
	var zeros uint32
	for i := 0; i < 10; i++ {
		if ip[i] == 0 {
			zeros++
		}
	}
	if zeros == 10 && ip[10] == 255 && ip[11] == 255 {
		return pureV4Allowed(ip[12], ip[13], ip[14], ip[15])
	}
	var head uint32
	for i := 0; i < 15; i++ {
		if ip[i] == 0 {
			head++
		}
	}
	if head == 15 && ip[15] == 0 {
		return false
	}
	if head == 15 && ip[15] == 1 {
		return false
	}
	if (ip[0] & 254) == 252 {
		return false
	}
	if ip[0] == 254 && (ip[1]&192) == 128 {
		return false
	}
	if ip[0] == 255 {
		return false
	}
	return true
}

func pureAddrAllowed(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	if a.Is4() {
		b := a.As4()
		return pureV4Allowed(b[0], b[1], b[2], b[3])
	}
	return pureV6Allowed(a.As16())
}

// ---------------------------------------------------------------- PAC

const purePACHostMax int = 256

var purePACDomainList = [5]string{
	"claude.ai",
	"claude.com",
	"anthropic.com",
	"orca.dev",
	"onorca.dev",
}

func purePACDomains() []string {
	out := make([]string, len(purePACDomainList))
	copy(out, purePACDomainList[:])
	return out
}

func purePACLower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

func purePACEndsWith(host []byte, n int, dom string) bool {
	dl := len(dom)
	if dl == 0 || dl > n {
		return false
	}
	start := n - dl
	for i := 0; i < dl; i++ {
		if purePACLower(host[start+i]) != dom[i] {
			return false
		}
	}
	return true
}

func purePACHostMatches(host string) bool {
	if len(host) > purePACHostMax {
		return false
	}
	buf := []byte(host)
	n := len(buf)
	if n > 0 && buf[n-1] == '.' {
		n--
	}
	for _, dom := range purePACDomainList {
		dl := len(dom)
		if purePACEndsWith(buf, n, dom) {
			if n == dl || buf[n-dl-1] == '.' {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------- client

const (
	pureCLProxyPort int = 17890
	pureCLPACPort   int = 17891

	pureCLExitOK            int = 0
	pureCLExitFail          int = 1
	pureCLExitForbiddenHost int = 3
	pureCLExitTranslocated  int = 4

	pureCLWatchEvery int = 12
)

const (
	pureCLModeFlagNone   int = 0
	pureCLModeFlagServer int = 1
	pureCLModeFlagClient int = 2
)

const (
	pureCLAddrFlag    int = 0
	pureCLAddrFile    int = 1
	pureCLAddrDefault int = 2
)

const (
	pureCLPACNone  int = 0
	pureCLPACOurs  int = 1
	pureCLPACOther int = 2
)

const (
	pureCLDirectOpen      int = 0
	pureCLDirectClosed    int = 1
	pureCLDirectUnchecked int = 2

	pureCLSitesNo        int = 0
	pureCLSitesYes       int = 1
	pureCLSitesUnchecked int = 2

	pureCLAlertRebuild      int = 1
	pureCLAlertNoProtection int = 2
)

const (
	pureCLIconGray   uint32 = 0
	pureCLIconYellow uint32 = 1
	pureCLIconGreen  uint32 = 2
)

const (
	pureCLAppChrome       uint32 = 1
	pureCLAppAntigravity  uint32 = 2
	pureCLAppClaude       uint32 = 4
	pureCLAppCodex        uint32 = 8
	pureCLAppChatGPT      uint32 = 16
	pureCLAppGemini       uint32 = 32
	pureCLAppComet        uint32 = 64
	pureCLAppBrowserClaw  uint32 = 128
	pureCLAppBrowserOS    uint32 = 256
	pureCLAppBrowserOSNeo uint32 = 512
	pureCLAppFirefox      uint32 = 1024
	pureCLAppOrca         uint32 = 2048
	pureCLAppAll          uint32 = 4095
	pureCLAppDefault      uint32 = 2110

	pureCLProcOther          uint32 = 0
	pureCLProcSelf           uint32 = 1
	pureCLProcChrome         uint32 = 2
	pureCLProcAntigravity    uint32 = 3
	pureCLProcClaude         uint32 = 4
	pureCLProcCodex          uint32 = 5
	pureCLProcChatGPT        uint32 = 6
	pureCLProcGemini         uint32 = 7
	pureCLProcComet          uint32 = 8
	pureCLProcBrowserClaw    uint32 = 9
	pureCLProcBrowserOS      uint32 = 10
	pureCLProcBrowserOSNeo   uint32 = 11
	pureCLProcBrowserClawNeo uint32 = 12
	pureCLProcFirefox        uint32 = 13
	pureCLProcOrca           uint32 = 14
)

func pureClientMayStart(listExists, idError, listed bool) bool {
	if !listExists {
		return true
	}
	if idError {
		return false
	}
	return !listed
}

func pureClientGate(mayStart, translocated bool) int {
	if !mayStart {
		return pureCLExitForbiddenHost
	}
	if translocated {
		return pureCLExitTranslocated
	}
	return pureCLExitOK
}

func pureClientShouldApply(noSystemFlag, envSet, serverDirExists bool) bool {
	return !noSystemFlag && !envSet && !serverDirExists
}

func pureClientSystemAllowed(noSystemFlag, envSet, serverDirExists, translocated bool) bool {
	return pureClientShouldApply(noSystemFlag, envSet, serverDirExists) && !translocated
}

func pureClientModeIsServer(flag int, exeIsServer bool) bool {
	f := uint32(flag)
	if f == uint32(pureCLModeFlagServer) {
		return true
	}
	if f == uint32(pureCLModeFlagClient) {
		return false
	}
	return exeIsServer
}

func pureClientAddrSource(flagSet, fileHasText bool) int {
	if flagSet {
		return pureCLAddrFlag
	}
	if fileHasText {
		return pureCLAddrFile
	}
	return pureCLAddrDefault
}

func pureClientPACState(enabled, urlIsOurs, urlEmpty bool) int {
	if enabled && urlIsOurs {
		return pureCLPACOurs
	}
	if enabled && !urlEmpty {
		return pureCLPACOther
	}
	return pureCLPACNone
}

func pureClientAllOurs(total, ours int) bool {
	return uint32(total) > 0 && uint32(ours) == uint32(total)
}

func pureClientTitleOK(tunnelOK, v4Blocked, v6Blocked bool) bool {
	return tunnelOK && v4Blocked && v6Blocked
}

func pureClientIcon(tunnelOK, v4Blocked, v6Blocked, internetOK bool) uint32 {
	if pureClientTitleOK(tunnelOK, v4Blocked, v6Blocked) {
		return pureCLIconGreen
	}
	if tunnelOK || internetOK {
		return pureCLIconYellow
	}
	return pureCLIconGray
}

func pureClientDirect(tunnelOK, v4Blocked, v6Blocked bool) int {
	if !v4Blocked || !v6Blocked {
		return pureCLDirectOpen
	}
	if tunnelOK {
		return pureCLDirectClosed
	}
	return pureCLDirectUnchecked
}

func pureClientSites(checked, allOurs bool) int {
	if !checked {
		return pureCLSitesUnchecked
	}
	if allOurs {
		return pureCLSitesYes
	}
	return pureCLSitesNo
}

func pureClientServerOnline(found, online bool) bool {
	return found && online
}

func pureClientAlerts(needsLogin, seeded, protectionMissing bool) int {
	var bits int
	if needsLogin && seeded {
		bits |= pureCLAlertRebuild
	}
	if protectionMissing {
		bits |= pureCLAlertNoProtection
	}
	return bits
}

func pureClientShowLogin(needsLogin, seeded bool) bool {
	return needsLogin && !seeded
}

func pureClientWatchChecks(stateChanged bool, tick uint32) bool {
	return stateChanged || (tick%uint32(pureCLWatchEvery)) == 0
}

func pureClientAutoApply(allowed, installed bool) bool {
	return allowed && !installed
}

func pureClientDisableQuits(allowed, undoOK bool) bool {
	return !allowed || undoOK
}

func pureClientBadPlace(translocated, inBundle, readOnly, externalVol bool) bool {
	if translocated {
		return true
	}
	return inBundle && (readOnly || externalVol)
}

func pureClientDialPeer(source int, peerFound bool) bool {
	return uint32(source) == uint32(pureCLAddrDefault) && peerFound
}

func pureClientPrefers(candOnline, bestOnline bool) bool {
	return candOnline && !bestOnline
}

func pureClientBrowserAppBits(procKind uint32) uint32 {
	switch procKind {
	case pureCLProcChrome:
		return pureCLAppChrome
	case pureCLProcComet:
		return pureCLAppComet
	case pureCLProcBrowserClaw:
		return pureCLAppBrowserClaw
	case pureCLProcBrowserOS:
		return pureCLAppBrowserOS
	case pureCLProcBrowserOSNeo:
		return pureCLAppBrowserOSNeo
	case pureCLProcBrowserClawNeo:
		return pureCLAppBrowserClaw | pureCLAppBrowserOSNeo
	case pureCLProcFirefox:
		return pureCLAppFirefox
	default:
		return 0
	}
}

func pureClientProcAppBit(procKind uint32) uint32 {
	switch procKind {
	case pureCLProcAntigravity:
		return pureCLAppAntigravity
	case pureCLProcClaude:
		return pureCLAppClaude
	case pureCLProcCodex:
		return pureCLAppCodex
	case pureCLProcChatGPT:
		return pureCLAppChatGPT
	case pureCLProcGemini:
		return pureCLAppGemini
	case pureCLProcOrca:
		return pureCLAppOrca
	default:
		return 0
	}
}

func pureClientShouldTunnel(mask, procKind, domainApp uint32) bool {
	if procKind == pureCLProcSelf {
		return true
	}
	if browserBits := pureClientBrowserAppBits(procKind); browserBits != 0 {
		if (mask & browserBits) != 0 {
			return true
		}
		return domainApp != 0 && (mask&domainApp) != 0
	}
	bit := pureClientProcAppBit(procKind)
	if bit != 0 {
		return (mask & bit) != 0
	}
	return domainApp != 0 && (mask&domainApp) != 0
}

func pureClientShouldProbeTunnel(tsRunning, hasBridges bool) bool {
	return tsRunning || hasBridges
}

func pureClientTryTSFirst(tsRunning, hasBridges bool) bool {
	return tsRunning || !hasBridges
}

func pureClientSeedReplace(stateExists, markerMatches bool) bool {
	if !stateExists {
		return true
	}
	return !markerMatches
}

// ---------------------------------------------------------------- server

const (
	pureSVModeOn  uint32 = 0
	pureSVModeOff uint32 = 1

	pureSVActDisable uint32 = 0
	pureSVActEnable  uint32 = 1
	pureSVActQuit    uint32 = 2
)

const (
	pureSVTSOther            uint32 = 0
	pureSVTSRunning          uint32 = 1
	pureSVTSNeedsLogin       uint32 = 2
	pureSVTSNeedsMachineAuth uint32 = 3
	pureSVTSStarting         uint32 = 4
	pureSVTSStopped          uint32 = 5
	pureSVStatusOff          uint32 = 100

	pureSVTitleNo  uint32 = 0
	pureSVTitleOK  uint32 = 1
	pureSVTitleOff uint32 = 2

	pureSVIconGray             uint32 = 0
	pureSVIconYellow           uint32 = 1
	pureSVIconGreen            uint32 = 2
	pureSVServerActiveGraceSec uint32 = 75
)

const (
	pureSVStartServe       uint32 = 0
	pureSVStartHandover    uint32 = 1
	pureSVStartRefusePlace uint32 = 2

	pureSVHandoverServe                uint32 = 0
	pureSVHandoverBootstrap            uint32 = 1
	pureSVHandoverBootoutThenBootstrap uint32 = 2

	pureSVClientOffline uint32 = 0
	pureSVClientOnline  uint32 = 1
	pureSVClientRecent  uint32 = 2
	pureSVClientActive  uint32 = 3
	pureSVClientBlocked uint32 = 4
)

func pureServerNextMode(mode, action uint32) uint32 {
	if action == pureSVActDisable {
		return pureSVModeOff
	}
	if action == pureSVActEnable {
		return pureSVModeOn
	}
	return mode
}

func pureServerAccepts(mode uint32) bool {
	return mode == pureSVModeOn
}

func pureServerShowDisable(mode uint32) bool {
	return mode == pureSVModeOn
}

func pureServerShowEnable(mode uint32) bool {
	return mode != pureSVModeOn
}

func pureServerExits(action uint32) bool {
	return action == pureSVActQuit
}

func pureServerTitle(mode, ts uint32) uint32 {
	if mode != pureSVModeOn {
		return pureSVTitleOff
	}
	if ts == pureSVTSRunning {
		return pureSVTitleOK
	}
	return pureSVTitleNo
}

func pureServerProxyActive(openConns uint32, hasActivity bool, sinceLastSec uint32) bool {
	if openConns > 0 {
		return true
	}
	if hasActivity && sinceLastSec < pureSVServerActiveGraceSec {
		return true
	}
	return false
}

func pureServerIcon(mode, ts uint32, bridgesReady bool) uint32 {
	if mode != pureSVModeOn {
		return pureSVIconYellow
	}
	if ts == pureSVTSRunning || bridgesReady {
		return pureSVIconGreen
	}
	if ts == pureSVTSStarting || ts == pureSVTSNeedsLogin || ts == pureSVTSNeedsMachineAuth {
		return pureSVIconYellow
	}
	return pureSVIconGray
}

func pureServerStatus(mode, ts uint32) uint32 {
	if mode != pureSVModeOn {
		return pureSVStatusOff
	}
	return ts
}

func pureServerShowLogin(mode, ts uint32) bool {
	return mode == pureSVModeOn && ts == pureSVTSNeedsLogin
}

func pureServerWritesAgent(inBundle, noSystem bool) bool {
	return inBundle && !noSystem
}

func pureServerQuitUnloadsAgent(inBundle, noSystem bool) bool {
	return pureServerWritesAgent(inBundle, noSystem)
}

func pureServerBadPlace(translocated, readOnly, externalVol bool) bool {
	return translocated || readOnly || externalVol
}

func pureServerStartPlan(envIsLabel, inBundle, noSystem, devFlags, badPlace bool) uint32 {
	if envIsLabel {
		return pureSVStartServe
	}
	if !inBundle || noSystem || devFlags {
		return pureSVStartServe
	}
	if badPlace {
		return pureSVStartRefusePlace
	}
	return pureSVStartHandover
}

func pureServerBusyIsNotice(plan uint32) bool {
	return plan == pureSVStartHandover
}

func pureServerHandoverStep(jobLoaded, jobPIDIsSelf bool) uint32 {
	if jobPIDIsSelf {
		return pureSVHandoverServe
	}
	if jobLoaded {
		return pureSVHandoverBootoutThenBootstrap
	}
	return pureSVHandoverBootstrap
}

func pureServerHandoverDone(bootstrapOK, jobRuns bool) bool {
	return bootstrapOK && jobRuns
}

func pureServerPeerAllowed(mode uint32, peerBlocked bool) bool {
	if !pureServerAccepts(mode) {
		return false
	}
	return !peerBlocked
}

func pureServerClientState(blocked bool, openConns uint32, recent, online bool) uint32 {
	if blocked {
		return pureSVClientBlocked
	}
	if openConns > 0 {
		return pureSVClientActive
	}
	if recent {
		return pureSVClientRecent
	}
	if online {
		return pureSVClientOnline
	}
	return pureSVClientOffline
}

func pureServerShowUnblockAll(blockedCount uint32) bool {
	return blockedCount > 0
}

func pureServerShowCopyBridges(bridgeCount uint32) bool {
	return bridgeCount > 0
}
