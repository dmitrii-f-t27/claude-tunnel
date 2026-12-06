package rules

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const specsDir = "../../specs"

func fileSHA(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func specNames(t *testing.T) []string {
	t.Helper()
	specs, err := filepath.Glob(filepath.Join(specsDir, "*.t27"))
	if err != nil || len(specs) == 0 {
		t.Fatalf("no specs in %s: %v", specsDir, err)
	}
	var names []string
	for _, s := range specs {
		names = append(names, strings.TrimSuffix(filepath.Base(s), ".t27"))
	}
	return names
}

// TestManifest checks, without t27c, that the committed headers belong to
// the committed specs: SPECS.sha256 lists exactly every spec and every
// header, with their current sha256.
func TestManifest(t *testing.T) {
	f, err := os.Open("SPECS.sha256")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	listed := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		hash, path, ok := strings.Cut(sc.Text(), "  ")
		if !ok || len(hash) != 64 {
			t.Fatalf("bad manifest line %q", sc.Text())
		}
		listed[path] = hash
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}

	actual := map[string]string{}
	for _, n := range specNames(t) {
		actual["specs/"+n+".t27"] = fileSHA(t, filepath.Join(specsDir, n+".t27"))
	}
	headers, err := filepath.Glob("*.h")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range headers {
		actual["internal/rules/"+h] = fileSHA(t, h)
	}
	for path, hash := range actual {
		if listed[path] != hash {
			t.Errorf("%s: sha256 %s, manifest has %q: run scripts/gen-rules.sh", path, hash, listed[path])
		}
	}
	for path := range listed {
		if _, ok := actual[path]; !ok {
			t.Errorf("manifest lists %s, which does not exist", path)
		}
	}
	if len(headers) != len(specNames(t)) {
		t.Errorf("%d headers for %d specs", len(headers), len(specNames(t)))
	}
}

var testLine = regexp.MustCompile(`(?m)^test `)

// TestSpecSelfTests compiles each committed header with its own test
// runner and requires every test written in the spec to pass.
func TestSpecSelfTests(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Fatalf("no C compiler: %v", err)
	}
	dir := t.TempDir()
	for _, n := range specNames(t) {
		spec, err := os.ReadFile(filepath.Join(specsDir, n+".t27"))
		if err != nil {
			t.Fatal(err)
		}
		written := len(testLine.FindAll(spec, -1))
		if written == 0 {
			t.Errorf("%s: no tests written", n)
			continue
		}
		header, err := os.ReadFile(n + ".h")
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		src := filepath.Join(dir, n+"-test.c")
		bin := filepath.Join(dir, n+"-test")
		if err := os.WriteFile(src, header, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(cc, "-std=c11", "-Wall", "-Wshorten-64-to-32", "-Wno-parentheses-equality", "-Werror",
			"-DT27_TEST_MAIN", src, "-o", bin).CombinedOutput()
		if err != nil {
			t.Errorf("%s: cc: %v\n%s", n, err, out)
			continue
		}
		var stdout, stderr bytes.Buffer
		run := exec.Command(bin)
		run.Stdout, run.Stderr = &stdout, &stderr
		if err := run.Run(); err != nil {
			t.Errorf("%s: spec tests failed: %v\n%s%s", n, err, stdout.String(), stderr.String())
			continue
		}
		if want := fmt.Sprintf("All %d tests passed.\n", written); stdout.String() != want {
			t.Errorf("%s: output %q, want %q", n, stdout.String(), want)
		}
	}
}

// TestWrappersSmoke calls every wrapper once with a known answer.
func TestWrappersSmoke(t *testing.T) {
	check := func(name string, ok bool) {
		t.Helper()
		if !ok {
			t.Errorf("%s", name)
		}
	}

	// Proxy.
	check("ServerListenPort", ServerListenPort == 8443)
	check("TLSPort", TLSPort == 443)
	check("verdict codes are HTTP statuses", ProxyGo == 0 && ProxyBadRequest == http.StatusBadRequest &&
		ProxyForbidden == http.StatusForbidden && ProxyMethodNotAllowed == http.StatusMethodNotAllowed &&
		ProxyBadGateway == http.StatusBadGateway)
	check("ProxyRequest GET", ProxyRequest(false, true, 443) == ProxyMethodNotAllowed)
	check("ProxyRequest no host", ProxyRequest(true, false, 443) == ProxyBadRequest)
	check("ProxyRequest port", ProxyRequest(true, true, 80) == ProxyForbidden)
	check("ProxyRequest ok", ProxyRequest(true, true, 443) == ProxyGo)
	check("ProxyAfterResolve", ProxyAfterResolve(false, 1) == ProxyBadGateway &&
		ProxyAfterResolve(true, 0) == ProxyForbidden && ProxyAfterResolve(true, 2) == ProxyGo &&
		ProxyAfterResolve(true, -1) == ProxyForbidden)
	check("ProxyAfterDial", ProxyAfterDial(false) == ProxyBadGateway && ProxyAfterDial(true) == ProxyGo)
	for s, want := range map[string]bool{
		"160.79.104.10": true, "10.1.2.3": false, "100.64.0.1": false, "::ffff:127.0.0.1": false,
		"2607:6bc0::10": true, "fe80::1": false, "fe80::1%en0": false, "::": false, "ff02::1": false,
	} {
		check("AddrAllowed "+s, AddrAllowed(netip.MustParseAddr(s)) == want)
	}
	check("AddrAllowed invalid", !AddrAllowed(netip.Addr{}))

	// PAC.
	check("PACDomains", strings.Join(PACDomains(), ",") == "claude.ai,claude.com,anthropic.com,orca.dev,onorca.dev")
	check("PACHostMax", PACHostMax == 256)
	check("PACHostMatches", PACHostMatches("API.Anthropic.com.") && !PACHostMatches("anthropic.com.evil.org") &&
		PACHostMatches("orca.dev") && PACHostMatches("login.onorca.dev.") && !PACHostMatches("notorca.dev") &&
		!PACHostMatches(strings.Repeat("a.", 150)+"claude.ai") && PACHostMatches(strings.Repeat("a", 246)+".claude.ai"))

	// Client.
	check("client ports", ClientProxyPort == 17890 && ClientPACPort == 17891)
	check("exit codes", ExitOK == 0 && ExitFail == 1 && ExitForbiddenHost == 3 && ExitTranslocated == 4)
	check("WatchEvery", WatchEvery == 12)
	check("ClientMayStart", ClientMayStart(false, true, true) && !ClientMayStart(true, true, false) &&
		!ClientMayStart(true, false, true) && ClientMayStart(true, false, false))
	check("ClientGate", ClientGate(false, true) == ExitForbiddenHost && ClientGate(true, true) == ExitTranslocated &&
		ClientGate(true, false) == ExitOK)
	check("ClientShouldApply", ClientShouldApply(false, false, false) && !ClientShouldApply(false, false, true))
	check("ClientSystemAllowed", ClientSystemAllowed(false, false, false, false) && !ClientSystemAllowed(false, false, false, true))
	check("ClientModeIsServer", ClientModeIsServer(ModeFlagNone, true) && !ClientModeIsServer(ModeFlagClient, true) &&
		ClientModeIsServer(ModeFlagServer, false))
	check("ClientAddrSource", ClientAddrSource(true, true) == AddrFromFlag && ClientAddrSource(false, true) == AddrFromFile &&
		ClientAddrSource(false, false) == AddrDefault)
	check("ClientPACState", ClientPACState(true, true, false) == PACStateOurs && ClientPACState(true, false, false) == PACStateOther &&
		ClientPACState(true, false, true) == PACStateNone && ClientPACState(false, true, false) == PACStateNone)
	check("ClientAllOurs", !ClientAllOurs(0, 0) && ClientAllOurs(2, 2) && !ClientAllOurs(2, 1))
	check("ClientTitleOK", ClientTitleOK(true, true, true) && !ClientTitleOK(true, true, false))
	check("ClientIcon constants", ClientIconGray == 0 && ClientIconYellow == 1 && ClientIconGreen == 2)
	check("ClientIcon", ClientIcon(true, true, true, false) == ClientIconGreen &&
		ClientIcon(false, true, true, true) == ClientIconYellow &&
		ClientIcon(true, false, true, false) == ClientIconYellow &&
		ClientIcon(false, true, true, false) == ClientIconGray)
	check("ClientDirect", ClientDirect(true, true, true) == DirectClosed && ClientDirect(false, true, true) == DirectUnchecked &&
		ClientDirect(true, false, true) == DirectOpen)
	check("ClientSites", ClientSites(false, true) == SitesUnchecked && ClientSites(true, true) == SitesYes && ClientSites(true, false) == SitesNo)
	check("ClientServerOnline", ClientServerOnline(true, true) && !ClientServerOnline(true, false))
	check("ClientAlerts", ClientAlerts(true, true, true) == AlertRebuild|AlertNoProtection && ClientAlerts(true, false, false) == 0)
	check("ClientShowLogin", ClientShowLogin(true, false) && !ClientShowLogin(true, true))
	check("ClientWatchChecks", ClientWatchChecks(true, 1) && !ClientWatchChecks(false, 1) && ClientWatchChecks(false, 12))
	check("ClientAutoApply", ClientAutoApply(true, false) && !ClientAutoApply(true, true))
	check("ClientDisableQuits", ClientDisableQuits(false, false) && !ClientDisableQuits(true, false) && ClientDisableQuits(true, true))
	check("ClientBadPlace", ClientBadPlace(true, false, false, false) && ClientBadPlace(false, true, true, false) &&
		ClientBadPlace(false, true, false, true) && !ClientBadPlace(false, true, false, false) &&
		!ClientBadPlace(false, false, true, true))
	check("ClientDialPeer", ClientDialPeer(AddrDefault, true) && !ClientDialPeer(AddrDefault, false) &&
		!ClientDialPeer(AddrFromFlag, true) && !ClientDialPeer(AddrFromFile, true))
	check("ClientPrefers", ClientPrefers(true, false) && !ClientPrefers(true, true) && !ClientPrefers(false, false))
	check("app bitmask constants", AppChrome == 1 && AppAntigravity == 2 && AppClaude == 4 &&
		AppCodex == 8 && AppChatGPT == 16 && AppGemini == 32 &&
		AppComet == 64 && AppBrowserClaw == 128 && AppBrowserOS == 256 &&
		AppBrowserOSNeo == 512 && AppFirefox == 1024 && AppOrca == 2048 && AppAll == 4095 && AppDefault == 2110)
	check("proc constants", ProcOther == 0 && ProcSelf == 1 && ProcChrome == 2 &&
		ProcAntigravity == 3 && ProcClaude == 4 && ProcCodex == 5 && ProcChatGPT == 6 && ProcGemini == 7 &&
		ProcComet == 8 && ProcBrowserClaw == 9 && ProcBrowserOS == 10 && ProcBrowserOSNeo == 11 &&
		ProcBrowserClawNeo == 12 && ProcFirefox == 13 && ProcOrca == 14)
	check("ClientShouldTunnel", ClientShouldTunnel(0, ProcSelf, 0) &&
		!ClientShouldTunnel(AppDefault, ProcChrome, 0) &&
		ClientShouldTunnel(AppDefault, ProcChrome, AppClaude) &&
		ClientShouldTunnel(AppDefault, ProcChrome, AppOrca) &&
		ClientShouldTunnel(AppOrca, ProcOrca, 0) &&
		!ClientShouldTunnel(AppClaude, ProcOrca, AppClaude) &&
		ClientShouldTunnel(AppChrome, ProcChrome, 0) &&
		ClientShouldTunnel(AppComet, ProcComet, 0) &&
		!ClientShouldTunnel(AppDefault, ProcComet, 0) &&
		ClientShouldTunnel(AppBrowserClaw, ProcBrowserClawNeo, 0) &&
		ClientShouldTunnel(AppBrowserOSNeo, ProcBrowserClawNeo, 0) &&
		!ClientShouldTunnel(AppBrowserOS, ProcBrowserClawNeo, 0) &&
		ClientShouldTunnel(AppFirefox, ProcFirefox, 0) &&
		ClientShouldTunnel(AppCodex, ProcCodex, AppCodex|AppChatGPT) &&
		!ClientShouldTunnel(AppCodex, ProcChatGPT, AppCodex|AppChatGPT) &&
		ClientShouldTunnel(AppDefault, ProcOther, AppGemini) &&
		!ClientShouldTunnel(AppDefault, ProcOther, 0))
	check("ClientShouldProbeTunnel", !ClientShouldProbeTunnel(false, false) &&
		ClientShouldProbeTunnel(false, true) && ClientShouldProbeTunnel(true, false) &&
		ClientShouldProbeTunnel(true, true))
	check("ClientTryTSFirst", ClientTryTSFirst(false, false) &&
		!ClientTryTSFirst(false, true) && ClientTryTSFirst(true, false) &&
		ClientTryTSFirst(true, true))
	check("ClientSeedReplace", ClientSeedReplace(false, false) &&
		ClientSeedReplace(false, true) && ClientSeedReplace(true, false) &&
		!ClientSeedReplace(true, true))

	// Server.
	check("ServerNextMode", ServerNextMode(ModeOn, ActDisable) == ModeOff && ServerNextMode(ModeOff, ActEnable) == ModeOn &&
		ServerNextMode(ModeOff, ActQuit) == ModeOff)
	check("ServerAccepts", ServerAccepts(ModeOn) && !ServerAccepts(ModeOff))
	check("ServerShowDisable", ServerShowDisable(ModeOn) && !ServerShowDisable(ModeOff))
	check("ServerShowEnable", !ServerShowEnable(ModeOn) && ServerShowEnable(ModeOff))
	check("ServerExits", ServerExits(ActQuit) && !ServerExits(ActDisable) && !ServerExits(ActEnable))
	check("ServerTitle", ServerTitle(ModeOn, TSRunning) == TitleOK && ServerTitle(ModeOn, TSNeedsLogin) == TitleNo &&
		ServerTitle(ModeOff, TSRunning) == TitleOff)
	check("ServerActiveGraceSec", ServerActiveGraceSec == 75)
	check("ServerProxyActive", ServerProxyActive(1, false, 100) && !ServerProxyActive(0, false, 0) &&
		ServerProxyActive(0, true, 74) && !ServerProxyActive(0, true, 75))
	check("ServerIcon", ServerIconGray == 0 && ServerIconYellow == 1 && ServerIconGreen == 2 &&
		ServerIcon(ModeOn, TSRunning, false) == ServerIconGreen &&
		ServerIcon(ModeOn, TSStarting, true) == ServerIconGreen &&
		ServerIcon(ModeOn, TSStarting, false) == ServerIconYellow &&
		ServerIcon(ModeOn, TSNeedsLogin, false) == ServerIconYellow &&
		ServerIcon(ModeOn, TSStopped, false) == ServerIconGray &&
		ServerIcon(ModeOff, TSRunning, true) == ServerIconYellow)
	check("ServerStatus", ServerStatus(ModeOn, TSStarting) == TSStarting && ServerStatus(ModeOff, TSRunning) == StatusOff)
	check("ServerShowLogin", ServerShowLogin(ModeOn, TSNeedsLogin) && !ServerShowLogin(ModeOff, TSNeedsLogin))
	check("ServerWritesAgent", ServerWritesAgent(true, false) && !ServerWritesAgent(true, true) && !ServerWritesAgent(false, false))
	check("ServerQuitUnloadsAgent", ServerQuitUnloadsAgent(true, false) && !ServerQuitUnloadsAgent(false, false))
	check("ServerBadPlace", ServerBadPlace(true, false, false) && ServerBadPlace(false, true, false) &&
		ServerBadPlace(false, false, true) && !ServerBadPlace(false, false, false))
	check("ServerStartPlan", ServerStartPlan(true, true, false, false, false) == StartServe &&
		ServerStartPlan(false, true, false, false, false) == StartHandover &&
		ServerStartPlan(false, true, false, false, true) == StartRefusePlace &&
		ServerStartPlan(false, false, false, false, false) == StartServe &&
		ServerStartPlan(false, true, false, true, false) == StartServe)
	check("ServerBusyIsNotice", ServerBusyIsNotice(StartHandover) && !ServerBusyIsNotice(StartServe) &&
		!ServerBusyIsNotice(StartRefusePlace))
	check("ServerHandoverStep", ServerHandoverStep(true, true) == HandoverServe && ServerHandoverStep(false, true) == HandoverServe &&
		ServerHandoverStep(true, false) == HandoverBootoutThenBootstrap && ServerHandoverStep(false, false) == HandoverBootstrap)
	check("ServerHandoverDone", ServerHandoverDone(true, true) && !ServerHandoverDone(true, false) && !ServerHandoverDone(false, true))
	check("start and hand-over codes", StartServe == 0 && StartHandover == 1 && StartRefusePlace == 2 &&
		HandoverServe == 0 && HandoverBootstrap == 1 && HandoverBootoutThenBootstrap == 2)
	check("state codes", TSOther == 0 && TSRunning == 1 && TSNeedsLogin == 2 && TSNeedsMachineAuth == 3 &&
		TSStarting == 4 && TSStopped == 5 && StatusOff == 100)
	check("client ACL codes", ClientOffline == 0 && ClientOnline == 1 && ClientRecent == 2 && ClientActive == 3 && ClientBlocked == 4)
	check("ServerPeerAllowed", ServerPeerAllowed(ModeOn, false) && !ServerPeerAllowed(ModeOn, true) && !ServerPeerAllowed(ModeOff, false))
	check("ServerClientState", ServerClientState(true, 1, true, true) == ClientBlocked &&
		ServerClientState(false, 2, false, false) == ClientActive &&
		ServerClientState(false, 0, true, false) == ClientRecent &&
		ServerClientState(false, 0, false, true) == ClientOnline &&
		ServerClientState(false, 0, false, false) == ClientOffline)
	check("ServerShowUnblockAll", !ServerShowUnblockAll(0) && ServerShowUnblockAll(1))
	check("ServerShowCopyBridges", !ServerShowCopyBridges(0) && ServerShowCopyBridges(1) && ServerShowCopyBridges(5))
}
