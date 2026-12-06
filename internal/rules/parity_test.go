//go:build cgo

package rules

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestPureParityConstants(t *testing.T) {
	intPairs := []struct {
		name      string
		cgo, pure int
	}{
		{"ServerListenPort", ServerListenPort, purePXListenPort},
		{"TLSPort", TLSPort, purePXPortTLS},
		{"ProxyGo", ProxyGo, purePXGo},
		{"ProxyBadRequest", ProxyBadRequest, purePXBadRequest},
		{"ProxyForbidden", ProxyForbidden, purePXForbidden},
		{"ProxyMethodNotAllowed", ProxyMethodNotAllowed, purePXMethodNotAllowed},
		{"ProxyBadGateway", ProxyBadGateway, purePXBadGateway},
		{"PACHostMax", PACHostMax, purePACHostMax},
		{"ClientProxyPort", ClientProxyPort, pureCLProxyPort},
		{"ClientPACPort", ClientPACPort, pureCLPACPort},
		{"ExitOK", ExitOK, pureCLExitOK},
		{"ExitFail", ExitFail, pureCLExitFail},
		{"ExitForbiddenHost", ExitForbiddenHost, pureCLExitForbiddenHost},
		{"ExitTranslocated", ExitTranslocated, pureCLExitTranslocated},
		{"WatchEvery", WatchEvery, pureCLWatchEvery},
		{"ModeFlagNone", ModeFlagNone, pureCLModeFlagNone},
		{"ModeFlagServer", ModeFlagServer, pureCLModeFlagServer},
		{"ModeFlagClient", ModeFlagClient, pureCLModeFlagClient},
		{"AddrFromFlag", AddrFromFlag, pureCLAddrFlag},
		{"AddrFromFile", AddrFromFile, pureCLAddrFile},
		{"AddrDefault", AddrDefault, pureCLAddrDefault},
		{"PACStateNone", PACStateNone, pureCLPACNone},
		{"PACStateOurs", PACStateOurs, pureCLPACOurs},
		{"PACStateOther", PACStateOther, pureCLPACOther},
		{"DirectOpen", DirectOpen, pureCLDirectOpen},
		{"DirectClosed", DirectClosed, pureCLDirectClosed},
		{"DirectUnchecked", DirectUnchecked, pureCLDirectUnchecked},
		{"SitesNo", SitesNo, pureCLSitesNo},
		{"SitesYes", SitesYes, pureCLSitesYes},
		{"SitesUnchecked", SitesUnchecked, pureCLSitesUnchecked},
		{"AlertRebuild", AlertRebuild, pureCLAlertRebuild},
		{"AlertNoProtection", AlertNoProtection, pureCLAlertNoProtection},
	}
	for _, p := range intPairs {
		if p.cgo != p.pure {
			t.Errorf("%s: cgo=%d != pure=%d", p.name, p.cgo, p.pure)
		}
	}

	u32Pairs := []struct {
		name      string
		cgo, pure uint32
	}{
		{"AppChrome", AppChrome, pureCLAppChrome},
		{"AppAntigravity", AppAntigravity, pureCLAppAntigravity},
		{"AppClaude", AppClaude, pureCLAppClaude},
		{"AppCodex", AppCodex, pureCLAppCodex},
		{"AppChatGPT", AppChatGPT, pureCLAppChatGPT},
		{"AppGemini", AppGemini, pureCLAppGemini},
		{"AppComet", AppComet, pureCLAppComet},
		{"AppBrowserClaw", AppBrowserClaw, pureCLAppBrowserClaw},
		{"AppBrowserOS", AppBrowserOS, pureCLAppBrowserOS},
		{"AppBrowserOSNeo", AppBrowserOSNeo, pureCLAppBrowserOSNeo},
		{"AppFirefox", AppFirefox, pureCLAppFirefox},
		{"AppOrca", AppOrca, pureCLAppOrca},
		{"AppAll", AppAll, pureCLAppAll},
		{"AppDefault", AppDefault, pureCLAppDefault},
		{"ProcOther", ProcOther, pureCLProcOther},
		{"ProcSelf", ProcSelf, pureCLProcSelf},
		{"ProcChrome", ProcChrome, pureCLProcChrome},
		{"ProcAntigravity", ProcAntigravity, pureCLProcAntigravity},
		{"ProcClaude", ProcClaude, pureCLProcClaude},
		{"ProcCodex", ProcCodex, pureCLProcCodex},
		{"ProcChatGPT", ProcChatGPT, pureCLProcChatGPT},
		{"ProcGemini", ProcGemini, pureCLProcGemini},
		{"ProcComet", ProcComet, pureCLProcComet},
		{"ProcBrowserClaw", ProcBrowserClaw, pureCLProcBrowserClaw},
		{"ProcBrowserOS", ProcBrowserOS, pureCLProcBrowserOS},
		{"ProcBrowserOSNeo", ProcBrowserOSNeo, pureCLProcBrowserOSNeo},
		{"ProcBrowserClawNeo", ProcBrowserClawNeo, pureCLProcBrowserClawNeo},
		{"ProcFirefox", ProcFirefox, pureCLProcFirefox},
		{"ProcOrca", ProcOrca, pureCLProcOrca},
		{"ClientIconGray", ClientIconGray, pureCLIconGray},
		{"ClientIconYellow", ClientIconYellow, pureCLIconYellow},
		{"ClientIconGreen", ClientIconGreen, pureCLIconGreen},
		{"ModeOn", ModeOn, pureSVModeOn},
		{"ModeOff", ModeOff, pureSVModeOff},
		{"ActDisable", ActDisable, pureSVActDisable},
		{"ActEnable", ActEnable, pureSVActEnable},
		{"ActQuit", ActQuit, pureSVActQuit},
		{"TSOther", TSOther, pureSVTSOther},
		{"TSRunning", TSRunning, pureSVTSRunning},
		{"TSNeedsLogin", TSNeedsLogin, pureSVTSNeedsLogin},
		{"TSNeedsMachineAuth", TSNeedsMachineAuth, pureSVTSNeedsMachineAuth},
		{"TSStarting", TSStarting, pureSVTSStarting},
		{"TSStopped", TSStopped, pureSVTSStopped},
		{"StatusOff", StatusOff, pureSVStatusOff},
		{"TitleNo", TitleNo, pureSVTitleNo},
		{"TitleOK", TitleOK, pureSVTitleOK},
		{"TitleOff", TitleOff, pureSVTitleOff},
		{"ServerIconGray", ServerIconGray, pureSVIconGray},
		{"ServerIconYellow", ServerIconYellow, pureSVIconYellow},
		{"ServerIconGreen", ServerIconGreen, pureSVIconGreen},
		{"ServerActiveGraceSec", ServerActiveGraceSec, pureSVServerActiveGraceSec},
		{"StartServe", StartServe, pureSVStartServe},
		{"StartHandover", StartHandover, pureSVStartHandover},
		{"StartRefusePlace", StartRefusePlace, pureSVStartRefusePlace},
		{"HandoverServe", HandoverServe, pureSVHandoverServe},
		{"HandoverBootstrap", HandoverBootstrap, pureSVHandoverBootstrap},
		{"HandoverBootoutThenBootstrap", HandoverBootoutThenBootstrap, pureSVHandoverBootoutThenBootstrap},
		{"ClientOffline", ClientOffline, pureSVClientOffline},
		{"ClientOnline", ClientOnline, pureSVClientOnline},
		{"ClientRecent", ClientRecent, pureSVClientRecent},
		{"ClientActive", ClientActive, pureSVClientActive},
		{"ClientBlocked", ClientBlocked, pureSVClientBlocked},
	}
	for _, p := range u32Pairs {
		if p.cgo != p.pure {
			t.Errorf("%s: cgo=%d != pure=%d", p.name, p.cgo, p.pure)
		}
	}
}

func TestPureParityProxyAndAddr(t *testing.T) {
	bools := []bool{false, true}
	ports := []uint32{0, 1, 80, 442, 443, 444, 8443, 65535, 1 << 31}
	for _, isConnect := range bools {
		for _, hostOK := range bools {
			for _, port := range ports {
				if got, want := ProxyRequest(isConnect, hostOK, port), pureProxyRequest(isConnect, hostOK, port); got != want {
					t.Errorf("ProxyRequest(%v,%v,%d) cgo=%d != pure=%d", isConnect, hostOK, port, got, want)
				}
			}
		}
	}
	for _, resolved := range bools {
		for _, allowed := range []int{-5, -1, 0, 1, 2, 100} {
			if got, want := ProxyAfterResolve(resolved, allowed), pureProxyAfterResolve(resolved, allowed); got != want {
				t.Errorf("ProxyAfterResolve(%v,%d) cgo=%d != pure=%d", resolved, allowed, got, want)
			}
		}
	}
	for _, conn := range bools {
		if got, want := ProxyAfterDial(conn), pureProxyAfterDial(conn); got != want {
			t.Errorf("ProxyAfterDial(%v) cgo=%d != pure=%d", conn, got, want)
		}
	}

	addrs := []netip.Addr{
		{},
		netip.MustParseAddr("0.0.0.0"),
		netip.MustParseAddr("0.255.255.255"),
		netip.MustParseAddr("1.0.0.1"),
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("9.255.255.255"),
		netip.MustParseAddr("10.0.0.0"),
		netip.MustParseAddr("10.255.255.255"),
		netip.MustParseAddr("11.0.0.1"),
		netip.MustParseAddr("100.63.255.255"),
		netip.MustParseAddr("100.64.0.0"),
		netip.MustParseAddr("100.64.0.1"),
		netip.MustParseAddr("100.127.255.254"),
		netip.MustParseAddr("100.128.0.0"),
		netip.MustParseAddr("126.255.255.255"),
		netip.MustParseAddr("127.0.0.0"),
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("127.255.255.255"),
		netip.MustParseAddr("160.79.103.255"),
		netip.MustParseAddr("160.79.104.0"),
		netip.MustParseAddr("160.79.104.1"),
		netip.MustParseAddr("160.79.105.254"),
		netip.MustParseAddr("160.79.106.0"),
		netip.MustParseAddr("169.253.255.255"),
		netip.MustParseAddr("169.254.0.0"),
		netip.MustParseAddr("169.254.169.254"),
		netip.MustParseAddr("169.255.0.0"),
		netip.MustParseAddr("172.15.255.255"),
		netip.MustParseAddr("172.16.0.0"),
		netip.MustParseAddr("172.31.255.255"),
		netip.MustParseAddr("172.32.0.0"),
		netip.MustParseAddr("192.167.255.255"),
		netip.MustParseAddr("192.168.0.0"),
		netip.MustParseAddr("192.168.255.255"),
		netip.MustParseAddr("192.169.0.1"),
		netip.MustParseAddr("223.255.255.255"),
		netip.MustParseAddr("224.0.0.0"),
		netip.MustParseAddr("239.255.255.255"),
		netip.MustParseAddr("240.0.0.1"),
		netip.MustParseAddr("255.255.255.255"),
		netip.MustParseAddr("::"),
		netip.MustParseAddr("::1"),
		netip.MustParseAddr("::2"),
		netip.MustParseAddr("::127.0.0.1"),
		netip.MustParseAddr("::ffff:127.0.0.1"),
		netip.MustParseAddr("::ffff:10.0.0.1"),
		netip.MustParseAddr("::ffff:100.64.0.1"),
		netip.MustParseAddr("::ffff:160.79.104.1"),
		netip.MustParseAddr("::ffff:1.1.1.1"),
		netip.MustParseAddr("2001:4860:4860::8888"),
		netip.MustParseAddr("2607:6bc0::"),
		netip.MustParseAddr("2607:6bc0::1"),
		netip.MustParseAddr("2607:6bc0:ffff:ffff:ffff:ffff:ffff:ffff"),
		netip.MustParseAddr("fbff:ffff::1"),
		netip.MustParseAddr("fc00::"),
		netip.MustParseAddr("fdff:ffff::1"),
		netip.MustParseAddr("fe00::1"),
		netip.MustParseAddr("fe7f:ffff::1"),
		netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("fe80::1%eth0"),
		netip.MustParseAddr("febf:ffff::1"),
		netip.MustParseAddr("fec0::1"),
		netip.MustParseAddr("feff::1"),
		netip.MustParseAddr("ff00::"),
		netip.MustParseAddr("ff02::1"),
	}
	for _, a := range addrs {
		if got, want := AddrAllowed(a), pureAddrAllowed(a); got != want {
			t.Errorf("AddrAllowed(%v) cgo=%v != pure=%v", a, got, want)
		}
	}
}

func TestPureParityPAC(t *testing.T) {
	if !reflect.DeepEqual(PACDomains(), purePACDomains()) {
		t.Fatalf("PACDomains cgo=%v != pure=%v", PACDomains(), purePACDomains())
	}

	hosts := []string{
		"",
		".",
		"claude.ai",
		"claude.ai.",
		"claude.ai..",
		"CLAUDE.AI",
		"Api.Claude.AI.",
		".claude.ai",
		"myclaude.ai",
		"claude.com",
		"api.claude.com.",
		"anthropic.com",
		"console.anthropic.com",
		"notanthropic.com",
		"orca.dev",
		"app.orca.dev",
		"onorca.dev",
		"login.onorca.dev.",
		"notorca.dev",
		"example.com",
	}
	for n := 0; n <= PACHostMax+1; n++ {
		if n > 0 {
			hosts = append(hosts, strings.Repeat("a", n))
		}
		if n >= len(".claude.ai") {
			hosts = append(hosts, strings.Repeat("a", n-len(".claude.ai"))+".claude.ai")
		}
	}
	for _, h := range hosts {
		if got, want := PACHostMatches(h), purePACHostMatches(h); got != want {
			t.Errorf("PACHostMatches(%q len=%d) cgo=%v != pure=%v", h, len(h), got, want)
		}
	}
}

func TestPureParityClient(t *testing.T) {
	bools := []bool{false, true}
	for _, a := range bools {
		for _, b := range bools {
			if ClientPrefers(a, b) != pureClientPrefers(a, b) {
				t.Fatalf("ClientPrefers(%v,%v)", a, b)
			}
			if ClientGate(a, b) != pureClientGate(a, b) {
				t.Fatalf("ClientGate(%v,%v)", a, b)
			}
			if ClientAddrSource(a, b) != pureClientAddrSource(a, b) {
				t.Fatalf("ClientAddrSource(%v,%v)", a, b)
			}
			if ClientSites(a, b) != pureClientSites(a, b) {
				t.Fatalf("ClientSites(%v,%v)", a, b)
			}
			if ClientServerOnline(a, b) != pureClientServerOnline(a, b) {
				t.Fatalf("ClientServerOnline(%v,%v)", a, b)
			}
			if ClientShowLogin(a, b) != pureClientShowLogin(a, b) {
				t.Fatalf("ClientShowLogin(%v,%v)", a, b)
			}
			if ClientAutoApply(a, b) != pureClientAutoApply(a, b) {
				t.Fatalf("ClientAutoApply(%v,%v)", a, b)
			}
			if ClientDisableQuits(a, b) != pureClientDisableQuits(a, b) {
				t.Fatalf("ClientDisableQuits(%v,%v)", a, b)
			}
			if ClientShouldProbeTunnel(a, b) != pureClientShouldProbeTunnel(a, b) {
				t.Fatalf("ClientShouldProbeTunnel(%v,%v)", a, b)
			}
			if ClientTryTSFirst(a, b) != pureClientTryTSFirst(a, b) {
				t.Fatalf("ClientTryTSFirst(%v,%v)", a, b)
			}
			if ClientSeedReplace(a, b) != pureClientSeedReplace(a, b) {
				t.Fatalf("ClientSeedReplace(%v,%v)", a, b)
			}
			for _, c := range bools {
				if ClientMayStart(a, b, c) != pureClientMayStart(a, b, c) {
					t.Fatalf("ClientMayStart(%v,%v,%v)", a, b, c)
				}
				if ClientShouldApply(a, b, c) != pureClientShouldApply(a, b, c) {
					t.Fatalf("ClientShouldApply(%v,%v,%v)", a, b, c)
				}
				if ClientPACState(a, b, c) != pureClientPACState(a, b, c) {
					t.Fatalf("ClientPACState(%v,%v,%v)", a, b, c)
				}
				if ClientTitleOK(a, b, c) != pureClientTitleOK(a, b, c) {
					t.Fatalf("ClientTitleOK(%v,%v,%v)", a, b, c)
				}
				if ClientDirect(a, b, c) != pureClientDirect(a, b, c) {
					t.Fatalf("ClientDirect(%v,%v,%v)", a, b, c)
				}
				if ClientAlerts(a, b, c) != pureClientAlerts(a, b, c) {
					t.Fatalf("ClientAlerts(%v,%v,%v)", a, b, c)
				}
				for _, d := range bools {
					if ClientSystemAllowed(a, b, c, d) != pureClientSystemAllowed(a, b, c, d) {
						t.Fatalf("ClientSystemAllowed(%v,%v,%v,%v)", a, b, c, d)
					}
					if ClientBadPlace(a, b, c, d) != pureClientBadPlace(a, b, c, d) {
						t.Fatalf("ClientBadPlace(%v,%v,%v,%v)", a, b, c, d)
					}
					if ClientIcon(a, b, c, d) != pureClientIcon(a, b, c, d) {
						t.Fatalf("ClientIcon(%v,%v,%v,%v)", a, b, c, d)
					}
				}
			}
		}
	}

	for _, flag := range []int{-1, 0, 1, 2, 3, 99} {
		for _, exeIsServer := range bools {
			if ClientModeIsServer(flag, exeIsServer) != pureClientModeIsServer(flag, exeIsServer) {
				t.Fatalf("ClientModeIsServer(%d,%v)", flag, exeIsServer)
			}
		}
	}
	for total := -1; total <= 4; total++ {
		for ours := -1; ours <= 4; ours++ {
			if ClientAllOurs(total, ours) != pureClientAllOurs(total, ours) {
				t.Fatalf("ClientAllOurs(%d,%d)", total, ours)
			}
		}
	}
	for _, ch := range bools {
		for tick := uint32(0); tick <= 30; tick++ {
			if ClientWatchChecks(ch, tick) != pureClientWatchChecks(ch, tick) {
				t.Fatalf("ClientWatchChecks(%v,%d)", ch, tick)
			}
		}
	}
	for _, src := range []int{-1, 0, 1, 2, 3} {
		for _, pf := range bools {
			if ClientDialPeer(src, pf) != pureClientDialPeer(src, pf) {
				t.Fatalf("ClientDialPeer(%d,%v)", src, pf)
			}
		}
	}

	masks := []uint32{0, 1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, AppBrowserClaw | AppBrowserOSNeo, AppDefault, AppAll, 4096, 0xffffffff}
	doms := []uint32{0, 1, 2, 4, 8, 16, 32, AppOrca, AppCodex | AppChatGPT, AppAll}
	for _, mask := range masks {
		for proc := uint32(0); proc <= 16; proc++ {
			for _, dom := range doms {
				if ClientShouldTunnel(mask, proc, dom) != pureClientShouldTunnel(mask, proc, dom) {
					t.Fatalf("ClientShouldTunnel(%d,%d,%d)", mask, proc, dom)
				}
			}
		}
	}
}

func TestPureParityServer(t *testing.T) {
	bools := []bool{false, true}
	modes := []uint32{ModeOn, ModeOff, 2, 99}
	actions := []uint32{ActDisable, ActEnable, ActQuit, 3}
	tsVals := []uint32{TSOther, TSRunning, TSNeedsLogin, TSNeedsMachineAuth, TSStarting, TSStopped, 99}

	for _, m := range modes {
		if ServerAccepts(m) != pureServerAccepts(m) {
			t.Fatalf("ServerAccepts(%d)", m)
		}
		if ServerShowDisable(m) != pureServerShowDisable(m) {
			t.Fatalf("ServerShowDisable(%d)", m)
		}
		if ServerShowEnable(m) != pureServerShowEnable(m) {
			t.Fatalf("ServerShowEnable(%d)", m)
		}
		for _, act := range actions {
			if ServerNextMode(m, act) != pureServerNextMode(m, act) {
				t.Fatalf("ServerNextMode(%d,%d)", m, act)
			}
		}
		for _, ts := range tsVals {
			if ServerTitle(m, ts) != pureServerTitle(m, ts) {
				t.Fatalf("ServerTitle(%d,%d)", m, ts)
			}
			if ServerStatus(m, ts) != pureServerStatus(m, ts) {
				t.Fatalf("ServerStatus(%d,%d)", m, ts)
			}
			if ServerShowLogin(m, ts) != pureServerShowLogin(m, ts) {
				t.Fatalf("ServerShowLogin(%d,%d)", m, ts)
			}
			for _, act := range bools {
				if ServerIcon(m, ts, act) != pureServerIcon(m, ts, act) {
					t.Fatalf("ServerIcon(%d,%d,%v)", m, ts, act)
				}
			}
		}
		for _, blk := range bools {
			if ServerPeerAllowed(m, blk) != pureServerPeerAllowed(m, blk) {
				t.Fatalf("ServerPeerAllowed(%d,%v)", m, blk)
			}
		}
	}
	for _, act := range actions {
		if ServerExits(act) != pureServerExits(act) {
			t.Fatalf("ServerExits(%d)", act)
		}
	}
	for _, oc := range []uint32{0, 1, 2} {
		for _, ha := range bools {
			for _, sec := range []uint32{0, 1, 74, 75, 76, 120} {
				if ServerProxyActive(oc, ha, sec) != pureServerProxyActive(oc, ha, sec) {
					t.Fatalf("ServerProxyActive(%d,%v,%d)", oc, ha, sec)
				}
			}
		}
	}
	for _, a := range bools {
		for _, b := range bools {
			if ServerWritesAgent(a, b) != pureServerWritesAgent(a, b) {
				t.Fatalf("ServerWritesAgent(%v,%v)", a, b)
			}
			if ServerQuitUnloadsAgent(a, b) != pureServerQuitUnloadsAgent(a, b) {
				t.Fatalf("ServerQuitUnloadsAgent(%v,%v)", a, b)
			}
			if ServerHandoverStep(a, b) != pureServerHandoverStep(a, b) {
				t.Fatalf("ServerHandoverStep(%v,%v)", a, b)
			}
			if ServerHandoverDone(a, b) != pureServerHandoverDone(a, b) {
				t.Fatalf("ServerHandoverDone(%v,%v)", a, b)
			}
			for _, c := range bools {
				if ServerBadPlace(a, b, c) != pureServerBadPlace(a, b, c) {
					t.Fatalf("ServerBadPlace(%v,%v,%v)", a, b, c)
				}
				for _, d := range bools {
					for _, e := range bools {
						if ServerStartPlan(a, b, c, d, e) != pureServerStartPlan(a, b, c, d, e) {
							t.Fatalf("ServerStartPlan(%v,%v,%v,%v,%v)", a, b, c, d, e)
						}
					}
				}
			}
		}
	}
	for _, p := range []uint32{StartServe, StartHandover, StartRefusePlace, 9} {
		if ServerBusyIsNotice(p) != pureServerBusyIsNotice(p) {
			t.Fatalf("ServerBusyIsNotice(%d)", p)
		}
	}
	for _, blk := range bools {
		for _, oc := range []uint32{0, 1, 5} {
			for _, rec := range bools {
				for _, on := range bools {
					if ServerClientState(blk, oc, rec, on) != pureServerClientState(blk, oc, rec, on) {
						t.Fatalf("ServerClientState(%v,%d,%v,%v)", blk, oc, rec, on)
					}
				}
			}
		}
	}
	for _, bc := range []uint32{0, 1, 2, 10} {
		if ServerShowUnblockAll(bc) != pureServerShowUnblockAll(bc) {
			t.Fatalf("ServerShowUnblockAll(%d)", bc)
		}
		if ServerShowCopyBridges(bc) != pureServerShowCopyBridges(bc) {
			t.Fatalf("ServerShowCopyBridges(%d)", bc)
		}
	}
}
