package procid

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"claude-tunnel/internal/rules"
)

const sampleNetstat = `Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs
tcp4       0      0  127.0.0.1.17890        *.*                    LISTEN                0            0  131072  131072   claude-tunnel:100   00080 00000000 0000000001 00000080 00000000      2      0 000000
tcp4       0      0  127.0.0.1.17890        127.0.0.1.51001        ESTABLISHED           0            0  131072  131072   claude-tunnel:100   00102 00000004 0000000002 00000080 01000800      2      0 000000
tcp4       0      0  127.0.0.1.51001        127.0.0.1.17890        ESTABLISHED        1024         2048  406861  146988 Google Chrome H:200   00102 00000108 0000000003 20000081 04000900      3      0 000004
tcp6       0      0  ::1.51002              ::1.17890              ESTABLISHED         512          512  406861  146988          claude:300   00102 00000108 0000000004 20000081 04000900      3      0 000004
tcp4       0      0  127.0.0.1.51003        127.0.0.1.17890        TIME_WAIT             0            0  131072  131072            curl:400   00102 00000000 0000000005 00000080 00000000      1      0 000000
tcp4       0      0  192.168.1.20.51004     104.18.10.66.443       ESTABLISHED        1000         1000  131072  131860          codex:500    00102 00000008 0000000006 20000081 04000900      3      0 000004
tcp4       0      0  127.0.0.1.51005        127.0.0.1.17890        ESTABLISHED         100          200  131072  131072   Google Chrome:600   00102 00000008 0000000007 20000081 04000900      3      0 000004
tcp4       0      0  127.0.0.1.51006        127.0.0.1.17890        ESTABLISHED         100          200  131072  131072        foo:bar:700    00102 00000008 0000000008 20000081 04000900      3      0 000004
tcp4       0      0  127.0.0.1.51007        127.0.0.1.17890        ESTABLISHED         100          200  131072  131072     kernel_task:0     00102 00000008 0000000009 20000081 04000900      3      0 000004
`

func TestParseNetstatTCP(t *testing.T) {
	got := ParseNetstatTCP(sampleNetstat, 17890)
	want := map[uint16]NetstatPeer{
		51001: {PID: 200, Name: "Google Chrome H"},
		51002: {PID: 300, Name: "claude"},
		51005: {PID: 600, Name: "Google Chrome"},
		51006: {PID: 700, Name: "foo:bar"},
	}
	if len(got) != len(want) {
		t.Fatalf("len = %d (%+v), want %d (%+v)", len(got), got, len(want), want)
	}
	for port, w := range want {
		if got[port] != w {
			t.Errorf("port %d = %+v, want %+v", port, got[port], w)
		}
	}
	// Reverse server-side socket (local port == 17890) must be ignored.
	if _, ok := got[17890]; ok {
		t.Fatal("reverse server-side socket 17890 was included")
	}
}

func TestClassifyProcess(t *testing.T) {
	cases := []struct {
		name    string
		proc    string
		cmdline string
		want    uint32
	}{
		{"chrome helper", "Google Chrome H", "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper --type=utility", rules.ProcChrome},
		{"chrome by procName", "Google Chrome", "", rules.ProcChrome},
		{"antigravity app", "Antigravity Hel", "/Applications/Antigravity.app/Contents/MacOS/Antigravity", rules.ProcAntigravity},
		{"antigravity cli", "agy", "/opt/homebrew/bin/agy --serve", rules.ProcAntigravity},
		{"antigravity cli no ps", "agy", "", rules.ProcAntigravity},
		{"antigravity app truncated proc no ps", "Antigravity", "", rules.ProcAntigravity},
		{"orca provider exec agy", "agy", "/Users/x/.local/bin/agy acp", rules.ProcAntigravity},
		{"orca provider exec truncated proc", "orca-provider-e", "/Users/x/.local/bin/agy acp", rules.ProcAntigravity},
		{"win agy cli acp", "", `C:\Users\x\.local\bin\agy.exe acp`, rules.ProcAntigravity},
		{"non-antigravity agy-other", "agy-other", "/usr/local/bin/agy-other", rules.ProcOther},
		{"antigravity win language_server", "language_server_windows_x64.exe", "", rules.ProcAntigravity},
		{"antigravity mac language_server", "language_server_macos_arm", "/Applications/Antigravity.app/Contents/Resources/app/extensions/antigravity/bin/language_server_macos_arm", rules.ProcAntigravity},
		{"antigravity linux language_server", "language_server_linux_x64", "", rules.ProcAntigravity},
		{"antigravity generic language_server with path", "language_server", `C:\Tools\antigravity\bin\language_server.exe`, rules.ProcAntigravity},
		{"other language server gopls", "gopls", "/opt/homebrew/bin/gopls", rules.ProcOther},
		{"claude app", "Claude Helper", "/Applications/Claude.app/Contents/MacOS/Claude", rules.ProcClaude},
		{"claude cli", "claude", "/Users/x/.local/bin/claude --print", rules.ProcClaude},
		{"codex app", "Codex", "/Applications/Codex.app/Contents/Resources/codex app-server", rules.ProcCodex},
		{"codex cli", "codex", "/opt/homebrew/bin/codex", rules.ProcCodex},
		{"chatgpt app", "ChatGPT", "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT", rules.ProcChatGPT},
		{"gemini app", "Gemini", "/Applications/Gemini.app/Contents/MacOS/Gemini", rules.ProcGemini},
		{"gemini cli", "gemini", "/opt/homebrew/bin/gemini", rules.ProcGemini},
		{"gemini node @google/gemini", "node", "/opt/homebrew/bin/node /opt/homebrew/lib/node_modules/@google/gemini-cli/dist/index.js", rules.ProcGemini},
		{"claude code node", "node", `C:\Program Files\nodejs\node.exe C:\Users\x\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js`, rules.ProcClaude},
		{"codex node", "node", `C:\Program Files\nodejs\node.exe C:\Users\x\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.js`, rules.ProcCodex},
		{"codex bun", "bun", "/Users/x/.bun/bin/bun /opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js", rules.ProcCodex},
		{"gemini node gemini-cli", "node", "node /tmp/gemini-cli/index.js", rules.ProcGemini},
		{"gemini bun /bin/gemini", "bun", "/Users/x/.bun/bin/bun /opt/homebrew/bin/gemini", rules.ProcGemini},
		{"win chrome unquoted path with spaces", "", `C:\Program Files\Google\Chrome\Application\chrome.exe`, rules.ProcChrome},
		{"win chrome quoted cmdline", "", `"C:\Program Files\Google\Chrome\Application\chrome.exe" --type=utility`, rules.ProcChrome},
		{"win claude desktop", "", `C:\Users\x\AppData\Local\Programs\Claude\Claude.exe`, rules.ProcClaude},
		{"win antigravity", "", `C:\Users\x\AppData\Local\Programs\Antigravity\Antigravity.exe`, rules.ProcAntigravity},
		{"win codex", "", `C:\Users\x\.local\bin\codex.exe`, rules.ProcCodex},
		{"win chatgpt", "", `C:\Program Files\ChatGPT\ChatGPT.exe`, rules.ProcChatGPT},
		{"win gemini node", "", `C:\Program Files\nodejs\node.exe C:\Users\x\AppData\Roaming\npm\node_modules\@google\gemini-cli\dist\index.js`, rules.ProcGemini},
		{"win self claude tunnel exe", "", `C:\Program Files\Claude Tunnel\Claude Tunnel.exe`, rules.ProcSelf},
		{"win self ternaratunnel path", "", `C:\TernaraTunnel\TernaraTunnel.exe`, rules.ProcSelf},
		{"win self ternaratunnel exe", "TernaraTunnel.exe", "", rules.ProcSelf},
		{"win self t.exe path", "", `C:\T\T.exe`, rules.ProcSelf},
		{"win self t.exe quoted args", "", `"C:\Program Files\T\T.exe" --flag`, rules.ProcSelf},
		{"win self t.exe procName", "T.exe", "", rules.ProcSelf},
		{"win self versioned path", "", `C:\T\T-0.11.1.exe`, rules.ProcSelf},
		{"win self versioned v-prefix quoted", "", `"C:\T\T-v0.11.1.exe" --flag`, rules.ProcSelf},
		{"win self versioned duplicate suffix", "", `C:\Users\x\Downloads\T-0.11.1 (1).exe`, rules.ProcSelf},
		{"win self versioned procName", "T-0.11.1.exe", "", rules.ProcSelf},
		{"self versioned claude-tunnel", "claude-tunnel-0.11.1", "/Applications/claude-tunnel-0.11.1", rules.ProcSelf},
		{"win self versioned ternaratunnel", "", `C:\TernaraTunnel\TernaraTunnel-0.11.1.exe`, rules.ProcSelf},
		{"win self versioned ternaratunnel 0.12.0", "", `C:\Users\User\Downloads\TernaraTunnel-0.12.0.exe`, rules.ProcSelf},
		{"mac self ternaratunnel bundle", "claude-tunnel", "/Applications/TernaraTunnel.app/Contents/MacOS/claude-tunnel", rules.ProcSelf},
		{"non-self unix binary named t", "", "/usr/local/bin/t", rules.ProcOther},
		{"non-self t-rex exe", "", `C:\Games\t-rex.exe`, rules.ProcOther},
		{"non-self t-mobile", "t-mobile", "/usr/local/bin/t-mobile", rules.ProcOther},
		{"self claude-tunnel", "claude-tunnel", "/Applications/Claude Tunnel.app/Contents/MacOS/claude-tunnel", rules.ProcSelf},
		// 5 new browsers (macOS + Windows) & Tor/Mullvad exclusions.
		{"mac comet app", "Comet", "/Applications/Comet.app/Contents/MacOS/Comet", rules.ProcComet},
		{"mac comet helper", "Comet Helper (G", "/Applications/Comet.app/Contents/Frameworks/Comet Framework.framework/Helpers/Comet Helper (GPU) --type=gpu-process", rules.ProcComet},
		{"win comet", "", `C:\Users\x\AppData\Local\Perplexity\Comet\Application\comet.exe --type=utility`, rules.ProcComet},
		{"win comet alt", "", `C:\Program Files\Comet\Application\comet.exe`, rules.ProcComet},
		{"mac browserclaw", "BrowserClaw", "/Applications/BrowserClaw.app/Contents/MacOS/BrowserClaw", rules.ProcBrowserClaw},
		{"win browserclaw", "", `C:\Users\x\AppData\Local\Programs\BrowserClaw\BrowserClaw.exe`, rules.ProcBrowserClaw},
		{"mac browseros", "BrowserOS", "/Applications/BrowserOS.app/Contents/MacOS/BrowserOS", rules.ProcBrowserOS},
		{"mac browseros helper", "BrowserOS Helpe", "/Applications/BrowserOS.app/Contents/Frameworks/BrowserOS Framework.framework/Helpers/BrowserOS Helper --type=renderer", rules.ProcBrowserOS},
		{"win browseros", "", `C:\Users\x\AppData\Local\BrowserOS\BrowserOS.exe`, rules.ProcBrowserOS},
		{"mac browseros neo", "BrowserOS neo", "/Applications/BrowserOS neo.app/Contents/MacOS/BrowserOS neo", rules.ProcBrowserOSNeo},
		{"mac browseros neo truncated", "BrowserOS neo H", "/Applications/BrowserOS neo.app/Contents/Frameworks/Helper --type=utility", rules.ProcBrowserOSNeo},
		{"win browseros neo", "", `C:\Users\x\AppData\Local\Programs\browseros-neo\BrowserOS neo.exe --type=utility`, rules.ProcBrowserOSNeo},
		{"hybrid browserclaw + browseros neo", "BrowserOS neo", "/Applications/BrowserClaw.app/Contents/MacOS/BrowserOS neo", rules.ProcBrowserClawNeo},
		{"win browserclaw application chrome.exe", "", `C:\Users\x\AppData\Local\BrowserClaw\Application\chrome.exe`, rules.ProcBrowserClawNeo},
		{"win browserclaw application browserclaw.exe", "", `C:\Users\x\AppData\Local\BrowserClaw\Application\browserclaw.exe`, rules.ProcBrowserClawNeo},
		{"win browserclaw application BrowserOS.exe", "", `C:\Users\x\AppData\Local\BrowserClaw\Application\BrowserOS.exe`, rules.ProcBrowserClawNeo},
		{"win browserclaw application browseros-claw-server.exe", "", `C:\Users\x\AppData\Local\BrowserClaw\Application\135.0.0.0\browseros-claw-server.exe`, rules.ProcBrowserClawNeo},
		{"win program files browserclaw application chrome.exe", "", `C:\Program Files\BrowserClaw\Application\chrome.exe`, rules.ProcBrowserClawNeo},
		{"win browseros_neo application chrome.exe", "", `C:\Users\x\AppData\Local\BrowserOS_neo\Application\chrome.exe`, rules.ProcBrowserOSNeo},
		{"win browseros application chrome.exe", "", `C:\Users\x\AppData\Local\BrowserOS\Application\chrome.exe`, rules.ProcBrowserOS},
		{"win perplexity comet application chrome.exe", "", `C:\Users\x\AppData\Local\Perplexity\Comet\Application\chrome.exe`, rules.ProcComet},
		{"mac firefox", "firefox", "/Applications/Firefox.app/Contents/MacOS/firefox", rules.ProcFirefox},
		{"mac firefox dev", "firefox", "/Applications/Firefox Developer Edition.app/Contents/MacOS/firefox", rules.ProcFirefox},
		{"mac firefox nightly", "firefox", "/Applications/Firefox Nightly.app/Contents/MacOS/firefox", rules.ProcFirefox},
		{"win firefox", "", `C:\Program Files\Mozilla Firefox\firefox.exe`, rules.ProcFirefox},
		{"exclude mac tor browser", "firefox", "/Applications/Tor Browser.app/Contents/MacOS/firefox", rules.ProcOther},
		{"exclude win tor browser", "", `C:\Tor Browser\Browser\firefox.exe`, rules.ProcOther},
		{"exclude mac mullvad browser", "firefox", "/Applications/Mullvad Browser.app/Contents/MacOS/firefox", rules.ProcOther},
		// Orca (macOS + Windows)
		{"mac orca app", "Orca", "/Applications/Orca.app/Contents/MacOS/Orca", rules.ProcOrca},
		{"mac orca helper", "Orca Helper", "/Applications/Orca.app/Contents/Frameworks/Orca Helper --type=utility", rules.ProcOrca},
		{"mac orca agents", "Orca Agents", "/Applications/Orca.app/Contents/Helpers/Orca Agents", rules.ProcOrca},
		{"mac orca sidecar", "orca-sidecar", "/Users/x/Library/Application Support/Orca/orca-sidecar", rules.ProcOrca},
		{"mac orca helper netstat only", "Orca Helper", "", rules.ProcOrca},
		{"mac orca agents netstat only", "Orca Agents", "", rules.ProcOrca},
		{"win orca", "", `C:\Users\x\AppData\Local\Programs\Orca\Orca.exe`, rules.ProcOrca},
		{"win orca agents", "", `C:\Program Files\Orca\Orca Agents.exe`, rules.ProcOrca},
		{"other node script", "node", "/opt/homebrew/bin/node /tmp/app.js", rules.ProcOther},
		{"curl", "curl", "/usr/bin/curl https://example.com", rules.ProcOther},
		{"empty", "", "", rules.ProcOther},
	}
	for _, tc := range cases {
		if got := ClassifyProcess(tc.proc, tc.cmdline); got != tc.want {
			t.Errorf("%s: ClassifyProcess(%q, %q) = %d, want %d", tc.name, tc.proc, tc.cmdline, got, tc.want)
		}
	}
	winNeoProc := ClassifyProcess("", `C:\Users\x\AppData\Local\BrowserClaw\Application\chrome.exe`)
	if winNeoProc != rules.ProcBrowserClawNeo {
		t.Fatalf("winNeoProc = %d, want ProcBrowserClawNeo (%d)", winNeoProc, rules.ProcBrowserClawNeo)
	}
	if !rules.ClientShouldTunnel(rules.AppDefault|rules.AppBrowserOSNeo, winNeoProc, 0) {
		t.Fatal("expected Windows BrowserClaw\\Application\\chrome.exe to tunnel with only BrowserOS neo enabled")
	}
	if !rules.ClientShouldTunnel(rules.AppDefault|rules.AppBrowserClaw, winNeoProc, 0) {
		t.Fatal("expected Windows BrowserClaw\\Application\\chrome.exe to tunnel with only BrowserClaw enabled")
	}
	if rules.ClientShouldTunnel(rules.AppDefault, winNeoProc, 0) {
		t.Fatal("expected Windows BrowserClaw\\Application\\chrome.exe not to tunnel non-AI sites under AppDefault")
	}
	if rules.ClientShouldTunnel(rules.AppDefault|rules.AppChrome|rules.AppBrowserOS, winNeoProc, 0) {
		t.Fatal("expected Google Chrome / plain BrowserOS toggles not to tunnel ProcBrowserClawNeo non-AI sites")
	}
}

func netstatLine(srcPort, proxyPort uint16, proc string, pid int) string {
	return fmt.Sprintf(
		"tcp4       0      0  127.0.0.1.%d        127.0.0.1.%d        ESTABLISHED        100          200  131072  131072 %15s:%d   00102 00000008 0000000001 20000081 04000900      3      0 000004\n",
		srcPort, proxyPort, proc, pid,
	)
}

func TestResolverCachingAndSelf(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	curOut := netstatLine(52001, 17890, "claude-tunnel", 999) +
		netstatLine(52002, 17890, "codex", 1001)
	var netstatCalls, psCalls int
	psOut := map[int]string{
		1001: "/opt/homebrew/bin/codex",
		1002: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
	}

	r := NewResolver(17890)
	r.selfPID = 999
	r.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	r.runNetstat = func() (string, error) {
		mu.Lock()
		netstatCalls++
		out := curOut
		mu.Unlock()
		return out, nil
	}
	r.runPS = func(pid int) (string, error) {
		mu.Lock()
		psCalls++
		out := psOut[pid]
		mu.Unlock()
		return out, nil
	}

	// Self PID returns ProcSelf without calling ps.
	if got := r.Identify(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 52001}); got != rules.ProcSelf {
		t.Fatalf("self = %d, want ProcSelf", got)
	}
	if psCalls != 0 || netstatCalls != 1 {
		t.Fatalf("calls after self: netstat=%d ps=%d", netstatCalls, psCalls)
	}

	// Port cache hit within 250ms reuses netstat; triggers 1 ps call for pid 1001.
	if got := r.Identify(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 52002}); got != rules.ProcCodex {
		t.Fatalf("codex = %d, want ProcCodex", got)
	}
	if netstatCalls != 1 || psCalls != 1 {
		t.Fatalf("calls after codex: netstat=%d ps=%d", netstatCalls, psCalls)
	}

	// Cache miss on new port within 250ms refreshes netstat immediately.
	mu.Lock()
	curOut += netstatLine(52003, 17890, "ChatGPT", 1002)
	now = now.Add(50 * time.Millisecond)
	mu.Unlock()
	if got := r.Identify(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 52003}); got != rules.ProcChatGPT {
		t.Fatalf("chatgpt = %d, want ProcChatGPT", got)
	}
	if netstatCalls != 2 || psCalls != 2 {
		t.Fatalf("calls after cache miss: netstat=%d ps=%d", netstatCalls, psCalls)
	}

	// Port cache expires at >=250ms -> refreshes netstat; pid cache still fresh (<30s) -> no ps call.
	mu.Lock()
	now = now.Add(300 * time.Millisecond)
	mu.Unlock()
	if got := r.Identify(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 52002}); got != rules.ProcCodex {
		t.Fatalf("codex cached pid = %d", got)
	}
	if netstatCalls != 3 || psCalls != 2 {
		t.Fatalf("calls after port TTL: netstat=%d ps=%d", netstatCalls, psCalls)
	}

	// PID cache expires after 30s -> calls ps again.
	mu.Lock()
	now = now.Add(31 * time.Second)
	mu.Unlock()
	if got := r.Identify(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 52002}); got != rules.ProcCodex {
		t.Fatalf("codex after pid TTL = %d", got)
	}
	if netstatCalls != 4 || psCalls != 3 {
		t.Fatalf("calls after pid TTL: netstat=%d ps=%d", netstatCalls, psCalls)
	}

	// PID reuse with a different procName invalidates PID cache immediately.
	mu.Lock()
	curOut = netstatLine(52002, 17890, "claude", 1001)
	psOut[1001] = "/opt/homebrew/bin/claude"
	now = now.Add(500 * time.Millisecond)
	mu.Unlock()
	if got := r.Identify(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 52002}); got != rules.ProcClaude {
		t.Fatalf("reused pid = %d, want ProcClaude", got)
	}

	// Errors degrade gracefully to ProcOther.
	r.runNetstat = func() (string, error) { return "", errors.New("boom") }
	mu.Lock()
	now = now.Add(500 * time.Millisecond)
	mu.Unlock()
	if got := r.Identify(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 52002}); got != rules.ProcOther {
		t.Fatalf("on netstat err = %d, want ProcOther", got)
	}
	if got := r.Identify(nil); got != rules.ProcOther {
		t.Fatalf("nil addr = %d, want ProcOther", got)
	}
}

func TestResolverSingleflightAndBoundRace(t *testing.T) {
	var netstatCalls atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})

	var out string
	for i := 0; i < 20; i++ {
		out += netstatLine(uint16(53000+i), 17890, "claude", 2000+i)
	}

	r := NewResolver(17890)
	r.selfPID = 1
	r.runNetstat = func() (string, error) {
		if netstatCalls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return out, nil
	}
	r.runPS = func(pid int) (string, error) {
		return "/opt/homebrew/bin/claude", nil
	}

	const workers = 20
	var readyWG, doneWG sync.WaitGroup
	readyWG.Add(workers)
	doneWG.Add(workers)
	results := make([]uint32, workers)

	// Launch first worker to hold singleflight open until all others queue.
	go func() {
		defer doneWG.Done()
		readyWG.Done()
		results[0] = r.Identify(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53000})
	}()
	<-entered
	for i := 1; i < workers; i++ {
		go func(idx int) {
			defer doneWG.Done()
			readyWG.Done()
			results[idx] = r.Identify(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53000 + idx})
		}(i)
	}
	readyWG.Wait()
	// Give waiters a moment to block on call.done before releasing.
	time.Sleep(15 * time.Millisecond)
	close(release)
	doneWG.Wait()

	if calls := netstatCalls.Load(); calls != 1 {
		t.Fatalf("concurrent netstat calls = %d, want 1", calls)
	}
	for i, got := range results {
		if got != rules.ProcClaude {
			t.Errorf("worker %d got %d, want ProcClaude", i, got)
		}
	}

	// Verify pidCache stays bounded at 256 entries.
	var bigOut string
	for i := 0; i < 300; i++ {
		bigOut += netstatLine(uint16(54000+i), 17890, "codex", 3000+i)
	}
	r.runNetstat = func() (string, error) { return bigOut, nil }
	r.runPS = func(pid int) (string, error) { return "/opt/homebrew/bin/codex", nil }
	r.mu.Lock()
	r.portMap = nil
	r.mu.Unlock()
	for i := 0; i < 300; i++ {
		if got := r.Identify(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54000 + i}); got != rules.ProcCodex {
			t.Fatalf("entry %d got %d", i, got)
		}
	}
	r.mu.Lock()
	cacheLen := len(r.pidCache)
	r.mu.Unlock()
	if cacheLen > maxPIDCacheEntries {
		t.Fatalf("pidCache len = %d, want <= %d", cacheLen, maxPIDCacheEntries)
	}
}
