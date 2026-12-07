// Package procid identifies the local macOS process behind an accepted
// localhost TCP connection to the forwarder, without storing or logging
// process command lines.
package procid

import (
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"claude-tunnel/internal/rules"
)

const (
	portCacheTTL       = 250 * time.Millisecond
	pidCacheTTL        = 30 * time.Second
	maxPIDCacheEntries = 256
)

// NetstatPeer identifies the client process owning one local TCP socket.
type NetstatPeer struct {
	PID  int
	Name string
}

// ParseNetstatTCP parses `/usr/sbin/netstat -anv -p tcp` output and returns a
// map from client ephemeral source port to NetstatPeer for ESTABLISHED
// localhost connections targeting proxyPort. Server-side sockets where the
// local endpoint uses proxyPort are ignored.
func ParseNetstatTCP(out string, proxyPort uint16) map[uint16]NetstatPeer {
	if proxyPort == 0 {
		return nil
	}
	res := make(map[uint16]NetstatPeer)
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if !strings.Contains(line, "ESTABLISHED") {
			continue
		}
		fields, tailIdx := scanFields(line, 10)
		if len(fields) < 10 {
			continue
		}
		if fields[5] != "ESTABLISHED" {
			continue
		}
		srcPort, ok := parseLoopbackEndpoint(fields[3])
		if !ok || srcPort == proxyPort {
			continue
		}
		dstPort, ok := parseLoopbackEndpoint(fields[4])
		if !ok || dstPort != proxyPort {
			continue
		}
		peer, ok := parseProcessPID(line[tailIdx:])
		if !ok {
			continue
		}
		res[srcPort] = peer
	}
	return res
}

// scanFields extracts up to maxFields whitespace-delimited tokens from line
// and returns the byte offset immediately after the last extracted token.
func scanFields(line string, maxFields int) ([]string, int) {
	fields := make([]string, 0, maxFields)
	i := 0
	n := len(line)
	for len(fields) < maxFields {
		for i < n && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		start := i
		for i < n && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		fields = append(fields, line[start:i])
	}
	return fields, i
}

func parseLoopbackEndpoint(ep string) (uint16, bool) {
	dot := strings.LastIndexByte(ep, '.')
	if dot <= 0 || dot >= len(ep)-1 {
		return 0, false
	}
	host := ep[:dot]
	if host != "127.0.0.1" && host != "::1" {
		return 0, false
	}
	portStr := ep[dot+1:]
	n, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != portStr {
		return 0, false
	}
	return uint16(n), true
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parseProcessPID extracts `<proc>:<pid>` from the netstat tail after shiwat.
// Process names on macOS can contain spaces (e.g. "Google Chrome H:1234"), so
// we scan tokens until the first token ending in `:<positive integer>` and
// take everything from the first non-whitespace character up to that colon.
func parseProcessPID(tail string) (NetstatPeer, bool) {
	start := 0
	for start < len(tail) && (tail[start] == ' ' || tail[start] == '\t') {
		start++
	}
	if start >= len(tail) {
		return NetstatPeer{}, false
	}
	i := start
	for i < len(tail) {
		for i < len(tail) && (tail[i] == ' ' || tail[i] == '\t') {
			i++
		}
		if i >= len(tail) {
			break
		}
		tokStart := i
		for i < len(tail) && tail[i] != ' ' && tail[i] != '\t' {
			i++
		}
		tok := tail[tokStart:i]
		if colon := strings.LastIndexByte(tok, ':'); colon >= 0 && colon < len(tok)-1 {
			pidStr := tok[colon+1:]
			if isASCIIDigits(pidStr) {
				pid, err := strconv.Atoi(pidStr)
				if err == nil && pid > 0 {
					name := strings.TrimSpace(tail[start : tokStart+colon])
					return NetstatPeer{PID: pid, Name: name}, true
				}
			}
		}
	}
	return NetstatPeer{}, false
}

func indexExeToken(lower string) int {
	for i := 0; i+4 <= len(lower); {
		rel := strings.Index(lower[i:], ".exe")
		if rel < 0 {
			return -1
		}
		idx := i + rel
		if idx+4 == len(lower) || lower[idx+4] == ' ' || lower[idx+4] == '\t' {
			return idx
		}
		i = idx + 4
	}
	return -1
}

func baseNameCrossPlatform(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if idx := strings.LastIndexAny(p, `/\`); idx >= 0 {
		return p[idx+1:]
	}
	return p
}

func extractBaseExe(procName, cmdline string) string {
	s := strings.TrimSpace(cmdline)
	if s == "" {
		return baseNameCrossPlatform(procName)
	}
	if strings.HasPrefix(s, `"`) {
		s = s[1:]
		if end := strings.IndexByte(s, '"'); end >= 0 {
			s = s[:end]
		}
		return baseNameCrossPlatform(s)
	}
	lower := strings.ToLower(s)
	if exeIdx := indexExeToken(lower); exeIdx >= 0 {
		s = s[:exeIdx+4]
		return baseNameCrossPlatform(s)
	}
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		s = s[:i]
	}
	return baseNameCrossPlatform(s)
}

func startsWithVersionToken(after string) bool {
	if after == "" {
		return false
	}
	if after[0] >= '0' && after[0] <= '9' {
		return true
	}
	return after[0] == 'v' && len(after) > 1 && after[1] >= '0' && after[1] <= '9'
}

func isSelfVersionedName(s string) bool {
	if after, ok := strings.CutPrefix(s, "t-"); ok {
		return startsWithVersionToken(after)
	}
	return strings.HasPrefix(s, "claude-tunnel-") ||
		strings.HasPrefix(s, "claude tunnel-") ||
		strings.HasPrefix(s, "ternaratunnel-")
}

func containsBinAgy(cmdLower string) bool {
	const needle = "/bin/agy"
	for i := 0; i < len(cmdLower); {
		idx := strings.Index(cmdLower[i:], needle)
		if idx < 0 {
			return false
		}
		after := cmdLower[i+idx+len(needle):]
		if after == "" || after[0] == ' ' || after[0] == '\t' || after[0] == '"' || after[0] == '\'' {
			return true
		}
		if strings.HasPrefix(after, ".exe") {
			rest := after[len(".exe"):]
			if rest == "" || rest[0] == ' ' || rest[0] == '\t' || rest[0] == '"' || rest[0] == '\'' {
				return true
			}
		}
		i += idx + len(needle)
	}
	return false
}

func isAntigravityLangServer(base, procLower, cmdLower string) bool {
	for _, s := range []string{base, procLower} {
		if strings.HasPrefix(s, "language_server_windows") ||
			strings.HasPrefix(s, "language_server_macos") ||
			strings.HasPrefix(s, "language_server_linux") {
			return true
		}
		if strings.HasPrefix(s, "language_server") && strings.Contains(cmdLower, "antigravity") {
			return true
		}
	}
	return false
}

// ClassifyProcess maps a netstat/socket process name and command line / exe
// path to a rules.Proc* constant. cmdline is inspected in memory only and
// never logged.
func ClassifyProcess(procName, cmdline string) uint32 {
	cmdLower := strings.ToLower(strings.ReplaceAll(cmdline, `\`, `/`))
	rawBase := strings.ToLower(extractBaseExe(procName, cmdline))
	rawProc := strings.ToLower(baseNameCrossPlatform(procName))
	procLower := strings.TrimSuffix(rawProc, ".exe")
	base := strings.TrimSuffix(rawBase, ".exe")

	// Recognize our own binary names (including versioned releases and bundle paths) as ProcSelf.
	if rawBase == "t.exe" || rawProc == "t.exe" ||
		base == "ternaratunnel" || base == "claude tunnel" || base == "claude-tunnel" ||
		procLower == "ternaratunnel" || procLower == "claude tunnel" || procLower == "claude-tunnel" ||
		isSelfVersionedName(base) || isSelfVersionedName(procLower) ||
		strings.Contains(cmdLower, "/ternaratunnel.app/") ||
		strings.Contains(cmdLower, "/claude tunnel.app/") {
		return rules.ProcSelf
	}
	// Exclude Tor Browser and Mullvad Browser before browser rules so they never match ProcFirefox.
	if strings.Contains(cmdLower, "tor browser") || strings.Contains(cmdLower, "torbrowser") ||
		strings.Contains(cmdLower, "mullvad browser") || strings.Contains(procLower, "tor browser") ||
		strings.Contains(procLower, "mullvad browser") {
		return rules.ProcOther
	}
	if strings.Contains(cmdLower, "/comet.app/") || strings.Contains(cmdLower, "/perplexity/comet/") ||
		strings.Contains(cmdLower, "/comet/application/") || base == "comet" || procLower == "comet" ||
		strings.HasPrefix(procLower, "comet helper") {
		return rules.ProcComet
	}
	hasBrowserClaw := strings.Contains(cmdLower, "/browserclaw.app/") || strings.Contains(cmdLower, "/browserclaw/") ||
		base == "browserclaw" || procLower == "browserclaw" ||
		strings.HasPrefix(base, "browseros-claw") || strings.HasPrefix(procLower, "browseros-claw")
	hasBrowserOSNeo := strings.Contains(cmdLower, "/browseros neo.app/") ||
		strings.Contains(cmdLower, "browseros neo") ||
		strings.Contains(cmdLower, "browseros-neo") ||
		strings.Contains(cmdLower, "browseros_neo") ||
		strings.Contains(cmdLower, "/browserclaw/application/") ||
		strings.Contains(cmdLower, "/appdata/local/browserclaw/") ||
		base == "browseros neo" || base == "browseros-neo" || base == "browseros_neo" ||
		procLower == "browseros neo" || procLower == "browseros-neo" || procLower == "browseros_neo" ||
		strings.HasPrefix(procLower, "browseros neo") || strings.HasPrefix(procLower, "browseros-neo") || strings.HasPrefix(procLower, "browseros_neo") ||
		strings.HasPrefix(base, "browseros-claw") || strings.HasPrefix(procLower, "browseros-claw")
	if hasBrowserClaw && hasBrowserOSNeo {
		return rules.ProcBrowserClawNeo
	}
	if hasBrowserClaw {
		return rules.ProcBrowserClaw
	}
	if hasBrowserOSNeo {
		return rules.ProcBrowserOSNeo
	}
	if strings.Contains(cmdLower, "/browseros.app/") || strings.Contains(cmdLower, "/browseros/") ||
		base == "browseros" || procLower == "browseros" || strings.HasPrefix(procLower, "browseros helper") {
		return rules.ProcBrowserOS
	}
	if strings.Contains(cmdLower, "/google chrome.app/") || procName == "Google Chrome" ||
		strings.Contains(cmdLower, "/google/chrome/") || base == "chrome" {
		return rules.ProcChrome
	}
	if strings.Contains(cmdLower, "/firefox.app/") || strings.Contains(cmdLower, "/firefox developer edition.app/") ||
		strings.Contains(cmdLower, "/firefox nightly.app/") || strings.Contains(cmdLower, "/mozilla firefox/") ||
		base == "firefox" || procLower == "firefox" {
		return rules.ProcFirefox
	}
	if strings.Contains(cmdLower, "/antigravity.app/") || strings.Contains(cmdLower, "/antigravity/") ||
		base == "agy" || base == "antigravity" ||
		procLower == "agy" || procLower == "antigravity" || strings.HasPrefix(procLower, "antigravity ") ||
		containsBinAgy(cmdLower) ||
		isAntigravityLangServer(base, procLower, cmdLower) {
		return rules.ProcAntigravity
	}
	if strings.Contains(cmdLower, "/claude.app/") || base == "claude" {
		return rules.ProcClaude
	}
	if strings.Contains(cmdLower, "/codex.app/") || base == "codex" {
		return rules.ProcCodex
	}
	if strings.Contains(cmdLower, "/chatgpt.app/") || base == "chatgpt" {
		return rules.ProcChatGPT
	}
	if strings.Contains(cmdLower, "/gemini.app/") || base == "gemini" {
		return rules.ProcGemini
	}
	if strings.Contains(cmdLower, "/orca.app/") || strings.Contains(cmdLower, "/application support/orca/") ||
		strings.Contains(cmdLower, "/programs/orca/") || strings.Contains(cmdLower, "/orca/orca.exe") ||
		base == "orca" || base == "orca-sidecar" || base == "orca agents" ||
		procLower == "orca" || procLower == "orca-sidecar" ||
		strings.HasPrefix(procLower, "orca helper") || strings.HasPrefix(procLower, "orca agents") {
		return rules.ProcOrca
	}
	if base == "node" || base == "bun" {
		if strings.Contains(cmdLower, "@anthropic-ai/claude-code") {
			return rules.ProcClaude
		}
		if strings.Contains(cmdLower, "@openai/codex") {
			return rules.ProcCodex
		}
		if strings.Contains(cmdLower, "gemini-cli") ||
			strings.Contains(cmdLower, "@google/gemini") ||
			strings.Contains(cmdLower, "/bin/gemini") {
			return rules.ProcGemini
		}
	}
	return rules.ProcOther
}

type pidKey struct {
	pid  int
	name string
}

type pidEntry struct {
	kind uint32
	at   time.Time
}

type netstatCall struct {
	done chan struct{}
}

// Resolver maps localhost TCP client addresses to rules.Proc* constants using
// cached socket snapshots and command-line / executable classification.
type Resolver struct {
	proxyPort   uint16
	runNetstat  func() (string, error)
	lookupTable func(proxyPort uint16) (map[uint16]NetstatPeer, error)
	runPS       func(pid int) (string, error)
	selfPID     int
	now         func() time.Time

	mu        sync.Mutex
	portMap   map[uint16]NetstatPeer
	portMapAt time.Time
	inflight  *netstatCall
	pidCache  map[pidKey]pidEntry
}

// NewResolver returns a Resolver for connections targeting proxyPort.
func NewResolver(proxyPort uint16) *Resolver {
	r := &Resolver{
		proxyPort: proxyPort,
		selfPID:   os.Getpid(),
		now:       time.Now,
		pidCache:  make(map[pidKey]pidEntry),
	}
	newPlatformResolverDefaults(r)
	return r
}

func sourcePort(addr net.Addr) (uint16, bool) {
	if addr == nil {
		return 0, false
	}
	if ta, ok := addr.(*net.TCPAddr); ok {
		if ta.Port <= 0 || ta.Port > 65535 {
			return 0, false
		}
		return uint16(ta.Port), true
	}
	if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
		return ap.Port(), ap.Port() != 0
	}
	_, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return 0, false
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p == 0 {
		return 0, false
	}
	return uint16(p), true
}

func (r *Resolver) lookupPeer(srcPort uint16) (NetstatPeer, bool) {
	now := r.now()
	r.mu.Lock()
	if r.portMap != nil && now.Sub(r.portMapAt) < portCacheTTL {
		if peer, ok := r.portMap[srcPort]; ok {
			r.mu.Unlock()
			return peer, true
		}
	}
	if call := r.inflight; call != nil {
		r.mu.Unlock()
		<-call.done
		r.mu.Lock()
		peer, ok := r.portMap[srcPort]
		r.mu.Unlock()
		return peer, ok
	}
	call := &netstatCall{done: make(chan struct{})}
	r.inflight = call
	r.mu.Unlock()

	var parsed map[uint16]NetstatPeer
	var err error
	if r.runNetstat != nil {
		var out string
		out, err = r.runNetstat()
		if err == nil {
			parsed = ParseNetstatTCP(out, r.proxyPort)
		}
	} else if r.lookupTable != nil {
		parsed, err = r.lookupTable(r.proxyPort)
	} else {
		r.mu.Lock()
		r.inflight = nil
		r.mu.Unlock()
		close(call.done)
		return NetstatPeer{}, false
	}

	r.mu.Lock()
	if err == nil {
		r.portMap = parsed
		r.portMapAt = r.now()
	} else {
		r.portMap = nil
	}
	peer, ok := r.portMap[srcPort]
	r.inflight = nil
	r.mu.Unlock()
	close(call.done)
	return peer, ok
}

// Identify returns the rules.Proc* constant for clientAddr, or rules.ProcOther
// if the peer process cannot be identified.
func (r *Resolver) Identify(clientAddr net.Addr) uint32 {
	if r == nil || r.proxyPort == 0 {
		return rules.ProcOther
	}
	srcPort, ok := sourcePort(clientAddr)
	if !ok {
		return rules.ProcOther
	}
	peer, ok := r.lookupPeer(srcPort)
	if !ok || peer.PID <= 0 {
		return rules.ProcOther
	}
	if peer.PID == r.selfPID {
		return rules.ProcSelf
	}

	key := pidKey{pid: peer.PID, name: peer.Name}
	now := r.now()
	r.mu.Lock()
	if r.pidCache != nil {
		if entry, ok := r.pidCache[key]; ok && now.Sub(entry.at) < pidCacheTTL {
			r.mu.Unlock()
			return entry.kind
		}
	}
	r.mu.Unlock()

	cmdline := ""
	if r.runPS != nil {
		if out, err := r.runPS(peer.PID); err == nil {
			cmdline = out
		}
	}
	kind := ClassifyProcess(peer.Name, cmdline)

	now = r.now()
	r.mu.Lock()
	if r.pidCache == nil {
		r.pidCache = make(map[pidKey]pidEntry)
	}
	if _, exists := r.pidCache[key]; !exists && len(r.pidCache) >= maxPIDCacheEntries {
		r.evictOldestLocked(now)
	}
	r.pidCache[key] = pidEntry{kind: kind, at: now}
	r.mu.Unlock()
	return kind
}

func (r *Resolver) evictOldestLocked(now time.Time) {
	for k, v := range r.pidCache {
		if now.Sub(v.at) >= pidCacheTTL {
			delete(r.pidCache, k)
		}
	}
	if len(r.pidCache) < maxPIDCacheEntries {
		return
	}
	var oldestKey pidKey
	var oldestAt time.Time
	first := true
	for k, v := range r.pidCache {
		if first || v.at.Before(oldestAt) {
			oldestKey, oldestAt, first = k, v.at, false
		}
	}
	if !first {
		delete(r.pidCache, oldestKey)
	}
}
