// Package procid identifies the local macOS process behind an accepted
// localhost TCP connection to the forwarder, without storing or logging
// process command lines.
package procid

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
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
	cmdTimeout         = 2 * time.Second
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

func extractBaseExe(procName, cmdline string) string {
	s := strings.TrimSpace(cmdline)
	if s == "" {
		return filepath.Base(strings.TrimSpace(procName))
	}
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		s = s[:i]
	}
	return filepath.Base(s)
}

// ClassifyProcess maps a netstat process name and ps command line to a
// rules.Proc* constant. cmdline is inspected in memory only and never logged.
func ClassifyProcess(procName, cmdline string) uint32 {
	if strings.Contains(cmdline, "/Google Chrome.app/") || procName == "Google Chrome" {
		return rules.ProcChrome
	}
	base := extractBaseExe(procName, cmdline)
	if strings.Contains(cmdline, "/Antigravity.app/") || base == "agy" {
		return rules.ProcAntigravity
	}
	if strings.Contains(cmdline, "/Claude.app/") || base == "claude" {
		return rules.ProcClaude
	}
	if strings.Contains(cmdline, "/Codex.app/") || base == "codex" {
		return rules.ProcCodex
	}
	if strings.Contains(cmdline, "/ChatGPT.app/") {
		return rules.ProcChatGPT
	}
	if strings.Contains(cmdline, "/Gemini.app/") || base == "gemini" {
		return rules.ProcGemini
	}
	if (base == "node" || base == "bun") &&
		(strings.Contains(cmdline, "gemini-cli") ||
			strings.Contains(cmdline, "@google/gemini") ||
			strings.Contains(cmdline, "/bin/gemini")) {
		return rules.ProcGemini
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
// cached netstat socket snapshots and ps command-line classification.
type Resolver struct {
	proxyPort  uint16
	runNetstat func() (string, error)
	runPS      func(pid int) (string, error)
	selfPID    int
	now        func() time.Time

	mu        sync.Mutex
	portMap   map[uint16]NetstatPeer
	portMapAt time.Time
	inflight  *netstatCall
	pidCache  map[pidKey]pidEntry
}

// NewResolver returns a Resolver for connections targeting proxyPort.
func NewResolver(proxyPort uint16) *Resolver {
	return &Resolver{
		proxyPort:  proxyPort,
		runNetstat: execNetstat,
		runPS:      execPS,
		selfPID:    os.Getpid(),
		now:        time.Now,
		pidCache:   make(map[pidKey]pidEntry),
	}
}

func execNetstat() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/netstat", "-anv", "-p", "tcp").Output()
	return string(out), err
}

func execPS(pid int) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/ps", "-p", strconv.Itoa(pid), "-o", "args=").Output()
	return strings.TrimSpace(string(out)), err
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

	out, err := r.runNetstat()
	var parsed map[uint16]NetstatPeer
	if err == nil {
		parsed = ParseNetstatTCP(out, r.proxyPort)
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
