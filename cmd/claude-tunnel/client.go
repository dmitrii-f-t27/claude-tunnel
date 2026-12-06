package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"claude-tunnel/internal/appcfg"
	"claude-tunnel/internal/bridge"
	"claude-tunnel/internal/claudecfg"
	"claude-tunnel/internal/config"
	"claude-tunnel/internal/forward"
	"claude-tunnel/internal/hostguard"
	"claude-tunnel/internal/lock"
	"claude-tunnel/internal/pac"
	"claude-tunnel/internal/procid"
	"claude-tunnel/internal/proxy"
	"claude-tunnel/internal/report"
	"claude-tunnel/internal/rules"
	"claude-tunnel/internal/seed"
	"claude-tunnel/internal/status"
	"claude-tunnel/internal/sysconf"
	"claude-tunnel/internal/tsn"
	"claude-tunnel/internal/ui"
)

// Client exit codes (specs/client_rules.t27).
const (
	exitOK            = rules.ExitOK
	exitFail          = rules.ExitFail
	exitForbiddenHost = rules.ExitForbiddenHost
	exitTranslocated  = rules.ExitTranslocated
)

var (
	errForbiddenHost = errors.New(msgForbiddenHost)
	errTranslocated  = errors.New(msgTranslocated)
)

// isTranslocated reports whether exe runs from App Translocation: a
// read-only random path that disappears, used for quarantined apps.
func isTranslocated(exe string) bool {
	return strings.Contains(exe, "/AppTranslocation/")
}

// clientMayStart is the host-guard decision. Without a forbidden-hosts
// list (bare binary, dev run) the client may start. With a list it may
// start only when the host ID was read and is not listed. The rule is
// specs/client_rules.t27; the list is read only when it exists and the
// ID was read.
func clientMayStart(listExists bool, id string, idErr error, list []byte) bool {
	listed := false
	if listExists && idErr == nil {
		listed = hostguard.Forbidden(list, id)
	}
	return rules.ClientMayStart(listExists, idErr != nil, listed)
}

func decodeEmbeddedBase64(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// hostAllowed reads Resources/forbidden-hosts (or embeddedForbiddenHosts when
// missing) and decides. hostID runs only when a list exists.
func hostAllowed(resources string, hostID func() (string, error)) bool {
	list, err := os.ReadFile(filepath.Join(resources, "forbidden-hosts"))
	if errors.Is(err, fs.ErrNotExist) {
		if strings.TrimSpace(embeddedForbiddenHosts) == "" {
			return clientMayStart(false, "", nil, nil)
		}
		decoded, derr := decodeEmbeddedBase64(embeddedForbiddenHosts)
		if derr != nil {
			return clientMayStart(true, "", derr, nil)
		}
		id, idErr := hostID()
		return clientMayStart(true, id, idErr, decoded)
	}
	if err != nil {
		return clientMayStart(true, "", err, nil)
	}
	id, idErr := hostID()
	return clientMayStart(true, id, idErr, list)
}

// clientStart holds the client start steps in their fixed order: host
// guard, translocation, log, lock, (one-shot task), ports, seed, tsnet.
// Nothing is written or started before the first two pass.
type clientStart struct {
	mayStart     func() bool
	translocated bool
	ready        func() error // the gate passed: open the log, build the runner
	lock         func() error // one instance per state dir
	oneShot      func() int   // optional (-uninstall): run and stop
	listen       func() error // both local ports
	seed         func()
	open         func() error // tsnet
}

// run executes the steps. done=false means the client keeps running.
func (s clientStart) run() (done bool, code int, err error) {
	switch gate := rules.ClientGate(s.mayStart(), s.translocated); gate {
	case exitOK:
	case exitTranslocated:
		return true, gate, errTranslocated
	default: // exitForbiddenHost
		return true, gate, errForbiddenHost
	}
	if err := s.ready(); err != nil {
		return true, exitFail, err
	}
	if err := s.lock(); err != nil {
		return true, exitFail, err
	}
	if s.oneShot != nil {
		return true, s.oneShot(), nil
	}
	if err := s.listen(); err != nil {
		return true, exitFail, err
	}
	s.seed()
	if err := s.open(); err != nil {
		return true, exitFail, err
	}
	return false, exitOK, nil
}

// tunnel holds the current tsnet node, so "Переподключить" can replace it.
type tunnel struct {
	dir  string
	logf func(string, ...any)

	mu   sync.Mutex
	node *tsn.Node
}

func (t *tunnel) open() error {
	n := tsn.Open(config.ClientHostname, t.dir, t.logf)
	if err := n.Start(); err != nil {
		return err
	}
	t.node = n
	return nil
}

func (t *tunnel) start() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.open()
}

func (t *tunnel) reconnect() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.node != nil {
		t.node.Close()
		t.node = nil
	}
	return t.open()
}

func (t *tunnel) current() *tsn.Node {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.node
}

func (t *tunnel) close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.node != nil {
		t.node.Close()
		t.node = nil
	}
}

var errNoTunnel = errors.New("tunnel not running")

func (t *tunnel) dial(ctx context.Context, addr string) (net.Conn, error) {
	n := t.current()
	if n == nil {
		return nil, errNoTunnel
	}
	return n.Dial(ctx, "tcp", addr)
}

func (t *tunnel) status(ctx context.Context) (state, authURL, selfIP string, err error) {
	n := t.current()
	if n == nil {
		return "", "", "", errNoTunnel
	}
	state, authURL, ips, err := n.Status(ctx)
	return state, authURL, joinIPs(ips), err
}

func (t *tunnel) peers(ctx context.Context) ([]tsn.PeerInfo, error) {
	n := t.current()
	if n == nil {
		return nil, errNoTunnel
	}
	return n.Peers(ctx)
}

type client struct {
	logger     *log.Logger
	tun        *tunnel
	http       *http.Client
	settings   string
	runner     sysconf.Runner // nil when system changes are disabled
	paths      sysconf.Paths
	allowed    bool
	seeded     bool
	serverAddr string
	addrSource int // rules.Addr*
	stateDir    string
	appsPath    string
	bridgesFile string
	logPath     string
	reportPath  string
	exe         string
	headless    bool
	notice      func(string)

	bridges   *bridge.ClientDialer
	tsRunning atomic.Bool

	routeMu      sync.Mutex
	activeBridge string

	checking sync.Mutex
	applying sync.Mutex
	cfgMu    sync.Mutex

	maskMu sync.RWMutex
	mask   uint32

	mu                sync.Mutex
	protectionMissing bool

	h    ui.Handle
	quit func()
}

func (c *client) setActiveBridge(name string) {
	c.routeMu.Lock()
	c.activeBridge = name
	c.routeMu.Unlock()
}

func (c *client) getActiveBridge() string {
	c.routeMu.Lock()
	name := c.activeBridge
	c.routeMu.Unlock()
	return name
}

func (c *client) currentMask() uint32 {
	c.maskMu.RLock()
	m := c.mask
	c.maskMu.RUnlock()
	return m
}

func (c *client) toggleApp(idx int) {
	if idx < 0 || idx >= len(clientToggles) {
		return
	}
	bit := clientToggles[idx].bit
	c.maskMu.Lock()
	c.mask ^= bit
	checked := c.mask&bit != 0
	c.maskMu.Unlock()

	if c.h != nil {
		c.h.SetToggleChecked(idx, checked)
	}
	if c.logger != nil {
		c.logger.Printf("client: app %s -> %v", clientToggles[idx].title, checked)
	}

	c.cfgMu.Lock()
	latest := c.currentMask()
	if c.appsPath != "" {
		if err := appcfg.SaveMask(c.appsPath, latest); err != nil && c.logger != nil {
			c.logger.Printf("client: save %s: %v", c.appsPath, err)
		}
	}
	if c.allowed && sysconf.IsInstalled(c.paths) {
		c.syncAppConfigsLocked(latest)
	}
	c.cfgMu.Unlock()

	if idx == togClaude && c.tun != nil && c.allowed && sysconf.IsInstalled(c.paths) && c.h != nil {
		c.check()
	}
}

func (c *client) syncAppConfigs(mask uint32) {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	c.syncAppConfigsLocked(mask)
}

func (c *client) syncAppConfigsLocked(mask uint32) {
	if !c.allowed || !sysconf.IsInstalled(c.paths) {
		return
	}
	var err error
	if c.paths.Settings != "" {
		if mask&rules.AppClaude != 0 {
			err = claudecfg.Apply(c.paths.Settings, config.ClientProxyURL, c.paths.BackupDir)
		} else {
			err = claudecfg.Restore(c.paths.Settings, c.paths.BackupDir)
		}
		if err != nil && c.logger != nil {
			c.logger.Printf("client: sync claude config: %v", err)
		}
	}
	if c.paths.CodexConfig != "" {
		if mask&rules.AppCodex != 0 {
			err = appcfg.ApplyCodex(c.paths.CodexConfig, c.paths.BackupDir)
		} else {
			err = appcfg.RestoreCodex(c.paths.CodexConfig, c.paths.BackupDir)
		}
		if err != nil && c.logger != nil {
			c.logger.Printf("client: sync codex config: %v", err)
		}
	}
	if c.paths.GeminiEnv != "" {
		if mask&rules.AppGemini != 0 {
			err = appcfg.ApplyGemini(c.paths.GeminiEnv, config.ClientProxyURL, c.paths.BackupDir)
		} else {
			err = appcfg.RestoreGemini(c.paths.GeminiEnv, c.paths.BackupDir)
		}
		if err != nil && c.logger != nil {
			c.logger.Printf("client: sync gemini config: %v", err)
		}
	}
	if c.paths.AntigravitySettings != "" {
		if mask&rules.AppAntigravity != 0 {
			if err = appcfg.ApplyAntigravity(c.paths.AntigravitySettings, config.ClientProxyURL, c.paths.BackupDir); err != nil && c.logger != nil {
				c.logger.Printf("client: sync antigravity config: %v", err)
			}
			if err = sysconf.ApplyEnvProxy(config.ClientProxyURL, c.paths.BackupDir); err != nil && c.logger != nil {
				c.logger.Printf("client: sync antigravity env proxy: %v", err)
			}
		} else {
			if err = appcfg.RestoreAntigravity(c.paths.AntigravitySettings, c.paths.BackupDir); err != nil && c.logger != nil {
				c.logger.Printf("client: sync antigravity config: %v", err)
			}
			if err = sysconf.RestoreEnvProxy(c.paths.BackupDir); err != nil && c.logger != nil {
				c.logger.Printf("client: sync antigravity env proxy: %v", err)
			}
		}
	}
}

func (c *client) setProtectionMissing(v bool) {
	c.mu.Lock()
	c.protectionMissing = v
	c.mu.Unlock()
}

func (c *client) isProtectionMissing() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.protectionMissing
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// collect runs every check once.
func (c *client) collect(ctx context.Context) checkResult {
	r := checkResult{
		Seeded:            c.seeded,
		ProtectionMissing: c.isProtectionMissing(),
		DaemonPlist:       protectionInstalled(),
		Installed:         exists(filepath.Join(c.stateDir, "installed.json")),
	}
	state, authURL, selfIP, err := c.tun.status(ctx)
	if err != nil {
		r.StateErr = err.Error()
	}
	r.State, r.AuthURL, r.SelfIP = state, authURL, selfIP
	tsUp := state == "Running"
	c.tsRunning.Store(tsUp)

	if peers, err := c.tun.peers(ctx); err == nil {
		// Describe the server that is dialed.
		r.Server = findServer(peers, dialAddr(c.addrSource, c.serverAddr, peers))
	}

	hasBridges := false
	if c.bridges != nil {
		hasBridges = c.bridges.HasEnabled()
		r.Bridges = c.bridges.EnabledSummary()
	}
	if rules.ClientShouldProbeTunnel(tsUp, hasBridges) {
		if err := status.Tunnel(ctx, c.http, status.TunnelURL); err != nil {
			r.TunnelErr = err.Error()
		} else {
			r.TunnelOK = true
			r.ActiveBridge = c.getActiveBridge()
			c.syncBridgesFromServer(ctx)
			if c.bridges != nil {
				r.Bridges = c.bridges.EnabledSummary()
			}
		}
	} else {
		r.TunnelErr = "tailscale: " + word(state != "", state, r.StateErr)
	}
	if r.TunnelOK {
		if ip, country, err := status.ExitIP(ctx, c.http, status.ExitIPURL); err != nil {
			r.ExitErr = err.Error()
		} else {
			r.ExitIP, r.Country = ip, country
		}
	} else {
		r.ExitErr = "нет туннеля"
	}
	r.CodeOK = status.ClaudeCodeConfigured(c.settings, config.ClientProxyURL)
	if c.runner != nil {
		if states, err := status.PACStates(c.runner, config.PACURL); err == nil {
			r.SitesChecked, r.PAC = true, states
		} else {
			c.logger.Printf("check: PAC: %v", err)
		}
	}
	var d net.Dialer
	r.V4Blocked = status.DirectBlocked(ctx, d.DialContext, status.DirectAddr)
	r.V6Blocked = status.DirectBlocked(ctx, d.DialContext, status.DirectAddrV6)
	r.ProtectionMissing = c.isProtectionMissing() || (c.allowed && (!r.DaemonPlist || (r.TunnelOK && (!r.V4Blocked || !r.V6Blocked))))
	if r.TunnelOK || !r.V4Blocked || !r.V6Blocked {
		r.InternetOK = true
	} else {
		r.InternetOK = status.InternetReachable(ctx, d.DialContext, status.InternetProbeAddrs)
	}
	return r
}

func (c *client) show(r checkResult) {
	v := viewOf(r)
	c.h.SetIcon(v.Icon)
	c.h.SetTitle(v.Title)
	c.h.SetTooltip(v.Tooltip)
	for i, l := range v.Lines {
		c.h.SetLine(i, l)
	}
	c.h.SetLogin(v.Login)
	c.h.SetActionVisible(actInstall, v.ShowInstall)
	if !r.TunnelOK {
		c.logger.Printf("check: tunnel: %s", r.TunnelErr)
	}
}

func (c *client) runCheck() checkResult {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	r := c.collect(ctx)
	c.show(r)
	return r
}

// check runs the checks and updates the menu; overlapping calls are
// skipped.
func (c *client) check() {
	if !c.checking.TryLock() {
		return
	}
	defer c.checking.Unlock()
	c.runCheck()
}

// checkWait waits for a running check, then runs a fresh one.
func (c *client) checkWait() checkResult {
	c.checking.Lock()
	defer c.checking.Unlock()
	return c.runCheck()
}

// watch runs check at start, on every tunnel state change and every
// minute (rules.WatchEvery ticks of 5 s), until done.
func (c *client) watch(done <-chan struct{}) {
	bundled := inBundle(c.exe)
	var startID fileID
	var startOK bool
	if bundled {
		startID, startOK = fileIdentity(c.exe)
	}
	c.check()
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	last := ""
	for n := 1; ; n++ {
		select {
		case <-done:
			return
		case <-t.C:
		}
		if bundled {
			curID, curOK := fileIdentity(c.exe)
			if exeStale(startID, startOK, curID, curOK) {
				c.logger.Printf("client: executable changed or missing (%s); exiting", c.exe)
				if c.quit != nil {
					c.quit()
				}
				return
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		state, _, _, err := c.tun.status(ctx)
		cancel()
		if err != nil {
			state = "error"
		}
		if rules.ClientWatchChecks(state != last, uint32(n)) {
			last = state
			c.check()
		}
	}
}

// applySystem runs sysconf.Apply (or sysconf.Reapply when force is true) once
// at a time. A failure (for example a cancelled admin prompt) shows
// "Защита не установлена".
func (c *client) applySystem(force bool) {
	if !c.allowed || !c.applying.TryLock() {
		return
	}
	defer c.applying.Unlock()
	var err error
	if force {
		c.logger.Printf("client: reapplying system changes")
		err = sysconf.Reapply(c.runner, c.paths)
	} else {
		c.logger.Printf("client: applying system changes")
		err = sysconf.Apply(c.runner, c.paths)
	}
	if err != nil {
		if force {
			c.logger.Printf("client: reapply: %v", err)
		} else {
			c.logger.Printf("client: apply: %v", err)
		}
		c.setProtectionMissing(true)
	} else {
		if force {
			c.logger.Printf("client: system changes reapplied")
		} else {
			c.logger.Printf("client: system changes applied")
		}
		c.setProtectionMissing(false)
		c.syncAppConfigs(c.currentMask())
	}
	c.checkWait()
}

// copyReport runs a check, writes the report and copies it.
func (c *client) copyReport() {
	r := c.checkWait()
	meta := reportMeta{
		Time:         time.Now(),
		Version:      version,
		BuildDate:    buildDate,
		GOARCH:       runtime.GOARCH,
		MacOS:        macOSVersion(),
		Translocated: isTranslocated(c.exe),
	}
	text := report.Build(reportInput(r, meta, report.Tail(c.logPath, 30)))
	if err := report.Save(c.reportPath, text, pbcopy); err != nil {
		c.logger.Printf("client: report: %v", err)
		c.h.SetLine(lineAlert, reportFailed)
		return
	}
	c.logger.Printf("client: report copied (%s)", c.reportPath)
	c.h.SetLine(lineAlert, reportCopied)
}

func bridgesEqual(a, b []bridge.Bridge) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || a[i].URL != b[i].URL || a[i].Secret != b[i].Secret || a[i].Enabled != b[i].Enabled {
			return false
		}
	}
	return true
}

func syncBridgesFromProxy(ctx context.Context, proxyAddr string, dialer *bridge.ClientDialer, bridgesFile string, logger *log.Logger) (count int, updated bool, ok bool) {
	if dialer == nil {
		return 0, false, false
	}
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(sctx, "tcp", proxyAddr)
	if err != nil {
		return 0, false, false
	}
	defer conn.Close()
	if dl, hasDL := sctx.Deadline(); hasDL {
		_ = conn.SetDeadline(dl)
	}

	req := fmt.Sprintf("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", proxy.BridgeConfigHost, proxy.BridgeConfigHost)
	if _, err := io.WriteString(conn, req); err != nil {
		return 0, false, false
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		return 0, false, false
	}

	body, err := io.ReadAll(io.LimitReader(br, 64<<10))
	if err != nil {
		return 0, false, false
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return 0, false, true
	}
	parsed, err := bridge.ParseInput(trimmed)
	if err != nil {
		if logger != nil {
			logger.Printf("client: parse server bridges failed")
		}
		return 0, false, false
	}

	existing := dialer.Bridges()
	merged := bridge.Merge(existing, parsed)
	if bridgesEqual(existing, merged) {
		return len(parsed), false, true
	}
	if bridgesFile != "" {
		if err := bridge.SaveFile(bridgesFile, merged); err != nil {
			if logger != nil {
				logger.Printf("client: save %s: %v", bridge.FileName, err)
			}
			return len(parsed), false, false
		}
	}
	dialer.SetBridges(merged)
	if logger != nil {
		logger.Printf("client: synced %d bridge(s) from server", len(parsed))
	}
	return len(parsed), true, true
}

func (c *client) syncBridgesFromServer(ctx context.Context) (count int, updated bool, ok bool) {
	return syncBridgesFromProxy(ctx, config.ClientProxyAddr, c.bridges, c.bridgesFile, c.logger)
}

func (c *client) importBridges() {
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	count, updated, ok := c.syncBridgesFromServer(sctx)
	cancel()
	if ok && count > 0 {
		c.check()
		msg := fmt.Sprintf("Мосты РФ получены с сервера (%d)", count)
		if !updated {
			msg = fmt.Sprintf("Мосты РФ актуальны (%d)", count)
		}
		if c.h != nil {
			c.h.SetLine(lineAlert, msg)
		}
		if !c.headless && c.notice != nil {
			c.notice(msg)
		}
		return
	}

	clip, err := pbpaste()
	if err != nil {
		c.logger.Printf("client: clipboard read: %v", err)
		if !c.headless && c.notice != nil {
			c.notice("Не удалось прочитать буфер обмена: " + err.Error())
		}
		return
	}
	parsed, err := bridge.ParseInput(clip)
	if err != nil {
		c.logger.Printf("client: parse bridges from clipboard: %v", err)
		if !c.headless && c.notice != nil {
			c.notice("На сервере пока нет мостов, а в буфере обмена нет ссылки ctbridge://.\n\nПодключите мост в CTS или скопируйте ключ вручную.")
		}
		return
	}

	var existing []bridge.Bridge
	if c.bridges != nil {
		existing = c.bridges.Bridges()
	}
	merged := bridge.Merge(existing, parsed)
	if c.bridgesFile != "" {
		if err := bridge.SaveFile(c.bridgesFile, merged); err != nil {
			c.logger.Printf("client: save %s: %v", bridge.FileName, err)
			if !c.headless && c.notice != nil {
				c.notice("Не удалось сохранить настройки мостов: " + err.Error())
			}
			return
		}
	}
	var summary []string
	if c.bridges != nil {
		c.bridges.SetBridges(merged)
		summary = c.bridges.EnabledSummary()
	}
	c.logger.Printf("client: bridges updated from clipboard (%d total: %s)", len(merged), strings.Join(summary, ", "))
	c.check()
	msg := fmt.Sprintf("Мосты РФ подключены (%d)", len(merged))
	if c.h != nil {
		c.h.SetLine(lineAlert, msg)
	}
	if !c.headless && c.notice != nil {
		c.notice(msg)
	}
}

func acquireLockWithTakeover(acquire func() (*lock.Lock, error), allowTakeover bool, evict func(force bool), sleep func(time.Duration), timeout time.Duration) (*lock.Lock, bool, error) {
	lk, err := acquire()
	if err == nil || !errors.Is(err, lock.ErrBusy) || !allowTakeover {
		return lk, false, err
	}
	if sleep == nil {
		sleep = time.Sleep
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	const pollStep = 100 * time.Millisecond
	softLimit := 2500 * time.Millisecond
	if softLimit > timeout {
		softLimit = timeout
	}
	if evict != nil {
		evict(false)
	}
	var elapsed time.Duration
	for elapsed < softLimit {
		sleep(pollStep)
		elapsed += pollStep
		lk, err = acquire()
		if err == nil {
			return lk, true, nil
		}
		if !errors.Is(err, lock.ErrBusy) {
			return nil, false, err
		}
	}
	if evict != nil {
		evict(true)
	}
	for elapsed < timeout {
		sleep(pollStep)
		elapsed += pollStep
		lk, err = acquire()
		if err == nil {
			return lk, true, nil
		}
		if !errors.Is(err, lock.ErrBusy) {
			return nil, false, err
		}
	}
	return nil, false, err
}

func findOldClientPIDsDarwin(psOut string, selfPID int) []int {
	var pids []int
	seen := map[int]struct{}{}
	for _, rawLine := range strings.Split(psOut, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		sep := strings.IndexAny(line, " \t")
		if sep <= 0 {
			continue
		}
		pid, err := strconv.Atoi(line[:sep])
		if err != nil || pid <= 1 || pid == selfPID {
			continue
		}
		cmd := strings.TrimSpace(line[sep:])
		if cmd == "" {
			continue
		}
		cmdLower := strings.ToLower(cmd)
		if strings.Contains(cmdLower, "claude-tunnel-server") ||
			strings.Contains(cmdLower, "claude-tunnel-bridge") ||
			strings.Contains(cmdLower, "ternaratunnel server.app") ||
			strings.Contains(cmdLower, "claude tunnel server.app") ||
			strings.Contains(cmdLower, "-mode server") ||
			strings.Contains(cmdLower, "-mode=server") {
			continue
		}
		matched := false
		if idx := strings.Index(cmdLower, "/contents/macos/claude-tunnel"); idx >= 0 {
			end := idx + len("/contents/macos/claude-tunnel")
			if end == len(cmdLower) || cmdLower[end] == ' ' || cmdLower[end] == '\t' || cmdLower[end] == '"' || cmdLower[end] == '\'' {
				matched = true
			}
		}
		if !matched {
			fields := strings.Fields(cmd)
			if len(fields) > 0 {
				tok := strings.Trim(fields[0], `"'`)
				if strings.ToLower(filepath.Base(tok)) == "claude-tunnel" {
					matched = true
				}
			}
		}
		if !matched {
			continue
		}
		if _, dup := seen[pid]; !dup {
			seen[pid] = struct{}{}
			pids = append(pids, pid)
		}
	}
	return pids
}

func isClientExeNameWindows(name string) bool {
	s := strings.TrimSpace(strings.Trim(name, `"`))
	if s == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(s, `\`, `/`)))
	if strings.HasPrefix(base, "claude-tunnel-server") || strings.HasPrefix(base, "claude-tunnel-bridge") {
		return false
	}
	switch base {
	case "ternaratunnel.exe", "claude tunnel.exe", "claude-tunnel.exe", "t.exe":
		return true
	}
	if !strings.HasSuffix(base, ".exe") {
		return false
	}
	stem := strings.TrimSuffix(base, ".exe")
	if strings.HasPrefix(stem, "ternaratunnel-") {
		return len(stem) > len("ternaratunnel-")
	}
	if after, ok := strings.CutPrefix(stem, "t-"); ok && after != "" {
		if after[0] >= '0' && after[0] <= '9' {
			return true
		}
		return after[0] == 'v' && len(after) > 1 && after[1] >= '0' && after[1] <= '9'
	}
	return false
}

func listenClientPort(addr string, retryOnBusy bool) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err == nil || !retryOnBusy {
		return ln, err
	}
	for i := 0; i < 20; i++ {
		time.Sleep(100 * time.Millisecond)
		ln, err = net.Listen("tcp", addr)
		if err == nil {
			return ln, nil
		}
	}
	return nil, err
}

func runClient(o options, exe string) int {
	home, err := os.UserHomeDir()
	if err != nil {
		return refuse(o, nil, "Ошибка: "+err.Error(), exitFail)
	}
	stateDir := o.stateDir
	if stateDir == "" {
		stateDir = config.ClientStateDir(home)
	}
	res := resourcesDir(exe)
	seedFile := filepath.Join(res, "seed", seed.StateName)
	var embeddedSeedBytes []byte
	var embeddedSeedErr error
	if strings.TrimSpace(embeddedSeed) != "" {
		embeddedSeedBytes, embeddedSeedErr = decodeEmbeddedBase64(embeddedSeed)
	}

	var (
		logger   *log.Logger
		lk       *lock.Lock
		tookOver bool
		fl, pl   net.Listener
		runner   sysconf.Runner
		paths    sysconf.Paths
	)
	allowed := systemAllowed(o.noSystem, os.Getenv, config.ServerStateDir(home), exe)
	tun := &tunnel{dir: stateDir}

	start := clientStart{
		mayStart: func() bool {
			return hostAllowed(res, func() (string, error) { return hostguard.ID(hostguard.RunIoreg) })
		},
		translocated: rules.ClientBadPlace(isTranslocated(exe), inBundle(exe), readOnlyVolume(exe), externalVolume(exe)),
		ready: func() error {
			logger = newLogger("client", o.headless)
			tun.logf = logger.Printf
			if !allowed {
				return nil
			}
			var err error
			if runner, err = sysconf.NewRealRunner(); err == nil {
				paths, err = sysconf.RealPaths(stateDir)
			}
			return err
		},
		lock: func() error {
			allowTakeover := !o.uninstall
			l, taken, err := acquireLockWithTakeover(
				func() (*lock.Lock, error) { return lock.Acquire(stateDir) },
				allowTakeover,
				func(force bool) { evictOldClient(exe, force, logger) },
				time.Sleep,
				4*time.Second,
			)
			if err != nil {
				return fmt.Errorf("Claude Tunnel уже запущен: %w", err)
			}
			lk = l
			tookOver = taken
			if !o.uninstall && !testing.Testing() {
				cleanupLegacyClientApp(exe, "/Applications", logger)
			}
			return nil
		},
		listen: func() error {
			// A busy port means another program; never pick another port.
			l1, err := listenClientPort(config.ClientProxyAddr, tookOver)
			if err != nil {
				return fmt.Errorf("порт %s занят: %w", config.ClientProxyAddr, err)
			}
			l2, err := listenClientPort(config.ClientPACAddr, tookOver)
			if err != nil {
				l1.Close()
				return fmt.Errorf("порт %s занят: %w", config.ClientPACAddr, err)
			}
			fl, pl = l1, l2
			return nil
		},
		seed: func() {
			if embeddedSeedErr != nil {
				logger.Printf("client: decode embedded seed failed")
				return
			}
			if len(embeddedSeedBytes) > 0 {
				if err := seed.EnsureEmbedded(stateDir, embeddedSeedBytes); err != nil {
					logger.Printf("client: embedded seed: %v", err)
				}
				return
			}
			if err := seed.EnsureState(stateDir, seedFile); err != nil {
				logger.Printf("client: seed: %v", err)
			}
		},
		open: func() error {
			if err := tun.start(); err != nil {
				return fmt.Errorf("не удалось запустить туннель: %w", err)
			}
			return nil
		},
	}
	if o.uninstall {
		start.oneShot = func() int {
			if !allowed {
				logger.Printf("client: system changes disabled; -uninstall did nothing")
				return exitOK
			}
			if err := sysconf.Undo(runner, paths); err != nil {
				logger.Printf("client: uninstall: %v", err)
				return exitFail
			}
			logger.Printf("client: settings restored")
			return exitOK
		}
	}

	done, code, err := start.run()
	defer lk.Release()
	if done {
		if err != nil {
			if fl != nil {
				fl.Close()
			}
			if pl != nil {
				pl.Close()
			}
			return refuse(o, logger, err.Error(), code)
		}
		return code
	}
	if !allowed {
		logger.Printf("client: system changes disabled (-no-system, %s, server machine or translocated)", config.NoSystemEnv)
	}
	seeded := exists(seedFile) || len(embeddedSeedBytes) > 0
	serverAddr, addrSource := pickServerAddr(o, res)
	logger.Printf("client: version %s (%s), state dir %s, server %s, proxy %s, PAC %s, seeded %v",
		version, buildDate, stateDir, serverAddr, config.ClientProxyAddr, config.PACURL, seeded)

	appsPath := filepath.Join(stateDir, appcfg.AppsFileName)
	initialMask, err := appcfg.LoadMask(appsPath)
	if err != nil {
		logger.Printf("client: load %s: %v; using default", appsPath, err)
		initialMask = rules.AppDefault
	}

	var bundledBridges []bridge.Bridge
	if list, berr := bridge.LoadFile(filepath.Join(res, bridge.FileName)); berr == nil {
		bundledBridges = bridge.Merge(bundledBridges, list)
	} else if !os.IsNotExist(berr) {
		logger.Printf("client: load bundled %s: %v", bridge.FileName, berr)
	}
	if strings.TrimSpace(embeddedBridges) != "" {
		if list, berr := bridge.ParseInput(embeddedBridges); berr == nil {
			bundledBridges = bridge.Merge(bundledBridges, list)
		} else {
			logger.Printf("client: parse embedded bridges: %v", berr)
		}
	}
	bridgesFile := filepath.Join(stateDir, bridge.FileName)
	userBridges, uerr := bridge.LoadFile(bridgesFile)
	if uerr != nil && !os.IsNotExist(uerr) {
		logger.Printf("client: load %s: %v", bridge.FileName, uerr)
	}
	bridgeDialer := bridge.NewClientDialer(nil)
	bridgeDialer.SetBridges(bridge.Merge(bundledBridges, userBridges))
	if bridgeDialer.HasEnabled() {
		logger.Printf("client: loaded %d enabled bridge(s): %s", len(bridgeDialer.EnabledSummary()), strings.Join(bridgeDialer.EnabledSummary(), ", "))
	}

	c := &client{
		logger:      logger,
		tun:         tun,
		http:        status.NewClient(config.ClientProxyAddr),
		settings:    config.ClaudeSettingsPath(home),
		runner:      runner,
		paths:       paths,
		allowed:     allowed,
		seeded:      seeded,
		serverAddr:  serverAddr,
		addrSource:  addrSource,
		stateDir:    stateDir,
		appsPath:    appsPath,
		bridgesFile: bridgesFile,
		logPath:     filepath.Join(config.LogDir(home), "client.log"),
		reportPath:  filepath.Join(config.LogDir(home), "report.txt"),
		exe:         exe,
		headless:    o.headless,
		notice:      ui.Notice,
		bridges:     bridgeDialer,
		mask:        initialMask,
	}

	procResolver := procid.NewResolver(uint16(rules.ClientProxyPort))
	go func() {
		err := (&forward.Forwarder{
			Dial: func(ctx context.Context) (net.Conn, error) {
				hasBridges := c.bridges != nil && c.bridges.HasEnabled()
				tryTSFirst := rules.ClientTryTSFirst(c.tsRunning.Load(), hasBridges)

				dialTS := func(dctx context.Context) (net.Conn, error) {
					addr := serverAddr
					// The peers matter only when a found server peer would be
					// dialed (the default address); a failed read keeps serverAddr.
					if rules.ClientDialPeer(addrSource, true) {
						if peers, err := tun.peers(dctx); err == nil {
							addr = dialAddr(addrSource, serverAddr, peers)
						}
					}
					return tun.dial(dctx, addr)
				}

				if tryTSFirst {
					tsCtx := ctx
					var cancelTS context.CancelFunc
					if hasBridges {
						tsCtx, cancelTS = context.WithTimeout(ctx, 4*time.Second)
					}
					conn, terr := dialTS(tsCtx)
					if cancelTS != nil {
						cancelTS()
					}
					if terr == nil {
						c.setActiveBridge("")
						return conn, nil
					}
					if !hasBridges {
						return nil, terr
					}
					bconn, bridgeName, berr := c.bridges.Dial(ctx)
					if berr == nil {
						c.setActiveBridge(bridgeName)
						return bconn, nil
					}
					return nil, errors.Join(terr, berr)
				}

				bconn, bridgeName, berr := c.bridges.Dial(ctx)
				if berr == nil {
					c.setActiveBridge(bridgeName)
					return bconn, nil
				}
				return nil, berr
			},
			ShouldTunnel: func(clientAddr net.Addr, host string) bool {
				procKind := procResolver.Identify(clientAddr)
				domainApp := appcfg.DomainAppMask(host)
				return rules.ClientShouldTunnel(c.currentMask(), procKind, domainApp)
			},
			Logf: logger.Printf,
		}).Serve(fl)
		logger.Printf("client: forwarder stopped: %v", err)
	}()
	pacSrv := &http.Server{
		Handler:           pac.Handler(config.ClientProxyAddr, config.ClaudeDomains()),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		err := pacSrv.Serve(pl)
		logger.Printf("client: PAC server stopped: %v", err)
	}()

	stop := make(chan struct{})
	var quitOnce sync.Once
	quit := func() {
		quitOnce.Do(func() {
			close(stop)
			if !o.headless {
				ui.Quit()
			}
		})
	}
	c.quit = quit
	cleanup := func() {
		fl.Close()
		pacSrv.Close()
		tun.close()
	}
	undo := func() {
		undoOK := true
		if !allowed {
			logger.Printf("client: system changes disabled; nothing to undo")
		} else if err := sysconf.Undo(runner, paths); err != nil {
			logger.Printf("client: undo: %v", err)
			c.h.SetLine(lineAlert, "Не удалось вернуть настройки: "+err.Error())
			undoOK = false
		} else {
			logger.Printf("client: settings restored")
		}
		if rules.ClientDisableQuits(allowed, undoOK) {
			quit()
		}
	}
	reconnect := func() {
		c.h.SetLine(lineTunnel, "Туннель: переподключение…")
		if err := tun.reconnect(); err != nil {
			logger.Printf("client: reconnect: %v", err)
		}
		c.check()
	}
	spec := clientSpec(initialMask, c.toggleApp, reconnect, c.check, c.importBridges, c.copyReport, func() { c.applySystem(true) }, undo, quit)
	begin := func(h ui.Handle) {
		c.h = h
		if allowed && sysconf.IsInstalled(paths) {
			if err := sysconf.SyncAutostart(paths); err != nil {
				logger.Printf("client: sync autostart: %v", err)
			}
			c.syncAppConfigs(c.currentMask())
		}
		go c.watch(stop)
		if rules.ClientAutoApply(allowed, sysconf.IsInstalled(paths)) {
			go c.applySystem(false)
		}
		go onSignal(quit)
	}
	if o.headless {
		begin(ui.Headless(spec, logger.Printf))
		<-stop
		cleanup()
		return exitOK
	}
	ui.Run(spec, begin, cleanup)
	return exitOK
}
