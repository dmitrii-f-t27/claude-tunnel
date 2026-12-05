// Command claude-tunnel runs the Claude Tunnel server (on the home Mac) or client
// (on the remote laptop). The mode comes from -mode, else from the
// executable name: "claude-tunnel-server" is the server, anything else
// the client.
//
// This is the only place that builds the real command runner.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"claude-tunnel/internal/clientacl"
	"claude-tunnel/internal/config"
	"claude-tunnel/internal/geoip"
	"claude-tunnel/internal/hostguard"
	"claude-tunnel/internal/lock"
	"claude-tunnel/internal/proxy"
	"claude-tunnel/internal/rules"
	"claude-tunnel/internal/sysconf"
	"claude-tunnel/internal/tsn"
	"claude-tunnel/internal/ui"
)

// Set by scripts/build.sh through -ldflags -X.
var (
	version   = "0.7.0"
	buildDate = "dev"
)

// probeSuffix is set only in a probe build, through
// -ldflags "-X main.probeSuffix=<word>": the server then uses its own launchd
// label, state dir and log, so a hand-over can be proved without the real
// job. scripts/build.sh never sets it.
var probeSuffix = ""

// serverLabel is the server's launchd label: config.ServerAgentLabel, with
// ".<suffix>" in a probe build.
func serverLabel(suffix string) string {
	if suffix == "" {
		return config.ServerAgentLabel
	}
	return config.ServerAgentLabel + "." + suffix
}

// serverStateDir is the server's tsnet state dir under home:
// config.ServerStateDir, with "-<suffix>" in a probe build.
func serverStateDir(home, suffix string) string {
	if suffix == "" {
		return config.ServerStateDir(home)
	}
	return config.ServerStateDir(home) + "-" + suffix
}

// serverLogName is the name of the server log without ".log": "server", or
// "server-<suffix>" in a probe build.
func serverLogName(suffix string) string {
	if suffix == "" {
		return "server"
	}
	return "server-" + suffix
}

type options struct {
	mode          string
	headless      bool
	noSystem      bool
	stateDir      string
	serverAddr    string
	serverAddrSet bool
	uninstall     bool
	printHostID   bool
	devFlags      bool // -headless, -state-dir or -mode given
}

// modeFromExe returns "server" for the server executable name, else
// "client".
func modeFromExe(exe string) string {
	if filepath.Base(exe) == config.ServerExeName {
		return "server"
	}
	return "client"
}

// resolveMode applies -mode over the executable name
// (specs/client_rules.t27). An unknown -mode is an error.
func resolveMode(flagVal, exe string) (string, error) {
	var flag int
	switch flagVal {
	case "":
		flag = rules.ModeFlagNone
	case "server":
		flag = rules.ModeFlagServer
	case "client":
		flag = rules.ModeFlagClient
	default:
		return "", fmt.Errorf("unknown -mode %q: want server or client", flagVal)
	}
	return word(rules.ClientModeIsServer(flag, modeFromExe(exe) == "server"), "server", "client"), nil
}

// systemAllowed decides whether the client may change the system: not
// with -no-system, not with CLAUDE_TUNNEL_NO_SYSTEM set, not when the
// server state dir exists, and not from a translocated path.
func systemAllowed(noSystem bool, getenv func(string) string, serverStateDir, exe string) bool {
	_, err := os.Stat(serverStateDir)
	return rules.ClientSystemAllowed(noSystem, getenv(config.NoSystemEnv) != "", err == nil, isTranslocated(exe))
}

// resourcesDir is Contents/Resources of the bundle that holds exe.
func resourcesDir(exe string) string {
	return filepath.Clean(filepath.Join(filepath.Dir(exe), "..", "Resources"))
}

// pickServerAddr returns the server address and its source (rules.Addr*):
// -server-addr when set, else the content of Resources/server-addr when
// present, else the default (specs/client_rules.t27).
func pickServerAddr(o options, resources string) (addr string, source int) {
	var file string
	if b, err := os.ReadFile(filepath.Join(resources, "server-addr")); err == nil {
		file = strings.TrimSpace(string(b))
	}
	source = rules.ClientAddrSource(o.serverAddrSet, file != "")
	switch source {
	case rules.AddrFromFlag:
		return o.serverAddr, source
	case rules.AddrFromFile:
		return file, source
	}
	return config.DefaultServerAddr, source
}

// inBundle reports whether exe runs from an .app bundle.
func inBundle(exe string) bool {
	return strings.Contains(exe, ".app/Contents/MacOS/")
}

func executable() string {
	exe, err := os.Executable()
	if err != nil {
		return os.Args[0]
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		return r
	}
	return exe
}

func newLogger(mode string, headless bool) *log.Logger {
	if headless {
		return log.New(os.Stdout, "", log.LstdFlags)
	}
	var w io.Writer = os.Stderr
	if home, err := os.UserHomeDir(); err == nil {
		dir := config.LogDir(home)
		if err := os.MkdirAll(dir, 0o700); err == nil {
			if f, err := os.OpenFile(filepath.Join(dir, mode+".log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
				w = io.MultiWriter(f, os.Stderr)
			}
		}
	}
	return log.New(w, "", log.LstdFlags)
}

// refuse reports why the program stops and returns code. In menu mode it
// shows a dialog; headless it prints to stderr. logger may be nil.
func refuse(o options, logger *log.Logger, msg string, code int) int {
	if logger != nil {
		logger.Printf("stop (exit %d): %s", code, msg)
	}
	if o.headless {
		fmt.Fprintln(os.Stderr, msg)
	} else {
		ui.Alert(msg)
	}
	return code
}

// inform shows a calm notice and returns code. In menu mode it shows an
// informational dialog; headless it prints to stderr.
func inform(o options, msg string, code int) int {
	if o.headless {
		fmt.Fprintln(os.Stderr, msg)
	} else {
		ui.Notice(msg)
	}
	return code
}

// onSignal calls quit on SIGINT or SIGTERM (launchctl bootout, logout).
func onSignal(quit func()) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	quit()
}

func joinIPs(ips []netip.Addr) string {
	var s []string
	for _, ip := range ips {
		s = append(s, ip.String())
	}
	if len(s) == 0 {
		return "—"
	}
	return strings.Join(s, ", ")
}

func main() {
	var o options
	fs := flag.NewFlagSet(filepath.Base(os.Args[0]), flag.ExitOnError)
	fs.StringVar(&o.mode, "mode", "", "server or client (default: from the executable name)")
	fs.BoolVar(&o.headless, "headless", false, "no menu bar; log to stdout")
	fs.BoolVar(&o.noSystem, "no-system", false, "client: skip every system change (also "+config.NoSystemEnv+"=1)")
	fs.StringVar(&o.stateDir, "state-dir", "", "tsnet state directory")
	fs.StringVar(&o.serverAddr, "server-addr", config.DefaultServerAddr, "client: server proxy address on the tailnet")
	fs.BoolVar(&o.uninstall, "uninstall", false, "client: undo the system changes and exit")
	fs.BoolVar(&o.printHostID, "print-host-id", false, "print this Mac's host ID and exit")
	// Finder may pass -psn_* arguments; ignore anything that is not ours.
	args := os.Args[1:]
	for len(args) > 0 && strings.HasPrefix(args[0], "-psn_") {
		args = args[1:]
	}
	_ = fs.Parse(args)
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "server-addr":
			o.serverAddrSet = true
		case "headless", "state-dir", "mode":
			o.devFlags = true
		}
	})

	if o.printHostID {
		// Reads ioreg only; writes and starts nothing.
		id, err := hostguard.ID(hostguard.RunIoreg)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(exitFail)
		}
		fmt.Println(id)
		os.Exit(exitOK)
	}

	exe := executable()
	mode, err := resolveMode(o.mode, exe)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	o.mode = mode
	if mode == "server" {
		os.Exit(runServer(o, exe))
	}
	os.Exit(runClient(o, exe))
}

func ruState(state string) string {
	switch state {
	case "Running":
		return "подключён"
	case "NeedsLogin":
		return "нужен вход"
	case "NeedsMachineAuth":
		return "ждёт одобрения в консоли"
	case "Starting", "NoState", "":
		return "запуск…"
	case "Stopped":
		return "остановлен"
	}
	return state
}

// ---------------------------------------------------------------- server

// tsStateCode is the t27 code of a tsnet backend state (rules.TS*).
func tsStateCode(state string) uint32 {
	switch state {
	case "Running":
		return rules.TSRunning
	case "NeedsLogin":
		return rules.TSNeedsLogin
	case "NeedsMachineAuth":
		return rules.TSNeedsMachineAuth
	case "Starting", "NoState", "":
		return rules.TSStarting
	case "Stopped":
		return rules.TSStopped
	}
	return rules.TSOther
}

// serverCtl holds the server menu state: the mode, the last tailnet
// status/peers read, proxy stats, persistent client ACL, and GeoIP cache.
// It is safe for concurrent use.
type serverCtl struct {
	setEnabled func(bool)          // turns the proxy on or off
	closePeer  func(...string) int // disconnects open sockets of target IPs
	statsFn    func() proxy.Stats  // optional live proxy stats reader
	acl        *clientacl.Store
	geo        *geoip.Resolver
	prompt     func(title, message, defaultVal string) (string, bool)
	copyText   func(string) error
	unload     func() error // unloads the server's launchd job
	quit       func()
	logf       func(format string, args ...any)
	now        func() time.Time
	inBundle   bool
	noSystem   bool

	mu      sync.Mutex
	h       ui.Handle // nil until the menu exists
	mode    uint32
	state   string
	authURL string
	ips     string
	err     error
	peers   []tsn.PeerInfo
	stats   proxy.Stats
	view    serverMenuView
}

func (s *serverCtl) setHandle(h ui.Handle) {
	s.mu.Lock()
	s.h = h
	s.mu.Unlock()
}

func (s *serverCtl) currentMode() uint32 {
	s.mu.Lock()
	m := s.mode
	s.mu.Unlock()
	return m
}

func (s *serverCtl) refreshMenu() {
	if s.statsFn != nil {
		s.updateStats(s.statsFn())
		return
	}
	s.mu.Lock()
	s.drawLocked()
	s.mu.Unlock()
}

func (s *serverCtl) subMenuAction(slot, act int) {
	if slot < 0 || slot >= srvMaxClientSlots {
		return
	}
	s.mu.Lock()
	ip := s.view.SlotIPs[slot]
	allIPs := append([]string(nil), s.view.SlotAllIPs[slot]...)
	curLabel := s.view.SlotLabels[slot]
	wasBlocked := s.view.SlotBlocked[slot]
	card := s.view.SlotCards[slot]
	s.mu.Unlock()

	if ip == "" {
		return
	}
	targets := append([]string{ip}, allIPs...)

	switch act {
	case srvSubActToggleBlock:
		if s.acl == nil {
			return
		}
		nextBlocked := !wasBlocked
		if err := s.acl.SetBlocked(ip, allIPs, nextBlocked); err != nil {
			if s.logf != nil {
				s.logf("server: acl SetBlocked %s: %v", ip, err)
			}
			return
		}
		if nextBlocked {
			closed := 0
			if s.closePeer != nil {
				closed = s.closePeer(targets...)
			}
			if s.logf != nil {
				s.logf("server: peer %s blocked (closed %d open conns)", ip, closed)
			}
		} else if s.logf != nil {
			s.logf("server: peer %s unblocked", ip)
		}
		s.refreshMenu()

	case srvSubActDisconnect:
		if s.closePeer == nil {
			return
		}
		closed := s.closePeer(targets...)
		if s.logf != nil {
			s.logf("server: disconnected peer %s (%d conns)", ip, closed)
		}
		s.refreshMenu()

	case srvSubActLabel:
		if s.prompt == nil || s.acl == nil {
			return
		}
		label, ok := s.prompt("Метка клиента", "Имя для "+ip+" (оставьте пустым, чтобы удалить):", curLabel)
		if !ok {
			return
		}
		if err := s.acl.SetLabel(ip, allIPs, label); err != nil {
			if s.logf != nil {
				s.logf("server: acl SetLabel %s: %v", ip, err)
			}
			return
		}
		if s.logf != nil {
			s.logf("server: peer %s label updated", ip)
		}
		s.refreshMenu()

	case srvSubActCopy:
		if s.copyText == nil || card == "" {
			return
		}
		if err := s.copyText(card); err != nil && s.logf != nil {
			s.logf("server: copy client card %s: %v", ip, err)
		}
	}
}

func (s *serverCtl) unblockAll() {
	if s.acl == nil {
		return
	}
	n, err := s.acl.UnblockAll()
	if err != nil {
		if s.logf != nil {
			s.logf("server: unblock all: %v", err)
		}
		return
	}
	if n > 0 && s.logf != nil {
		s.logf("server: unblocked %d clients", n)
	}
	s.refreshMenu()
}

// act runs a menu action (rules.Act*).
func (s *serverCtl) act(action uint32) {
	if rules.ServerExits(action) {
		if rules.ServerQuitUnloadsAgent(s.inBundle, s.noSystem) {
			if err := s.unload(); err != nil {
				s.logf("server: unload launchd job: %v", err)
			}
		}
		s.quit()
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.mode
	s.mode = rules.ServerNextMode(s.mode, action)
	on := rules.ServerAccepts(s.mode)
	s.setEnabled(on)
	if s.mode != prev {
		s.logf("server: switched %s", word(on, "on", "off"))
	}
	if s.h != nil {
		s.h.SetActionVisible(srvActDisable, rules.ServerShowDisable(s.mode))
		s.h.SetActionVisible(srvActEnable, rules.ServerShowEnable(s.mode))
	}
	s.drawLocked()
}

// update shows one tailnet status and peers read along with proxy stats.
// A failed read keeps the last good state, addresses, and peers.
func (s *serverCtl) update(state, authURL, ips string, err error, peers []tsn.PeerInfo, peersErr error, stats proxy.Stats) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
	if err == nil {
		if state != s.state || ips != s.ips {
			s.logf("server: tailnet %s, addresses %s", state, ips)
		}
		s.state, s.authURL, s.ips = state, authURL, ips
	}
	if peersErr == nil {
		s.peers = peers
	}
	s.stats = stats
	s.drawLocked()
}

func (s *serverCtl) updateStats(stats proxy.Stats) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats = stats
	s.drawLocked()
}

func (s *serverCtl) drawLocked() {
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	var aclSnap map[string]clientacl.Entry
	if s.acl != nil {
		aclSnap = s.acl.Snapshot()
	}
	var selfGeo *geoip.Info
	var geoSnap map[string]geoip.Info
	if s.geo != nil {
		selfGeo, geoSnap = s.geo.Snapshot()
	}
	v := serverView(serverState{
		Mode:    s.mode,
		State:   s.state,
		IPs:     s.ips,
		Err:     s.err,
		Peers:   s.peers,
		Stats:   s.stats,
		ACL:     aclSnap,
		Geo:     geoSnap,
		SelfGeo: selfGeo,
		Now:     now,
	})
	s.view = v
	if s.h == nil {
		return
	}
	s.h.SetIcon(v.Icon)
	s.h.SetTitle(v.Title)
	for i, line := range v.Lines {
		s.h.SetLine(i, line)
	}
	for i := 0; i < srvMaxClientSlots; i++ {
		s.h.SetSubMenu(i, v.SubMenus[i])
	}
	s.h.SetSubMenuOverflow(v.Overflow)
	s.h.SetActionVisible(srvActUnblockAll, v.ShowUnblockAll)
	s.h.SetLogin(word(v.LoginVisible, s.authURL, ""))
}

// bootoutArgs is the launchctl command that unloads the server's launchd
// job of user uid.
func bootoutArgs(uid int) []string {
	return []string{"/bin/launchctl", "bootout", "gui/" + strconv.Itoa(uid) + "/" + serverLabel(probeSuffix)}
}

var errUnloadUnderTest = errors.New("server: unloading the launchd job is not allowed under go test")

// unloadServerAgent unloads the server's launchd job, so launchd does not
// start the server again until the next login. launchd sends SIGTERM to
// the job while launchctl runs, so launchctl gets its own process group.
// It refuses under go test.
func unloadServerAgent() error {
	if testing.Testing() {
		return errUnloadUnderTest
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	args := bootoutArgs(os.Getuid())
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// writeServerAgent writes the server login item of label under home when
// the server runs from an .app bundle and the file's text differs: a moved
// or reinstalled program gets a plist for its current path. launchd keeps
// it running while the binary exists.
func writeServerAgent(home, label, exe string, logger *log.Logger) error {
	if !inBundle(exe) {
		logger.Printf("server: not in an .app bundle; login item not written")
		return nil
	}
	path := config.AgentPlistPath(home, label)
	want := sysconf.KeepAliveAgentPlist(label, exe)
	if cur, err := os.ReadFile(path); err == nil && string(cur) == want {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("login item: %w", err)
	}
	if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
		return fmt.Errorf("login item: %w", err)
	}
	logger.Printf("server: login item written: %s", path)
	return nil
}

// serverStart holds the server start steps before tsnet in their fixed
// order (PLAN-DMG D2, D3 steps 1-2 and 8, D5). The start plan comes from
// specs/server_rules.t27. A bad place is refused before anything is
// written. A hand-over takes the lock to learn whether a server runs, then
// releases it for the launchd child and hands over; when the hand-over did
// not happen, this process takes the lock again and serves.
type serverStart struct {
	plan     uint32 // rules.Start*
	label    string
	lock     func() error // take the state-dir lock; it stays held on success
	unlock   func()
	handOver func() (handed bool, err error)
	logf     func(format string, args ...any)
}

// run executes the steps. serve=true means this process holds the lock and
// serves. Else the program exits with code; a non-empty msg is shown first,
// as a calm notice when notice is set, else as an alert.
func (s serverStart) run() (serve bool, code int, msg string, notice bool) {
	if s.plan == rules.StartRefusePlace {
		return false, exitTranslocated, msgServerPlace, false
	}
	if err := s.lock(); err != nil {
		if errors.Is(err, lock.ErrBusy) && rules.ServerBusyIsNotice(s.plan) {
			s.logf("server: already running; notice shown")
			return false, exitOK, msgServerRunning, true
		}
		return false, exitFail, "Сервер Claude Tunnel уже запущен: " + err.Error(), false
	}
	if s.plan != rules.StartHandover {
		return true, exitOK, "", false
	}
	// The launchd child needs the lock.
	s.unlock()
	s.logf("server: handing over to launchd (%s)", s.label)
	handed, err := s.handOver()
	if handed {
		s.logf("server: handed over")
		return false, exitOK, "", false
	}
	if err != nil {
		s.logf("server: hand-over failed: %v; serving without launchd", err)
	}
	if err := s.lock(); err != nil {
		if errors.Is(err, lock.ErrBusy) {
			// Busy now means that the launchd job did start.
			s.logf("server: already running after the hand-over; exiting")
			return false, exitOK, "", false
		}
		return false, exitFail, "Сервер Claude Tunnel уже запущен: " + err.Error(), false
	}
	return true, exitOK, "", false
}

func runServer(o options, exe string) int {
	label := serverLabel(probeSuffix)
	logger := newLogger(serverLogName(probeSuffix), o.headless)
	home, homeErr := os.UserHomeDir()
	dir := o.stateDir
	if dir == "" {
		if homeErr != nil {
			return refuse(o, logger, "Ошибка: "+homeErr.Error(), exitFail)
		}
		dir = serverStateDir(home, probeSuffix)
	}
	var lk *lock.Lock
	start := serverStart{
		plan: rules.ServerStartPlan(os.Getenv("XPC_SERVICE_NAME") == label, inBundle(exe), o.noSystem, o.devFlags,
			rules.ServerBadPlace(isTranslocated(exe), readOnlyVolume(exe), externalVolume(exe))),
		label: label,
		lock: func() error {
			l, err := lock.Acquire(dir)
			if err == nil {
				lk = l
			}
			return err
		},
		unlock: func() {
			lk.Release()
			lk = nil
		},
		handOver: func() (bool, error) {
			if homeErr != nil {
				return false, homeErr
			}
			job := launchdJob{run: realLaunchctl, uid: os.Getuid(), label: label, self: os.Getpid(), sleep: time.Sleep}
			return handOver(job, config.AgentPlistPath(home, label),
				func() error { return writeServerAgent(home, label, exe, logger) }, logger.Printf)
		},
		logf: logger.Printf,
	}
	serve, code, msg, notice := start.run()
	if !serve {
		switch {
		case msg == "":
			return code
		case notice:
			return inform(o, msg, code)
		}
		return refuse(o, logger, msg, code)
	}
	defer lk.Release()

	node := tsn.Open(config.ServerHostname, dir, logger.Printf)
	if err := node.Start(); err != nil {
		return refuse(o, logger, "Не удалось запустить туннель: "+err.Error(), exitFail)
	}
	ln, err := node.Listen("tcp", config.ServerListenAddr)
	if err != nil {
		node.Close()
		return refuse(o, logger, fmt.Sprintf("listen %s: %v", config.ServerListenAddr, err), exitFail)
	}
	acl, aclErr := clientacl.Load(filepath.Join(dir, clientacl.FileName))
	if aclErr != nil {
		logger.Printf("server: load %s: %v; using empty ACL", clientacl.FileName, aclErr)
	}
	notify := make(chan struct{}, 1)
	triggerNotify := func() {
		select {
		case notify <- struct{}{}:
		default:
		}
	}
	geo := geoip.NewResolver()
	geo.OnUpdate = triggerNotify

	var ctl *serverCtl
	px := &proxy.Server{
		AllowPeer: func(ip string) bool {
			mode := rules.ModeOn
			if ctl != nil {
				mode = ctl.currentMode()
			}
			return rules.ServerPeerAllowed(mode, acl.IsBlocked(ip))
		},
		Logf:     logger.Printf,
		OnChange: triggerNotify,
	}

	// -i: no idle sleep; -s: no system sleep on AC power.
	caff := exec.Command("/usr/bin/caffeinate", "-is", "-w", strconv.Itoa(os.Getpid()))
	if err := caff.Start(); err != nil {
		logger.Printf("server: caffeinate: %v", err)
	} else {
		go caff.Wait()
	}
	if rules.ServerWritesAgent(inBundle(exe), o.noSystem) && homeErr == nil {
		if err := writeServerAgent(home, label, exe, logger); err != nil {
			logger.Printf("server: %v", err)
		}
	}
	logger.Printf("server: version %s (%s), state dir %s, listening on tailnet %s", version, buildDate, dir, config.ServerListenAddr)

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
	cleanup := func() {
		ln.Close()
		node.Close()
		geo.Close()
		if caff.Process != nil {
			caff.Process.Kill()
		}
	}
	ctl = &serverCtl{
		setEnabled: px.SetEnabled,
		closePeer:  px.ClosePeer,
		statsFn:    px.Stats,
		acl:        acl,
		geo:        geo,
		prompt:     ui.Prompt,
		copyText:   pbcopy,
		unload:     unloadServerAgent,
		quit:       quit,
		logf:       logger.Printf,
		inBundle:   inBundle(exe),
		noSystem:   o.noSystem,
		mode:       rules.ModeOn,
		ips:        joinIPs(nil),
	}
	go func() {
		err := px.Serve(ln)
		logger.Printf("server: proxy stopped: %v", err)
	}()
	bundled := inBundle(exe)
	var startID fileID
	var startOK bool
	if bundled {
		startID, startOK = fileIdentity(exe)
	}
	loop := func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()

		grace := time.Duration(rules.ServerActiveGraceSec) * time.Second
		var timer *time.Timer
		var graceCh <-chan time.Time
		defer func() {
			if timer != nil {
				timer.Stop()
			}
		}()
		armGrace := func(st proxy.Stats) {
			if timer != nil {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				graceCh = nil
			}
			if rem := graceRemaining(st, time.Now(), grace); rem > 0 {
				wait := rem + 50*time.Millisecond
				if timer == nil {
					timer = time.NewTimer(wait)
				} else {
					timer.Reset(wait)
				}
				graceCh = timer.C
			}
		}

		pollStatus := func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			state, authURL, ips, err := node.Status(ctx)
			var peers []tsn.PeerInfo
			var peersErr error
			if err == nil {
				peers, peersErr = node.Peers(ctx)
			} else {
				peersErr = err
			}
			cancel()
			if err == nil {
				geo.LookupSelf()
			}
			if peersErr == nil {
				for _, p := range peers {
					if pubIP := geoip.ExtractPublicIP(p.CurAddr, p.Addrs); pubIP != "" {
						geo.Lookup(pubIP)
					}
				}
			}
			st := px.Stats()
			ctl.update(state, authURL, joinIPs(ips), err, peers, peersErr, st)
			armGrace(st)
		}

		pollStatus()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if bundled {
					curID, curOK := fileIdentity(exe)
					if exeStale(startID, startOK, curID, curOK) {
						logger.Printf("server: executable changed or missing (%s); exiting for restart", exe)
						quit()
						return
					}
				}
				pollStatus()
			case <-notify:
				st := px.Stats()
				ctl.updateStats(st)
				armGrace(st)
			case <-graceCh:
				graceCh = nil
				st := px.Stats()
				ctl.updateStats(st)
				armGrace(st)
			}
		}
	}
	go onSignal(quit)
	spec := serverSpec(
		ctl.subMenuAction,
		ctl.unblockAll,
		func() { ctl.act(rules.ActDisable) },
		func() { ctl.act(rules.ActEnable) },
		func() { ctl.act(rules.ActQuit) },
	)
	if o.headless {
		ctl.setHandle(ui.Headless(spec, logger.Printf))
		go loop()
		<-stop
		cleanup()
		return exitOK
	}
	ui.Run(spec, func(h ui.Handle) { ctl.setHandle(h); go loop() }, cleanup)
	return exitOK
}
