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

	"claude-tunnel/internal/config"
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
	version   = "0.3.0"
	buildDate = "dev"
)

type options struct {
	mode          string
	headless      bool
	noSystem      bool
	stateDir      string
	serverAddr    string
	serverAddrSet bool
	uninstall     bool
	printHostID   bool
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

// pickServerAddr returns -server-addr when set, else the content of
// Resources/server-addr when present, else the default
// (specs/client_rules.t27).
func pickServerAddr(o options, resources string) string {
	var file string
	if b, err := os.ReadFile(filepath.Join(resources, "server-addr")); err == nil {
		file = strings.TrimSpace(string(b))
	}
	switch rules.ClientAddrSource(o.serverAddrSet, file != "") {
	case rules.AddrFromFlag:
		return o.serverAddr
	case rules.AddrFromFile:
		return file
	}
	return config.DefaultServerAddr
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
		if f.Name == "server-addr" {
			o.serverAddrSet = true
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

// serverView is the server menu for a mode and one tailnet status read
// (specs/server_rules.t27). After a failed read the state counts as other.
func serverView(mode uint32, state, ips string, statusErr error) (title, line0, line1 string, loginVisible bool) {
	ts := tsStateCode(state)
	if statusErr != nil {
		ts = rules.TSOther
	}
	switch rules.ServerTitle(mode, ts) {
	case rules.TitleOK:
		title = "CTS ✓"
	case rules.TitleOff:
		title = "CTS выкл"
	default:
		title = "CTS ✗"
	}
	switch {
	case rules.ServerStatus(mode, ts) == rules.StatusOff:
		line0 = "Статус: выключен"
	case statusErr != nil:
		line0 = "Статус: ошибка: " + statusErr.Error()
	default:
		line0 = "Статус: " + ruState(state)
	}
	return title, line0, "Адрес в tailnet: " + ips, rules.ServerShowLogin(mode, ts)
}

// serverCtl holds the server menu state: the mode and the last tailnet
// status read. It is safe for concurrent use.
type serverCtl struct {
	setEnabled func(bool)   // turns the proxy on or off
	unload     func() error // unloads the server's launchd job
	quit       func()
	logf       func(format string, args ...any)
	inBundle   bool
	noSystem   bool

	mu      sync.Mutex
	h       ui.Handle // nil until the menu exists
	mode    uint32
	state   string
	authURL string
	ips     string
	err     error
}

func (s *serverCtl) setHandle(h ui.Handle) {
	s.mu.Lock()
	s.h = h
	s.mu.Unlock()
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

// update shows one tailnet status read. A failed read keeps the last good
// state and addresses.
func (s *serverCtl) update(state, authURL, ips string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
	if err == nil {
		if state != s.state || ips != s.ips {
			s.logf("server: tailnet %s, addresses %s", state, ips)
		}
		s.state, s.authURL, s.ips = state, authURL, ips
	}
	s.drawLocked()
}

func (s *serverCtl) drawLocked() {
	if s.h == nil {
		return
	}
	title, line0, line1, login := serverView(s.mode, s.state, s.ips, s.err)
	s.h.SetTitle(title)
	s.h.SetLine(0, line0)
	s.h.SetLine(1, line1)
	s.h.SetLogin(word(login, s.authURL, ""))
}

// bootoutArgs is the launchctl command that unloads the server's launchd
// job of user uid.
func bootoutArgs(uid int) []string {
	return []string{"/bin/launchctl", "bootout", "gui/" + strconv.Itoa(uid) + "/" + config.ServerAgentLabel}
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

// writeServerAgent writes the server login item when the server runs from
// an .app bundle. launchd keeps it running while the binary exists.
func writeServerAgent(exe string, logger *log.Logger) {
	if !inBundle(exe) {
		logger.Printf("server: not in an .app bundle; login item not written")
		return
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	path := config.AgentPlistPath(home, config.ServerAgentLabel)
	want := sysconf.KeepAliveAgentPlist(config.ServerAgentLabel, exe)
	if cur, err := os.ReadFile(path); err == nil && string(cur) == want {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		logger.Printf("server: login item: %v", err)
		return
	}
	if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
		logger.Printf("server: login item: %v", err)
		return
	}
	logger.Printf("server: login item written: %s", path)
}

func runServer(o options, exe string) int {
	logger := newLogger("server", o.headless)
	dir := o.stateDir
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return refuse(o, logger, "Ошибка: "+err.Error(), exitFail)
		}
		dir = config.ServerStateDir(home)
	}
	lk, err := lock.Acquire(dir)
	if err != nil {
		return refuse(o, logger, "Сервер Claude Tunnel уже запущен: "+err.Error(), exitFail)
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
	px := &proxy.Server{Logf: logger.Printf}
	go func() {
		err := px.Serve(ln)
		logger.Printf("server: proxy stopped: %v", err)
	}()

	// -i: no idle sleep; -s: no system sleep on AC power.
	caff := exec.Command("/usr/bin/caffeinate", "-is", "-w", strconv.Itoa(os.Getpid()))
	if err := caff.Start(); err != nil {
		logger.Printf("server: caffeinate: %v", err)
	} else {
		go caff.Wait()
	}
	if rules.ServerWritesAgent(inBundle(exe), o.noSystem) {
		writeServerAgent(exe, logger)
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
		if caff.Process != nil {
			caff.Process.Kill()
		}
	}
	ctl := &serverCtl{
		setEnabled: px.SetEnabled,
		unload:     unloadServerAgent,
		quit:       quit,
		logf:       logger.Printf,
		inBundle:   inBundle(exe),
		noSystem:   o.noSystem,
		mode:       rules.ModeOn,
		ips:        joinIPs(nil),
	}
	loop := func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			state, authURL, ips, err := node.Status(ctx)
			cancel()
			ctl.update(state, authURL, joinIPs(ips), err)
			select {
			case <-stop:
				return
			case <-t.C:
			}
		}
	}
	go onSignal(quit)
	spec := serverSpec(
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
