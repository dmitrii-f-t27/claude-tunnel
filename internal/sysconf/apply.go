package sysconf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"claude-tunnel/internal/appcfg"
	"claude-tunnel/internal/claudecfg"
	"claude-tunnel/internal/config"
	"claude-tunnel/internal/rules"
)

// ErrServerMachine is returned when the server state dir exists: system
// changes are refused on the server machine.
var ErrServerMachine = errors.New("sysconf: the server state dir exists; system changes are refused on the server machine")

// errUnderTest is returned by the real constructors under go test.
var errUnderTest = errors.New("sysconf: real runner and real paths are not allowed under go test")

const (
	proxiesName   = "proxies.json"
	installName   = "install.sh"
	uninstallName = "uninstall.sh"
)

// Runner runs one command and returns its combined output.
type Runner interface {
	Run(name string, args ...string) ([]byte, error)
}

type execRunner struct{}

func (execRunner) Run(name string, args ...string) ([]byte, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s: %w: %s", filepath.Base(name), err, bytes.TrimSpace(out))
	}
	return out, nil
}

// NewRealRunner returns the Runner that executes commands. It fails under
// go test.
func NewRealRunner() (Runner, error) {
	if testing.Testing() {
		return nil, errUnderTest
	}
	return execRunner{}, nil
}

// Paths holds every path the system changes touch, so tests can point all
// of them into a temp dir.
type Paths struct {
	Settings       string // ~/.claude/settings.json
	CodexConfig    string // ~/.codex/config.toml (optional)
	GeminiEnv      string // ~/.gemini/.env (optional)
	StateDir       string // client state dir; also holds the root scripts while they run
	BackupDir      string // StateDir/backup
	Installed      string // StateDir/installed.json
	AgentPlist     string // ~/Library/LaunchAgents/<client label>.plist
	Exe            string // client executable run by the LaunchAgent
	ServerStateDir string // its existence marks the server machine
	AnchorFile     string // /Library/Application Support/ClaudeTunnel/pf.anchor
	DaemonPlist    string // /Library/LaunchDaemons/<daemon label>.plist
}

// RealPaths returns the paths of the current user. stateDir "" means the
// default client state dir. It fails under go test.
func RealPaths(stateDir string) (Paths, error) {
	if testing.Testing() {
		return Paths{}, errUnderTest
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, err
	}
	exe, err := os.Executable()
	if err != nil {
		return Paths{}, err
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	if stateDir == "" {
		stateDir = config.ClientStateDir(home)
	}
	return Paths{
		Settings:       config.ClaudeSettingsPath(home),
		CodexConfig:    config.CodexConfigPath(home),
		GeminiEnv:      config.GeminiEnvPath(home),
		StateDir:       stateDir,
		BackupDir:      filepath.Join(stateDir, "backup"),
		Installed:      filepath.Join(stateDir, "installed.json"),
		AgentPlist:     config.AgentPlistPath(home, config.ClientAgentLabel),
		Exe:            exe,
		ServerStateDir: config.ServerStateDir(home),
		AnchorFile:     config.AnchorFile,
		DaemonPlist:    config.DaemonPlistFile,
	}, nil
}

func (p Paths) check() error {
	for name, v := range map[string]string{
		"Settings": p.Settings, "StateDir": p.StateDir, "BackupDir": p.BackupDir,
		"Installed": p.Installed, "AgentPlist": p.AgentPlist, "Exe": p.Exe,
		"ServerStateDir": p.ServerStateDir, "AnchorFile": p.AnchorFile, "DaemonPlist": p.DaemonPlist,
	} {
		if !filepath.IsAbs(v) {
			return fmt.Errorf("sysconf: path %s is not absolute: %q", name, v)
		}
	}
	for name, v := range map[string]string{
		"CodexConfig": p.CodexConfig,
		"GeminiEnv":   p.GeminiEnv,
	} {
		if v != "" && !filepath.IsAbs(v) {
			return fmt.Errorf("sysconf: path %s is not absolute: %q", name, v)
		}
	}
	return nil
}

// ShouldApply reports whether client system changes are allowed: not with
// -no-system, not with CLAUDE_TUNNEL_NO_SYSTEM set to any value, and not
// on the server machine (specs/client_rules.t27).
func ShouldApply(noSystemFlag bool, noSystemEnv string, serverDirExists bool) bool {
	return rules.ClientShouldApply(noSystemFlag, noSystemEnv != "", serverDirExists)
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// IsInstalled reports whether Apply has completed for p.
func IsInstalled(p Paths) bool { return exists(p.Installed) }

func writeFile(path string, data []byte, perm fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func loadBackup(p Paths) ([]ServiceProxy, error) {
	data, err := os.ReadFile(filepath.Join(p.BackupDir, proxiesName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var b []ServiceProxy
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("sysconf: %s: %w", proxiesName, err)
	}
	return b, nil
}

// backupProxies lists the enabled services and saves the auto-proxy state
// of each one that is not saved yet. Saved entries are never overwritten.
func backupProxies(r Runner, p Paths) ([]string, error) {
	out, err := r.Run(networksetupBin, "-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	services := ParseServices(string(out))
	if len(services) == 0 {
		return nil, errors.New("sysconf: no enabled network services")
	}
	backup, err := loadBackup(p)
	if err != nil {
		return nil, err
	}
	saved := map[string]bool{}
	for _, sp := range backup {
		saved[sp.Service] = true
	}
	added := false
	for _, svc := range services {
		if saved[svc] {
			continue
		}
		out, err := r.Run(networksetupBin, "-getautoproxyurl", svc)
		if err != nil {
			return nil, err
		}
		ap, err := ParseAutoProxy(string(out))
		if err != nil {
			return nil, err
		}
		if ap.URL == config.PACURL {
			// Left by an earlier run: restoring it would point at a dead proxy.
			ap = AutoProxy{}
		}
		backup = append(backup, ServiceProxy{Service: svc, AutoProxy: ap})
		added = true
	}
	if added || !exists(filepath.Join(p.BackupDir, proxiesName)) {
		data, err := json.MarshalIndent(backup, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := writeFile(filepath.Join(p.BackupDir, proxiesName), append(data, '\n'), 0o600); err != nil {
			return nil, err
		}
	}
	return services, nil
}

// adminCommand is the AppleScript that runs script as root after one
// administrator prompt.
func adminCommand(script string) string {
	return `do shell script "/bin/sh " & quoted form of ` + appleScriptString(script) + ` with administrator privileges`
}

// runRoot writes text to StateDir/name and runs it once as root.
func runRoot(r Runner, p Paths, name, text string) error {
	if err := os.MkdirAll(p.StateDir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(p.StateDir, name)
	if err := writeFile(path, []byte(text), 0o600); err != nil {
		return err
	}
	defer os.Remove(path)
	if _, err := r.Run(osascriptBin, "-e", adminCommand(path)); err != nil {
		return fmt.Errorf("sysconf: %s: %w", name, err)
	}
	return nil
}

type installed struct {
	Version  int      `json:"version"`
	Services []string `json:"services"`
}

// Apply makes the client system changes, in this order: back up the
// auto-proxy state, set Claude Code's HTTPS_PROXY, write the login
// LaunchAgent (file only), run the root install script once, write
// installed.json. It refuses on the server machine and does nothing when
// installed.json exists.
func Apply(r Runner, p Paths) error {
	if err := p.check(); err != nil {
		return err
	}
	if exists(p.ServerStateDir) {
		return ErrServerMachine
	}
	if IsInstalled(p) {
		return nil
	}
	services, err := backupProxies(r, p)
	if err != nil {
		return err
	}
	if err := claudecfg.Apply(p.Settings, config.ClientProxyURL, p.BackupDir); err != nil {
		return err
	}
	if err := writeFile(p.AgentPlist, []byte(AgentPlist(config.ClientAgentLabel, p.Exe, nil)), 0o644); err != nil {
		return err
	}
	if err := runRoot(r, p, installName, InstallScript(services, p)); err != nil {
		return err
	}
	data, err := json.MarshalIndent(installed{Version: 1, Services: services}, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(p.Installed, append(data, '\n'), 0o600)
}

// Undo reverses Apply: it runs the root uninstall script (only when
// something was installed), restores Claude Code's HTTPS_PROXY, removes the
// LaunchAgent file, then removes installed.json and the proxy backup. A
// second call does nothing.
func Undo(r Runner, p Paths) error {
	if err := p.check(); err != nil {
		return err
	}
	if exists(p.ServerStateDir) {
		return ErrServerMachine
	}
	backup, err := loadBackup(p)
	if err != nil {
		return err
	}
	proxiesPath := filepath.Join(p.BackupDir, proxiesName)
	if exists(p.Installed) || exists(proxiesPath) || exists(p.AnchorFile) || exists(p.DaemonPlist) {
		if err := runRoot(r, p, uninstallName, UninstallScript(backup, p)); err != nil {
			return err
		}
	}
	if err := claudecfg.Restore(p.Settings, p.BackupDir); err != nil {
		return err
	}
	if p.CodexConfig != "" {
		if err := appcfg.RestoreCodex(p.CodexConfig, p.BackupDir); err != nil {
			return err
		}
	}
	if p.GeminiEnv != "" {
		if err := appcfg.RestoreGemini(p.GeminiEnv, p.BackupDir); err != nil {
			return err
		}
	}
	for _, f := range []string{p.AgentPlist, p.Installed, proxiesPath} {
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
