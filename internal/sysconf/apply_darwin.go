//go:build !windows

package sysconf

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"claude-tunnel/internal/appcfg"
	"claude-tunnel/internal/claudecfg"
	"claude-tunnel/internal/config"
)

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
		Settings:            config.ClaudeSettingsPath(home),
		CodexConfig:         config.CodexConfigPath(home),
		GeminiEnv:           config.GeminiEnvPath(home),
		AntigravitySettings: config.AntigravitySettingsPath(home),
		ZshEnv:              config.ZshEnvPath(home),
		StateDir:            stateDir,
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
		"CodexConfig":         p.CodexConfig,
		"GeminiEnv":           p.GeminiEnv,
		"AntigravitySettings": p.AntigravitySettings,
		"ZshEnv":              p.ZshEnv,
	} {
		if v != "" && !filepath.IsAbs(v) {
			return fmt.Errorf("sysconf: path %s is not absolute: %q", name, v)
		}
	}
	return nil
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

// SyncAutostart updates the client LaunchAgent plist to point at p.Exe without
// administrator privileges when the client is already installed.
func SyncAutostart(p Paths) error {
	if err := p.check(); err != nil {
		return err
	}
	if exists(p.ServerStateDir) {
		return ErrServerMachine
	}
	if !IsInstalled(p) {
		return nil
	}
	want := AgentPlist(config.ClientAgentLabel, p.Exe, nil)
	if cur, err := os.ReadFile(p.AgentPlist); err == nil && string(cur) == want {
		return nil
	}
	return writeFile(p.AgentPlist, []byte(want), 0o644)
}

func apply(r Runner, p Paths, force bool) error {
	if err := p.check(); err != nil {
		return err
	}
	if exists(p.ServerStateDir) {
		return ErrServerMachine
	}
	if !force && IsInstalled(p) {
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

// Apply makes the client system changes, in this order: back up the
// auto-proxy state, set Claude Code's HTTPS_PROXY, write the login
// LaunchAgent (file only), run the root install script once, write
// installed.json. It refuses on the server machine and does nothing when
// installed.json exists.
func Apply(r Runner, p Paths) error {
	return apply(r, p, false)
}

// Reapply reinstalls the pf anchor/LaunchDaemon, auto-proxy PAC, Claude Code
// HTTPS_PROXY, and LaunchAgent without overwriting existing backup/proxies.json.
func Reapply(r Runner, p Paths) error {
	return apply(r, p, true)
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
	if p.AntigravitySettings != "" {
		if err := appcfg.RestoreAntigravity(p.AntigravitySettings, p.BackupDir); err != nil {
			return err
		}
	}
	if err := RestoreEnvProxy(r, p); err != nil {
		return err
	}
	for _, f := range []string{p.AgentPlist, p.Installed, proxiesPath} {
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// FirewallRulesExist reports whether the static pf anchor file is present.
func FirewallRulesExist() bool {
	return exists(config.AnchorFile)
}
