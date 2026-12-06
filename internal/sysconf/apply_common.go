package sysconf

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

	fwRuleV4 = "Claude Tunnel Block Direct IPv4"
	fwRuleV6 = "Claude Tunnel Block Direct IPv6"
)

// Runner runs one command and returns its combined output.
type Runner interface {
	Run(name string, args ...string) ([]byte, error)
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
	Settings            string // ~/.claude/settings.json
	CodexConfig         string // ~/.codex/config.toml (optional)
	GeminiEnv           string // ~/.gemini/.env (optional)
	AntigravitySettings string // Antigravity User/settings.json (optional)
	ZshEnv              string // ~/.zshenv (macOS, optional)
	StateDir            string // client state dir; also holds the root scripts while they run
	BackupDir      string // StateDir/backup
	Installed      string // StateDir/installed.json
	AgentPlist     string // ~/Library/LaunchAgents/<client label>.plist (macOS)
	Exe            string // client executable run by autostart
	ServerStateDir string // its existence marks the server machine
	AnchorFile     string // /Library/Application Support/ClaudeTunnel/pf.anchor (macOS)
	DaemonPlist    string // /Library/LaunchDaemons/<daemon label>.plist (macOS)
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

type installed struct {
	Version  int      `json:"version"`
	Services []string `json:"services"`
}

// adminCommand is the AppleScript that runs script as root after one
// administrator prompt.
func adminCommand(script string) string {
	return `do shell script "/bin/sh " & quoted form of ` + appleScriptString(script) + ` with administrator privileges`
}

// formatWindowsRunValue quotes exe for HKCU\...\Run without Go %q backslash escaping.
func formatWindowsRunValue(exe string) string {
	return `"` + strings.ReplaceAll(exe, `"`, "") + `"`
}

func windowsInstallFirewallCmd() string {
	return fmt.Sprintf(
		`/c netsh advfirewall firewall delete rule name="%s" >nul 2>&1 & `+
			`netsh advfirewall firewall delete rule name="%s" >nul 2>&1 & `+
			`netsh advfirewall firewall add rule name="%s" dir=out action=block remoteip=%s profile=any enable=yes && `+
			`netsh advfirewall firewall add rule name="%s" dir=out action=block remoteip=%s profile=any enable=yes`,
		fwRuleV4, fwRuleV6,
		fwRuleV4, config.BlockedV4,
		fwRuleV6, config.BlockedV6,
	)
}

func windowsUninstallFirewallCmd() string {
	return fmt.Sprintf(
		`/c netsh advfirewall firewall delete rule name="%s" >nul 2>&1 & `+
			`netsh advfirewall firewall delete rule name="%s" >nul 2>&1 & `+
			`exit /b 0`,
		fwRuleV4, fwRuleV6,
	)
}
