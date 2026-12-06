//go:build windows

package sysconf

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"claude-tunnel/internal/appcfg"
	"claude-tunnel/internal/claudecfg"
	"claude-tunnel/internal/config"
)

const (
	internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	runKeyPath          = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValueName        = "ClaudeTunnel"

	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39

	seeMaskNoCloseProcess = 0x00000040
	seeMaskNoAsync        = 0x00000100
)

var (
	wininet                = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOptionW = wininet.NewProc("InternetSetOptionW")
	shell32                = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteExW    = shell32.NewProc("ShellExecuteExW")
)

type shellExecuteInfo struct {
	cbSize       uint32
	fMask        uint32
	hwnd         windows.Handle
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     windows.Handle
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    windows.Handle
	dwHotKey     uint32
	hMonitor     windows.Handle
	hProcess     windows.Handle
}

// RealPaths returns the paths of the current user on Windows. It fails
// under go test.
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
		StateDir:            stateDir,
		BackupDir:      filepath.Join(stateDir, "backup"),
		Installed:      filepath.Join(stateDir, "installed.json"),
		Exe:            exe,
		ServerStateDir: config.ServerStateDir(home),
	}, nil
}

func (p Paths) check() error {
	for name, v := range map[string]string{
		"Settings": p.Settings, "StateDir": p.StateDir, "BackupDir": p.BackupDir,
		"Installed": p.Installed, "Exe": p.Exe, "ServerStateDir": p.ServerStateDir,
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

type winProxyBackup struct {
	HadAutoConfig bool   `json:"had_auto_config"`
	AutoConfigURL string `json:"auto_config_url,omitempty"`
}

func readWinProxy() (winProxyBackup, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return winProxyBackup{}, nil
	}
	if err != nil {
		return winProxyBackup{}, err
	}
	defer k.Close()

	val, _, err := k.GetStringValue("AutoConfigURL")
	if errors.Is(err, registry.ErrNotExist) {
		return winProxyBackup{}, nil
	}
	if err != nil {
		return winProxyBackup{}, err
	}
	return winProxyBackup{HadAutoConfig: true, AutoConfigURL: val}, nil
}

func loadWinProxyBackup(p Paths) (winProxyBackup, bool, error) {
	data, err := os.ReadFile(filepath.Join(p.BackupDir, proxiesName))
	if errors.Is(err, fs.ErrNotExist) {
		return winProxyBackup{}, false, nil
	}
	if err != nil {
		return winProxyBackup{}, false, err
	}
	var b winProxyBackup
	if err := json.Unmarshal(data, &b); err != nil {
		return winProxyBackup{}, false, fmt.Errorf("sysconf: %s: %w", proxiesName, err)
	}
	return b, true, nil
}

func writeWinAutoConfig(pacURL string, enable bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	if enable {
		if err := k.SetStringValue("AutoConfigURL", pacURL); err != nil {
			return err
		}
	} else {
		if err := k.DeleteValue("AutoConfigURL"); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return err
		}
	}
	refreshWinINet()
	return nil
}

func refreshWinINet() {
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}

func setWindowsRunKey(exe string, enable bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	if enable {
		return k.SetStringValue(runValueName, formatWindowsRunValue(exe))
	}
	if err := k.DeleteValue(runValueName); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func runElevatedCmd(commandLine string) error {
	verbPtr, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	filePtr, err := windows.UTF16PtrFromString("cmd.exe")
	if err != nil {
		return err
	}
	paramPtr, err := windows.UTF16PtrFromString("/d " + commandLine)
	if err != nil {
		return err
	}
	sei := shellExecuteInfo{
		cbSize:       uint32(unsafe.Sizeof(shellExecuteInfo{})),
		fMask:        seeMaskNoCloseProcess | seeMaskNoAsync,
		lpVerb:       verbPtr,
		lpFile:       filePtr,
		lpParameters: paramPtr,
		nShow:        windows.SW_HIDE,
	}
	ret, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	if ret == 0 {
		return fmt.Errorf("sysconf: ShellExecuteExW: %w", callErr)
	}
	if sei.hProcess != 0 {
		defer windows.CloseHandle(sei.hProcess)
		event, err := windows.WaitForSingleObject(sei.hProcess, 60_000)
		if err != nil {
			return fmt.Errorf("sysconf: WaitForSingleObject: %w", err)
		}
		if event == uint32(windows.WAIT_TIMEOUT) {
			return errors.New("sysconf: elevated firewall command timed out")
		}
		if event != windows.WAIT_OBJECT_0 {
			return fmt.Errorf("sysconf: elevated firewall command wait event %d", event)
		}
		var code uint32
		if err := windows.GetExitCodeProcess(sei.hProcess, &code); err == nil && code != 0 {
			return fmt.Errorf("sysconf: elevated firewall command exited with %d", code)
		}
	}
	return nil
}

// FirewallRulesExist reports whether both Windows Defender Firewall block rules
// exist. Works without administrator privileges.
func FirewallRulesExist() bool {
	for _, name := range []string{fwRuleV4, fwRuleV6} {
		cmd := exec.Command("netsh", "advfirewall", "firewall", "show", "rule", "name="+name)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if err := cmd.Run(); err != nil {
			return false
		}
	}
	return true
}

// SyncAutostart updates HKCU\...\Run\ClaudeTunnel to point at p.Exe without
// UAC elevation when the client is already installed.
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
	want := formatWindowsRunValue(p.Exe)
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.QUERY_VALUE)
	if err == nil {
		cur, _, getErr := k.GetStringValue(runValueName)
		_ = k.Close()
		if getErr == nil && cur == want {
			return nil
		}
	}
	return setWindowsRunKey(p.Exe, true)
}

func apply(r Runner, p Paths, force bool) error {
	_ = r
	if err := p.check(); err != nil {
		return err
	}
	if exists(p.ServerStateDir) {
		return ErrServerMachine
	}
	if !force && IsInstalled(p) {
		return nil
	}

	proxiesPath := filepath.Join(p.BackupDir, proxiesName)
	if !exists(proxiesPath) {
		cur, err := readWinProxy()
		if err != nil {
			return err
		}
		if cur.AutoConfigURL == config.PACURL {
			cur = winProxyBackup{}
		}
		data, err := json.MarshalIndent(cur, "", "  ")
		if err != nil {
			return err
		}
		if err := writeFile(proxiesPath, append(data, '\n'), 0o600); err != nil {
			return err
		}
	}
	if err := writeWinAutoConfig(config.PACURL, true); err != nil {
		return err
	}
	if err := claudecfg.Apply(p.Settings, config.ClientProxyURL, p.BackupDir); err != nil {
		return err
	}
	if err := setWindowsRunKey(p.Exe, true); err != nil {
		return err
	}
	if err := runElevatedCmd(windowsInstallFirewallCmd()); err != nil {
		return err
	}
	data, err := json.MarshalIndent(installed{
		Version:  1,
		Services: []string{"Windows Internet Settings"},
	}, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(p.Installed, append(data, '\n'), 0o600)
}

// Apply makes the Windows client system changes: back up and set WinINet PAC
// AutoConfigURL, set Claude Code's HTTPS_PROXY, register HKCU Run autostart,
// install the Windows Defender Firewall outbound block rules (one UAC prompt),
// and write installed.json.
func Apply(r Runner, p Paths) error {
	return apply(r, p, false)
}

// Reapply reinstalls the Windows Defender Firewall block rules, PAC,
// Claude Code HTTPS_PROXY, and HKCU Run autostart without overwriting
// existing backup/proxies.json.
func Reapply(r Runner, p Paths) error {
	return apply(r, p, true)
}

// Undo reverses Apply on Windows: removes the Windows Defender Firewall rules
// (if installed or rules exist), restores AutoConfigURL, restores Claude Code /
// Codex / Gemini configs, removes HKCU Run autostart, and deletes installed.json
// and proxy backup.
func Undo(r Runner, p Paths) error {
	_ = r
	if err := p.check(); err != nil {
		return err
	}
	if exists(p.ServerStateDir) {
		return ErrServerMachine
	}

	proxiesPath := filepath.Join(p.BackupDir, proxiesName)
	if exists(p.Installed) || exists(proxiesPath) || FirewallRulesExist() {
		if err := runElevatedCmd(windowsUninstallFirewallCmd()); err != nil {
			return err
		}
	}
	bak, hasBak, err := loadWinProxyBackup(p)
	if err != nil {
		return err
	}
	if hasBak {
		if err := writeWinAutoConfig(bak.AutoConfigURL, bak.HadAutoConfig && bak.AutoConfigURL != ""); err != nil {
			return err
		}
	} else {
		// Still clear our PAC URL if it points to localhost even without backup.
		if cur, err := readWinProxy(); err == nil && cur.AutoConfigURL == config.PACURL {
			_ = writeWinAutoConfig("", false)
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
	_ = setWindowsRunKey(p.Exe, false)
	for _, f := range []string{p.Installed, proxiesPath} {
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
