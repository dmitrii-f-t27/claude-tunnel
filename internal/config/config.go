// Package config holds the fixed constants of Claude Tunnel.
package config

import (
	"os"
	"path/filepath"
	"runtime"

	"claude-tunnel/internal/rules"
)

const (
	// ServerListenAddr is the tailnet listener of the server proxy.
	ServerListenAddr = ":8443"

	// ClientProxyAddr is the local raw TCP forwarder on the client.
	ClientProxyAddr = "127.0.0.1:17890"
	// ClientProxyURL is the HTTPS_PROXY value written for Claude Code.
	ClientProxyURL = "http://" + ClientProxyAddr

	// ClientPACAddr is the local PAC server on the client.
	ClientPACAddr = "127.0.0.1:17891"
	// PACPath is the HTTP path of the PAC file.
	PACPath = "/proxy.pac"
	// PACURL is the auto-proxy URL set on the network services.
	PACURL = "http://" + ClientPACAddr + PACPath

	// ServerHostname and ClientHostname are the tsnet node names.
	ServerHostname = "claude-tunnel-server"
	ClientHostname = "claude-tunnel-client"

	// DefaultServerAddr is the tailnet address the client dials.
	DefaultServerAddr = ServerHostname + ":8443"

	// PFAnchor is the pf anchor that holds the static block rules.
	PFAnchor = "com.apple/claude-tunnel"

	// BlockedV4 and BlockedV6 are the Anthropic ranges blocked by pf.
	BlockedV4 = "160.79.104.0/23"
	BlockedV6 = "2607:6bc0::/48"

	// DaemonLabel is the LaunchDaemon that loads the pf anchor at boot.
	DaemonLabel = "local.claude-tunnel.pf"
	// ClientAgentLabel and ServerAgentLabel are the login LaunchAgents.
	ClientAgentLabel = "local.claude-tunnel.client"
	ServerAgentLabel = "local.claude-tunnel.server"

	// ServerExeName selects server mode when the executable has this name.
	ServerExeName = "claude-tunnel-server"

	// SystemDir holds the root-owned pf anchor file.
	SystemDir = "/Library/Application Support/ClaudeTunnel"
	// AnchorFile is the pf anchor file loaded by the LaunchDaemon.
	AnchorFile = SystemDir + "/pf.anchor"
	// DaemonPlistFile is the LaunchDaemon plist.
	DaemonPlistFile = "/Library/LaunchDaemons/" + DaemonLabel + ".plist"

	// NoSystemEnv disables every system change in client mode when set.
	NoSystemEnv = "CLAUDE_TUNNEL_NO_SYSTEM"
)

// ClaudeDomains returns the domains sent through the tunnel by the PAC file.
// Each domain also covers its subdomains. The list is specs/pac_rules.t27.
func ClaudeDomains() []string {
	return rules.PACDomains()
}

// ClientStateDir is the client tsnet state directory under home.
func ClientStateDir(home string) string {
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "ClaudeTunnel")
		}
		return filepath.Join(home, "AppData", "Roaming", "ClaudeTunnel")
	}
	return filepath.Join(home, "Library", "Application Support", "ClaudeTunnel")
}

// ServerStateDir is the server tsnet state directory under home.
func ServerStateDir(home string) string {
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "ClaudeTunnelServer")
		}
		return filepath.Join(home, "AppData", "Roaming", "ClaudeTunnelServer")
	}
	return filepath.Join(home, "Library", "Application Support", "ClaudeTunnelServer")
}

// LogDir is the log directory under home.
func LogDir(home string) string {
	if runtime.GOOS == "windows" {
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			return filepath.Join(local, "ClaudeTunnel", "Logs")
		}
		return filepath.Join(home, "AppData", "Local", "ClaudeTunnel", "Logs")
	}
	return filepath.Join(home, "Library", "Logs", "ClaudeTunnel")
}

// AgentPlistPath is the LaunchAgent plist path for label under home.
func AgentPlistPath(home, label string) string {
	return filepath.Join(home, "Library", "LaunchAgents", label+".plist")
}

// ClaudeSettingsPath is the Claude Code user settings file under home.
func ClaudeSettingsPath(home string) string {
	return filepath.Join(home, ".claude", "settings.json")
}

// CodexConfigPath is the Codex CLI configuration file under home.
func CodexConfigPath(home string) string {
	return filepath.Join(home, ".codex", "config.toml")
}

// GeminiEnvPath is the Gemini CLI environment file under home.
func GeminiEnvPath(home string) string {
	return filepath.Join(home, ".gemini", ".env")
}

// AntigravitySettingsPath is the Antigravity desktop settings file under home.
func AntigravitySettingsPath(home string) string {
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "Antigravity", "User", "settings.json")
		}
		return filepath.Join(home, "AppData", "Roaming", "Antigravity", "User", "settings.json")
	}
	return filepath.Join(home, "Library", "Application Support", "Antigravity", "User", "settings.json")
}

// ZshEnvPath is the user's zsh environment file under home on Unix/macOS,
// or empty on Windows.
func ZshEnvPath(home string) string {
	if runtime.GOOS == "windows" {
		return ""
	}
	return filepath.Join(home, ".zshenv")
}
