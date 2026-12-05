// Package sysconf holds the client's system changes: the pf anchor and its
// LaunchDaemon, the auto-proxy (PAC) URL of each network service, the
// Claude Code proxy setting and the login LaunchAgent.
//
// The builders in this file are pure text. Commands run only through a
// Runner; tests use a fake one.
package sysconf

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"strings"

	"claude-tunnel/internal/config"
)

const (
	networksetupBin = "/usr/sbin/networksetup"
	osascriptBin    = "/usr/bin/osascript"
)

// AutoProxy is the auto-proxy state of one network service.
type AutoProxy struct {
	URL     string `json:"url"` // "" when networksetup prints (null)
	Enabled bool   `json:"enabled"`
}

// ServiceProxy is the saved auto-proxy state of a named service.
type ServiceProxy struct {
	Service string `json:"service"`
	AutoProxy
}

// shQuote quotes s for /bin/sh as one single-quoted word.
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func shLine(words ...string) string {
	q := make([]string, len(words))
	for i, w := range words {
		q[i] = shQuote(w)
	}
	return strings.Join(q, " ")
}

// appleScriptString quotes s as an AppleScript string literal.
func appleScriptString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// PFAnchor returns the pf rules that block the Anthropic ranges.
func PFAnchor() string {
	return "block return out quick inet from any to " + config.BlockedV4 + "\n" +
		"block return out quick inet6 from any to " + config.BlockedV6 + "\n"
}

const plistHead = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
`

const plistTail = `	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
`

func plist(label string, args []string, extra string) string {
	var b strings.Builder
	b.WriteString(plistHead)
	fmt.Fprintf(&b, "\t<key>Label</key>\n\t<string>%s</string>\n", xmlText(label))
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, a := range args {
		fmt.Fprintf(&b, "\t\t<string>%s</string>\n", xmlText(a))
	}
	b.WriteString("\t</array>\n")
	b.WriteString(extra)
	b.WriteString(plistTail)
	return b.String()
}

// DaemonPlist returns the LaunchDaemon plist that enables pf and loads the
// anchor file at boot.
func DaemonPlist(anchorPath string) string {
	cmd := "/sbin/pfctl -E; /sbin/pfctl -a " + config.PFAnchor + " -f " + shQuote(anchorPath)
	return plist(config.DaemonLabel, []string{"/bin/sh", "-c", cmd}, "")
}

const agentSessionKeys = "\t<key>LimitLoadToSessionType</key>\n\t<string>Aqua</string>\n" +
	"\t<key>ProcessType</key>\n\t<string>Interactive</string>\n"

// AgentPlist returns a login LaunchAgent plist that runs exePath with args.
func AgentPlist(label, exePath string, args []string) string {
	return plist(label, append([]string{exePath}, args...), agentSessionKeys)
}

// KeepAliveAgentPlist returns a login LaunchAgent plist that runs exePath
// directly (no shell) and keeps it running while exePath exists: launchd
// restarts it after any exit.
func KeepAliveAgentPlist(label, exePath string) string {
	extra := "\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>PathState</key>\n\t\t<dict>\n" +
		fmt.Sprintf("\t\t\t<key>%s</key>\n\t\t\t<true/>\n", xmlText(exePath)) +
		"\t\t</dict>\n\t</dict>\n" + agentSessionKeys
	return plist(label, []string{exePath}, extra)
}

// ParseServices returns the enabled services from
// "networksetup -listallnetworkservices". It skips the header line and
// the disabled services, which start with "*".
func ParseServices(out string) []string {
	var svcs []string
	for i, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if i == 0 && strings.Contains(line, "asterisk") {
			continue
		}
		if strings.HasPrefix(line, "*") {
			continue
		}
		svcs = append(svcs, line)
	}
	return svcs
}

// ParseAutoProxy parses "networksetup -getautoproxyurl <svc>":
//
//	URL: (null)
//	Enabled: No
func ParseAutoProxy(out string) (AutoProxy, error) {
	var ap AutoProxy
	var haveURL, haveEnabled bool
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "URL:"); ok {
			v = strings.TrimSpace(v)
			if v == "(null)" {
				v = ""
			}
			ap.URL = v
			haveURL = true
		} else if v, ok := strings.CutPrefix(line, "Enabled:"); ok {
			ap.Enabled = strings.EqualFold(strings.TrimSpace(v), "Yes")
			haveEnabled = true
		}
	}
	if !haveURL || !haveEnabled {
		return AutoProxy{}, fmt.Errorf("sysconf: cannot parse auto-proxy output %q", out)
	}
	return ap, nil
}

// SetPACArgs returns the networksetup arguments that set and enable url.
func SetPACArgs(svc, url string) []string {
	return []string{"-setautoproxyurl", svc, url}
}

// RestorePACArgs returns the networksetup argument lists that put back
// prev. With a previous URL it sets the URL and then its state; without one
// it turns auto-proxy off.
func RestorePACArgs(svc string, prev AutoProxy) [][]string {
	if prev.URL == "" {
		return [][]string{{"-setautoproxystate", svc, "off"}}
	}
	state := "off"
	if prev.Enabled {
		state = "on"
	}
	return [][]string{
		{"-setautoproxyurl", svc, prev.URL},
		{"-setautoproxystate", svc, state},
	}
}

// InstallScript returns the root /bin/sh script that installs the pf anchor
// and its LaunchDaemon and sets the PAC URL on each service.
func InstallScript(services []string, p Paths) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n# Claude Tunnel: install (runs once as root)\nset -e\n")
	fmt.Fprintf(&b, "/bin/mkdir -p %s\n", shQuote(filepath.Dir(p.AnchorFile)))
	fmt.Fprintf(&b, "/usr/bin/printf '%%s' %s > %s\n", shQuote(PFAnchor()), shQuote(p.AnchorFile))
	fmt.Fprintf(&b, "/usr/sbin/chown root:wheel %s\n", shQuote(p.AnchorFile))
	fmt.Fprintf(&b, "/bin/chmod 644 %s\n", shQuote(p.AnchorFile))
	fmt.Fprintf(&b, "/usr/bin/printf '%%s' %s > %s\n", shQuote(DaemonPlist(p.AnchorFile)), shQuote(p.DaemonPlist))
	fmt.Fprintf(&b, "/usr/sbin/chown root:wheel %s\n", shQuote(p.DaemonPlist))
	fmt.Fprintf(&b, "/bin/chmod 644 %s\n", shQuote(p.DaemonPlist))
	fmt.Fprintf(&b, "/bin/launchctl bootout %s 2>/dev/null || true\n", shQuote("system/"+config.DaemonLabel))
	fmt.Fprintf(&b, "/bin/launchctl bootstrap system %s\n", shQuote(p.DaemonPlist))
	for _, svc := range services {
		fmt.Fprintf(&b, "%s %s\n", networksetupBin, shLine(SetPACArgs(svc, config.PACURL)...))
	}
	return b.String()
}

// UninstallScript returns the root /bin/sh script that removes the
// LaunchDaemon and the anchor rules and puts back each saved PAC state.
// It does not disable pf.
func UninstallScript(backup []ServiceProxy, p Paths) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n# Claude Tunnel: uninstall (runs once as root)\nset -e\n")
	fmt.Fprintf(&b, "/bin/launchctl bootout %s 2>/dev/null || true\n", shQuote("system/"+config.DaemonLabel))
	fmt.Fprintf(&b, "/sbin/pfctl -a %s -F all\n", shQuote(config.PFAnchor))
	fmt.Fprintf(&b, "/bin/rm -f %s %s\n", shQuote(p.DaemonPlist), shQuote(p.AnchorFile))
	fmt.Fprintf(&b, "/bin/rmdir %s 2>/dev/null || true\n", shQuote(filepath.Dir(p.AnchorFile)))
	for _, sp := range backup {
		for _, args := range RestorePACArgs(sp.Service, sp.AutoProxy) {
			fmt.Fprintf(&b, "%s %s\n", networksetupBin, shLine(args...))
		}
	}
	return b.String()
}
