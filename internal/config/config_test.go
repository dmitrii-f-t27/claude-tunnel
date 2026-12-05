package config

import (
	"strconv"
	"strings"
	"testing"

	"claude-tunnel/internal/rules"
)

// TestRulesAgree checks that the fixed strings agree with the numbers and
// the domain list decided in t27.
func TestRulesAgree(t *testing.T) {
	if got := strings.Join(ClaudeDomains(), ","); got != "claude.ai,claude.com,anthropic.com,orca.dev,onorca.dev" {
		t.Errorf("ClaudeDomains() = %s", got)
	}
	if ServerListenAddr != ":"+strconv.Itoa(rules.ServerListenPort) || ServerListenAddr != ":8443" {
		t.Errorf("ServerListenAddr %q, t27 port %d", ServerListenAddr, rules.ServerListenPort)
	}
	if !strings.HasSuffix(ClientProxyAddr, ":"+strconv.Itoa(rules.ClientProxyPort)) {
		t.Errorf("ClientProxyAddr %q, t27 port %d", ClientProxyAddr, rules.ClientProxyPort)
	}
	if !strings.HasSuffix(ClientPACAddr, ":"+strconv.Itoa(rules.ClientPACPort)) {
		t.Errorf("ClientPACAddr %q, t27 port %d", ClientPACAddr, rules.ClientPACPort)
	}
	if !strings.HasSuffix(DefaultServerAddr, ":8443") || !strings.HasSuffix(DefaultServerAddr, ServerListenAddr) {
		t.Errorf("DefaultServerAddr %q", DefaultServerAddr)
	}
}
