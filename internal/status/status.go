// Package status runs the client checks shown in the menu. Every network
// check uses an injected HTTP client or dial function.
package status

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"claude-tunnel/internal/claudecfg"
	"claude-tunnel/internal/rules"
	"claude-tunnel/internal/sysconf"
)

const (
	// TunnelURL is fetched through the tunnel; any HTTP response passes.
	TunnelURL = "https://api.anthropic.com/"
	// ExitIPURL reports the exit IP and country.
	ExitIPURL = "https://ipinfo.io/json"
	// DirectAddr is an Anthropic IPv4 address that pf must block.
	DirectAddr = "160.79.104.10:443"
	// DirectAddrV6 is an Anthropic IPv6 address that pf must block.
	DirectAddrV6 = "[2607:6bc0::10]:443"
	// DirectTimeout bounds the direct dial.
	DirectTimeout = 3 * time.Second
	// InternetTimeout bounds the parallel public-internet reachability check.
	InternetTimeout = 2500 * time.Millisecond
)

// InternetProbeAddrs are public TLS endpoints probed in parallel when the
// tunnel is down and direct Anthropic dials fail, to tell "no internet" apart
// from "tunnel issue".
var InternetProbeAddrs = []string{"1.1.1.1:443", "8.8.8.8:443", "[2606:4700:4700::1111]:443"}

// DialFunc dials a network address.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// NewClient returns an HTTP client whose every request goes through the
// HTTP proxy at proxyAddr (the local forwarder).
func NewClient(proxyAddr string) *http.Client {
	return &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			Proxy:               http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddr}),
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 15 * time.Second,
		},
	}
}

func get(ctx context.Context, c *http.Client, u string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

// Tunnel reports whether u answers with any HTTP response through c.
func Tunnel(ctx context.Context, c *http.Client, u string) error {
	resp, err := get(ctx, c, u)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.Body.Close()
}

// ExitIP returns the exit IP and country reported by u through c.
func ExitIP(ctx context.Context, c *http.Client, u string) (ip, country string, err error) {
	resp, err := get(ctx, c, u)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("status: %s: HTTP %d", u, resp.StatusCode)
	}
	var v struct {
		IP      string `json:"ip"`
		Country string `json:"country"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&v); err != nil {
		return "", "", err
	}
	if v.IP == "" {
		return "", "", fmt.Errorf("status: %s: no ip", u)
	}
	return v.IP, v.Country, nil
}

// DirectBlocked reports whether a direct TCP dial to addr fails within
// DirectTimeout.
func DirectBlocked(ctx context.Context, dial DialFunc, addr string) bool {
	ctx, cancel := context.WithTimeout(ctx, DirectTimeout)
	defer cancel()
	c, err := dial(ctx, "tcp", addr)
	if err != nil {
		return true
	}
	c.Close()
	return false
}

// InternetReachable probes addrs in parallel and returns true as soon as any
// TCP dial succeeds (cancelling the remaining probes), or false if addrs is
// empty or every dial fails within InternetTimeout.
func InternetReachable(ctx context.Context, dial DialFunc, addrs []string) bool {
	if len(addrs) == 0 {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, InternetTimeout)
	defer cancel()

	res := make(chan bool, len(addrs))
	for _, addr := range addrs {
		go func(target string) {
			c, err := dial(probeCtx, "tcp", target)
			if err != nil {
				res <- false
				return
			}
			_ = c.Close()
			res <- true
		}(addr)
	}
	for range addrs {
		if <-res {
			cancel()
			return true
		}
	}
	return false
}

// ClaudeCodeConfigured reports whether settings.json at path sends Claude
// Code through proxyURL.
func ClaudeCodeConfigured(path, proxyURL string) bool {
	return claudecfg.Configured(path, proxyURL)
}

// PAC states of one network service.
const (
	PACOurs  = "ours"  // our PAC URL, turned on
	PACOther = "other" // another URL, turned on (the URL is not kept)
	PACNone  = "none"  // no URL, or turned off
)

// ServicePAC is the auto-proxy state of one enabled network service.
type ServicePAC struct {
	Service string
	State   string // PACOurs, PACOther or PACNone
}

// AllOurs reports whether there is at least one service and every one
// uses our PAC URL (specs/client_rules.t27).
func AllOurs(states []ServicePAC) bool {
	ours := 0
	for _, s := range states {
		if s.State == PACOurs {
			ours++
		}
	}
	return rules.ClientAllOurs(len(states), ours)
}

// PACConfigured reports whether every enabled network service has the
// auto-proxy URL pacURL turned on. It only reads settings.
func PACConfigured(r sysconf.Runner, pacURL string) bool {
	states, err := PACStates(r, pacURL)
	return err == nil && AllOurs(states)
}
