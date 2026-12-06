// Package tsn is a thin wrapper around tailscale.com/tsnet. It is the only
// package that imports tsnet.
//
// Nodes join only by their interactive login URL: Open removes any auth key
// from the environment.
package tsn

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"tailscale.com/tsnet"
)

// Node is one tsnet node.
type Node struct {
	srv *tsnet.Server

	mu      sync.Mutex
	started bool
	closed  bool
}

// ErrClosed is returned by calls on a closed node.
var ErrClosed = errors.New("tsn: node closed")

// Open prepares a node with its state in dir. logf receives the
// user-facing tsnet messages, including the login URL. Open does not
// connect; call Start.
func Open(hostname, dir string, logf func(format string, args ...any)) *Node {
	// The owner forbids auth keys; tsnet reads both names.
	os.Unsetenv("TS_AUTHKEY")
	os.Unsetenv("TS_AUTH_KEY")
	// Clear proxy env vars so tsnet connects to Tailscale control/DERP directly without looping through our own local proxy.
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		os.Unsetenv(k)
	}
	return &Node{srv: &tsnet.Server{
		Hostname: hostname,
		Dir:      dir,
		UserLogf: logf,
	}}
}

// Start connects the node to the tailnet without waiting for Running.
// Status, Dial and Listen call it too; it is safe to call more than once.
func (n *Node) Start() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return ErrClosed
	}
	if err := n.srv.Start(); err != nil {
		return err
	}
	n.started = true
	return nil
}

// Status returns the backend state ("NeedsLogin", "Starting", "Running",
// ...), the login URL when there is one, and the node's tailnet addresses.
func (n *Node) Status(ctx context.Context) (state, authURL string, ips []netip.Addr, err error) {
	if err := n.Start(); err != nil {
		return "", "", nil, err
	}
	lc, err := n.srv.LocalClient()
	if err != nil {
		return "", "", nil, err
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return "", "", nil, err
	}
	return st.BackendState, st.AuthURL, st.TailscaleIPs, nil
}

// PeerInfo is what the client reports about one tailnet peer.
type PeerInfo struct {
	HostName            string
	DNSName             string
	OS                  string
	UserName            string
	UserLogin           string
	IPs                 []netip.Addr
	Addrs               []string
	Online              bool
	Active              bool
	LastSeen            time.Time
	LastHandshake       time.Time
	CurAddr             string // empty when the path is relayed
	Relay               string // DERP region
	LocationCountryCode string
	LocationCountry     string
	LocationCity        string
}

// Peers returns the node's tailnet peers.
func (n *Node) Peers(ctx context.Context) ([]PeerInfo, error) {
	if err := n.Start(); err != nil {
		return nil, err
	}
	lc, err := n.srv.LocalClient()
	if err != nil {
		return nil, err
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return nil, err
	}
	var peers []PeerInfo
	for _, p := range st.Peer {
		if p == nil {
			continue
		}
		pi := PeerInfo{
			HostName:      p.HostName,
			DNSName:       p.DNSName,
			OS:            p.OS,
			IPs:           append([]netip.Addr(nil), p.TailscaleIPs...),
			Addrs:         append([]string(nil), p.Addrs...),
			Online:        p.Online,
			Active:        p.Active,
			LastSeen:      p.LastSeen,
			LastHandshake: p.LastHandshake,
			CurAddr:       p.CurAddr,
			Relay:         p.Relay,
		}
		if st.User != nil {
			if u, ok := st.User[p.UserID]; ok {
				pi.UserName = u.DisplayName
				pi.UserLogin = u.LoginName
			}
		}
		if p.Location != nil {
			pi.LocationCountryCode = p.Location.CountryCode
			pi.LocationCountry = p.Location.Country
			pi.LocationCity = p.Location.City
		}
		peers = append(peers, pi)
	}
	return peers, nil
}

// Dial connects to addr on the tailnet. It waits for Running, bounded by
// ctx.
func (n *Node) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := n.Start(); err != nil {
		return nil, err
	}
	return n.srv.Dial(ctx, network, addr)
}

// Listen listens on the tailnet only.
func (n *Node) Listen(network, addr string) (net.Listener, error) {
	if err := n.Start(); err != nil {
		return nil, err
	}
	return n.srv.Listen(network, addr)
}

// Close stops the node. It does nothing if Start was never called.
func (n *Node) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.started || n.closed {
		return nil
	}
	n.closed = true
	return n.srv.Close()
}
