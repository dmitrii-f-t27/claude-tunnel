// Package proxy is the server-side HTTP CONNECT proxy.
//
// It accepts only CONNECT to port 443 of public addresses. It dials the
// checked IP address, never the name, so a peer cannot use it to reach the
// LAN behind the server. The verdicts and the address rule are decided in
// t27 (specs/proxy_rules.t27, through internal/rules).
package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"claude-tunnel/internal/rules"
)

// DialTimeout bounds the upstream dial, including name resolution.
const DialTimeout = 15 * time.Second

// headerTimeout bounds the read of the CONNECT request header only.
// The tunnel itself has no idle timeout, because Claude streams.
const headerTimeout = 30 * time.Second

// DefaultAllowAddr reports whether a resolved address may be dialed.
// It refuses loopback, private (including ULA), link-local, CGNAT,
// "this network", unspecified and multicast addresses; an IPv4-mapped
// IPv6 address follows the IPv4 rule. The rule is specs/proxy_rules.t27.
func DefaultAllowAddr(a netip.Addr) bool {
	return rules.AddrAllowed(a)
}

const (
	maxTrackedPeers = 64
	maxTrackedHosts = 32
)

// PeerStats is the proxy telemetry for one client IP.
type PeerStats struct {
	IP          string
	ActiveConns int
	TotalConns  uint64
	BytesUp     int64
	BytesDown   int64
	LastSeen    time.Time
	LastTarget  string
}

// HostStats is the proxy telemetry for one target host.
type HostStats struct {
	Host        string
	ActiveConns int
	TotalConns  uint64
	LastSeen    time.Time
}

// Stats is a point-in-time snapshot of the proxy's tunnel activity.
type Stats struct {
	ActiveConns  int
	TotalConns   uint64
	BytesUp      int64
	BytesDown    int64
	LastActivity time.Time
	Peers        []PeerStats
	Hosts        []HostStats
}

type peerEntry struct {
	ip           string
	activeConns  int
	totalConns   uint64
	bytesUp      atomic.Int64
	bytesDown    atomic.Int64
	lastSeenNano atomic.Int64
	lastTarget   string
}

type hostEntry struct {
	host         string
	activeConns  int
	totalConns   uint64
	lastSeenNano atomic.Int64
}

// Server is an HTTP CONNECT proxy.
type Server struct {
	// Dial dials the upstream address "ip:443". Nil means net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// AllowAddr filters resolved addresses. Nil means DefaultAllowAddr.
	AllowAddr func(netip.Addr) bool
	// Logf, if set, receives one line per request: peer address, target
	// and result. Payload is never logged.
	Logf func(format string, args ...any)
	// OnChange, if set, is called when a tunnel opens or closes. It is
	// never called while holding the server's internal mutex.
	OnChange func()
	// Now returns the current time for telemetry timestamps. Nil means time.Now.
	Now func() time.Time

	mu               sync.Mutex
	off              bool                  // the zero Server is enabled
	conns            map[net.Conn]struct{} // open client connections
	activeConns      int
	totalConns       uint64
	peers            map[string]*peerEntry
	hosts            map[string]*hostEntry
	bytesUp          atomic.Int64
	bytesDown        atomic.Int64
	lastActivityNano atomic.Int64
}

// SetEnabled turns serving on or off. Off closes every open client
// connection and closes new ones at once; the listener stays open.
func (s *Server) SetEnabled(on bool) {
	s.mu.Lock()
	s.off = !on
	var open []net.Conn
	if !on {
		for c := range s.conns {
			open = append(open, c)
		}
	}
	s.mu.Unlock()
	for _, c := range open {
		c.Close()
	}
}

// Enabled reports whether the server serves.
func (s *Server) Enabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.off
}

// track registers an accepted connection; false when the server is off.
func (s *Server) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.off {
		return false
	}
	if s.conns == nil {
		s.conns = map[net.Conn]struct{}{}
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) notifyChange() {
	if s.OnChange != nil {
		s.OnChange()
	}
}

func normalizePeer(peer string) string {
	if a, err := netip.ParseAddr(peer); err == nil {
		return a.Unmap().String()
	}
	return peer
}

func normalizeHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func storeMaxNano(dst *atomic.Int64, ns int64) {
	for {
		cur := dst.Load()
		if ns <= cur {
			return
		}
		if dst.CompareAndSwap(cur, ns) {
			return
		}
	}
}

func (s *Server) beginTunnel(peer, host string) (*peerEntry, *hostEntry) {
	peerIP := normalizePeer(peer)
	targetHost := normalizeHost(host)
	nowNs := s.now().UnixNano()

	s.mu.Lock()
	s.activeConns++
	s.totalConns++
	storeMaxNano(&s.lastActivityNano, nowNs)

	if s.peers == nil {
		s.peers = map[string]*peerEntry{}
	}
	pe := s.peers[peerIP]
	if pe == nil {
		if len(s.peers) >= maxTrackedPeers {
			var victim string
			var victimTs int64
			for k, v := range s.peers {
				if v.activeConns != 0 {
					continue
				}
				ts := v.lastSeenNano.Load()
				if victim == "" || ts < victimTs {
					victim, victimTs = k, ts
				}
			}
			if victim != "" {
				delete(s.peers, victim)
			}
		}
		if len(s.peers) < maxTrackedPeers {
			pe = &peerEntry{ip: peerIP}
			s.peers[peerIP] = pe
		}
	}
	if pe != nil {
		pe.activeConns++
		pe.totalConns++
		pe.lastTarget = targetHost
		storeMaxNano(&pe.lastSeenNano, nowNs)
	}

	var he *hostEntry
	if targetHost != "" {
		if s.hosts == nil {
			s.hosts = map[string]*hostEntry{}
		}
		he = s.hosts[targetHost]
		if he == nil {
			if len(s.hosts) >= maxTrackedHosts {
				var victim string
				var victimTs int64
				for k, v := range s.hosts {
					if v.activeConns != 0 {
						continue
					}
					ts := v.lastSeenNano.Load()
					if victim == "" || ts < victimTs {
						victim, victimTs = k, ts
					}
				}
				if victim != "" {
					delete(s.hosts, victim)
				}
			}
			if len(s.hosts) < maxTrackedHosts {
				he = &hostEntry{host: targetHost}
				s.hosts[targetHost] = he
			}
		}
		if he != nil {
			he.activeConns++
			he.totalConns++
			storeMaxNano(&he.lastSeenNano, nowNs)
		}
	}
	s.mu.Unlock()

	s.notifyChange()
	return pe, he
}

func (s *Server) endTunnel(pe *peerEntry, he *hostEntry) {
	nowNs := s.now().UnixNano()

	s.mu.Lock()
	if s.activeConns > 0 {
		s.activeConns--
	}
	storeMaxNano(&s.lastActivityNano, nowNs)
	if pe != nil {
		if pe.activeConns > 0 {
			pe.activeConns--
		}
		storeMaxNano(&pe.lastSeenNano, nowNs)
	}
	if he != nil {
		if he.activeConns > 0 {
			he.activeConns--
		}
		storeMaxNano(&he.lastSeenNano, nowNs)
	}
	s.mu.Unlock()

	s.notifyChange()
}

// Stats returns a snapshot of the proxy's tunnel activity.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	st := Stats{
		ActiveConns: s.activeConns,
		TotalConns:  s.totalConns,
		BytesUp:     s.bytesUp.Load(),
		BytesDown:   s.bytesDown.Load(),
	}
	if ns := s.lastActivityNano.Load(); ns > 0 {
		st.LastActivity = time.Unix(0, ns)
	}
	if len(s.peers) > 0 {
		st.Peers = make([]PeerStats, 0, len(s.peers))
		for _, p := range s.peers {
			ps := PeerStats{
				IP:          p.ip,
				ActiveConns: p.activeConns,
				TotalConns:  p.totalConns,
				BytesUp:     p.bytesUp.Load(),
				BytesDown:   p.bytesDown.Load(),
				LastTarget:  p.lastTarget,
			}
			if ns := p.lastSeenNano.Load(); ns > 0 {
				ps.LastSeen = time.Unix(0, ns)
			}
			st.Peers = append(st.Peers, ps)
		}
		sort.Slice(st.Peers, func(i, j int) bool {
			return st.Peers[i].IP < st.Peers[j].IP
		})
	}
	if len(s.hosts) > 0 {
		st.Hosts = make([]HostStats, 0, len(s.hosts))
		for _, h := range s.hosts {
			hs := HostStats{
				Host:        h.host,
				ActiveConns: h.activeConns,
				TotalConns:  h.totalConns,
			}
			if ns := h.lastSeenNano.Load(); ns > 0 {
				hs.LastSeen = time.Unix(0, ns)
			}
			st.Hosts = append(st.Hosts, hs)
		}
		sort.Slice(st.Hosts, func(i, j int) bool {
			return st.Hosts[i].Host < st.Hosts[j].Host
		})
	}
	s.mu.Unlock()
	return st
}

type countingReader struct {
	r      io.Reader
	now    func() time.Time
	global *atomic.Int64
	peer   *atomic.Int64
	lasts  [3]*atomic.Int64
}

func (cr *countingReader) Read(p []byte) (int, error) {
	n, err := cr.r.Read(p)
	if n > 0 {
		cr.global.Add(int64(n))
		if cr.peer != nil {
			cr.peer.Add(int64(n))
		}
		ns := cr.now().UnixNano()
		for _, ts := range cr.lasts {
			if ts != nil {
				storeMaxNano(ts, ns)
			}
		}
	}
	return n, err
}

// maxAcceptDelay caps the wait between retries after an Accept error.
const maxAcceptDelay = time.Second

// Serve accepts connections on l until the listener is closed. Other
// Accept errors are logged and retried after a short, growing wait.
func (s *Server) Serve(l net.Listener) error {
	var delay time.Duration
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			if delay == 0 {
				delay = 5 * time.Millisecond
			} else if delay *= 2; delay > maxAcceptDelay {
				delay = maxAcceptDelay
			}
			s.logf("proxy: accept: %v (retry in %v)", err, delay)
			time.Sleep(delay)
			continue
		}
		delay = 0
		if !s.track(c) {
			s.logf("proxy: %s refused: server is off", peerHost(c))
			c.Close()
			continue
		}
		go s.handle(c)
	}
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

func (s *Server) allow(a netip.Addr) bool {
	if s.AllowAddr != nil {
		return s.AllowAddr(a)
	}
	return DefaultAllowAddr(a)
}

func (s *Server) dial(ctx context.Context, addr string) (net.Conn, error) {
	if s.Dial != nil {
		return s.Dial(ctx, "tcp", addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}

// strictPort is the CONNECT port as a number: decimal digits only, in
// canonical form (no sign, no leading zero, no space), at most 65535;
// anything else is 0.
func strictPort(port string) uint32 {
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || strconv.FormatUint(n, 10) != port {
		return 0
	}
	return uint32(n)
}

func reply(c net.Conn, code int) {
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", code, http.StatusText(code))
}

// peerHost is the IP of the connection's remote end, without the port.
func peerHost(c net.Conn) string {
	a := c.RemoteAddr()
	if a == nil {
		return "?"
	}
	if h, _, err := net.SplitHostPort(a.String()); err == nil {
		return h
	}
	return a.String()
}

func (s *Server) handle(c net.Conn) {
	peer := peerHost(c)
	defer s.untrack(c)
	defer func() {
		// One broken connection must never stop the server.
		if r := recover(); r != nil {
			s.logf("proxy: %s: panic: %v", peer, r)
			c.Close()
		}
	}()
	_ = c.SetReadDeadline(time.Now().Add(headerTimeout))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		s.logf("proxy: %s: bad request: %v", peer, err)
		c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	// The verdicts are HTTP statuses (specs/proxy_rules.t27).
	host, port, splitErr := net.SplitHostPort(req.Host)
	switch v := rules.ProxyRequest(req.Method == http.MethodConnect, splitErr == nil && host != "", strictPort(port)); v {
	case rules.ProxyGo:
	case rules.ProxyMethodNotAllowed:
		s.logf("proxy: %s %s %s -> 405", peer, req.Method, req.Host)
		reply(c, v)
		c.Close()
		return
	case rules.ProxyBadRequest:
		s.logf("proxy: %s CONNECT %q -> 400", peer, req.Host)
		reply(c, v)
		c.Close()
		return
	default: // rules.ProxyForbidden: not port 443
		s.logf("proxy: %s CONNECT %s -> %d port", peer, req.Host, v)
		reply(c, v)
		c.Close()
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), DialTimeout)
	defer cancel()

	addrs, err := resolve(ctx, host)
	var allowed []netip.Addr
	if err == nil {
		for _, a := range addrs {
			if s.allow(a) {
				allowed = append(allowed, a.Unmap())
			}
		}
	}
	switch v := rules.ProxyAfterResolve(err == nil, len(allowed)); v {
	case rules.ProxyGo:
	case rules.ProxyBadGateway:
		s.logf("proxy: %s CONNECT %s -> 502 resolve: %v", peer, req.Host, err)
		reply(c, v)
		c.Close()
		return
	default: // rules.ProxyForbidden: no allowed address
		s.logf("proxy: %s CONNECT %s -> %d address %v", peer, req.Host, v, addrs)
		reply(c, v)
		c.Close()
		return
	}

	var up net.Conn
	var dialErr error
	var upAddr string
	for _, a := range allowed {
		upAddr = netip.AddrPortFrom(a, uint16(rules.TLSPort)).String()
		up, dialErr = s.dial(ctx, upAddr)
		if dialErr == nil {
			break
		}
	}
	if v := rules.ProxyAfterDial(up != nil); v != rules.ProxyGo {
		s.logf("proxy: %s CONNECT %s -> %d dial: %v", peer, req.Host, v, dialErr)
		reply(c, v)
		c.Close()
		return
	}
	cancel()
	s.logf("proxy: %s CONNECT %s -> 200 %s", peer, req.Host, upAddr)

	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		c.Close()
		up.Close()
		return
	}
	pe, he := s.beginTunnel(peer, host)
	defer s.endTunnel(pe, he)

	var peerUp, peerDown, peerLast, hostLast *atomic.Int64
	if pe != nil {
		peerUp = &pe.bytesUp
		peerDown = &pe.bytesDown
		peerLast = &pe.lastSeenNano
	}
	if he != nil {
		hostLast = &he.lastSeenNano
	}
	lasts := [3]*atomic.Int64{&s.lastActivityNano, peerLast, hostLast}
	upReader := &countingReader{r: br, now: s.now, global: &s.bytesUp, peer: peerUp, lasts: lasts}
	downReader := &countingReader{r: up, now: s.now, global: &s.bytesDown, peer: peerDown, lasts: lasts}

	// br may hold bytes the client sent right after the header;
	// reading from br first keeps them.
	pipeReaders(c, upReader, up, downReader)
}

func resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	h := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if a, err := netip.ParseAddr(h); err == nil {
		return []netip.Addr{a}, nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, errors.New("no addresses")
	}
	return addrs, nil
}

// Pipe copies a to b and b to a until both directions end, then closes both.
// ar is the reader for a; it may wrap a with buffered data. When one side
// ends cleanly, the write side of the other is half-closed, so the rest of
// the reply still flows back. On an error both connections are closed.
func Pipe(a net.Conn, ar io.Reader, b net.Conn) {
	pipeReaders(a, ar, b, b)
}

func pipeReaders(a net.Conn, ar io.Reader, b net.Conn, br io.Reader) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := io.Copy(b, ar); err != nil {
			a.Close()
			b.Close()
			return
		}
		closeWrite(b)
	}()
	go func() {
		defer wg.Done()
		if _, err := io.Copy(a, br); err != nil {
			a.Close()
			b.Close()
			return
		}
		closeWrite(a)
	}()
	wg.Wait()
	a.Close()
	b.Close()
}

// closeWrite half-closes c when it supports CloseWrite, else closes it.
func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		if cw.CloseWrite() == nil {
			return
		}
	}
	c.Close()
}
