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
	"strconv"
	"strings"
	"sync"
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

// Server is an HTTP CONNECT proxy.
type Server struct {
	// Dial dials the upstream address "ip:443". Nil means net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// AllowAddr filters resolved addresses. Nil means DefaultAllowAddr.
	AllowAddr func(netip.Addr) bool
	// Logf, if set, receives one line per request: peer address, target
	// and result. Payload is never logged.
	Logf func(format string, args ...any)

	mu    sync.Mutex
	off   bool                  // the zero Server is enabled
	conns map[net.Conn]struct{} // open client connections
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
	// br may hold bytes the client sent right after the header;
	// reading from br first keeps them.
	Pipe(c, br, up)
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
		if _, err := io.Copy(a, b); err != nil {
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
