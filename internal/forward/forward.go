// Package forward is the client-side TCP/CONNECT forwarder.
//
// When ShouldTunnel is nil, every accepted connection is piped raw to Dial,
// failing closed if Dial fails. When ShouldTunnel is set, each connection's
// HTTP CONNECT header is inspected: ShouldTunnel==true routes through Dial
// (strictly fail-closed, never falling back to direct); ShouldTunnel==false
// routes directly via DirectDial after validating the target against
// AllowDirectAddr.
package forward

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"claude-tunnel/internal/proxy"
	"claude-tunnel/internal/rules"
)

const (
	// DialTimeout bounds the wait for the tunnel or direct dial.
	DialTimeout = 15 * time.Second

	headerTimeout  = 30 * time.Second
	maxHeaderBytes = 16 << 10
)

// Forwarder routes local connections to the tunnel or direct upstream.
type Forwarder struct {
	// Dial opens one connection to the server proxy.
	Dial func(ctx context.Context) (net.Conn, error)
	// ShouldTunnel decides per connection and target host whether traffic
	// goes through Dial (true) or DirectDial (false). Nil means raw TCP
	// forwarding of every connection to Dial.
	ShouldTunnel func(clientAddr net.Addr, host string) bool
	// DirectDial opens a direct connection to "ip:443" when ShouldTunnel
	// returns false. Nil means net.Dialer.
	DirectDial func(ctx context.Context, network, addr string) (net.Conn, error)
	// AllowDirectAddr filters resolved addresses for the direct path. Nil
	// means proxy.DefaultAllowAddr.
	AllowDirectAddr func(netip.Addr) bool
	// Logf, if set, receives one line per failed dial or rejected request.
	Logf func(format string, args ...any)
}

// Serve accepts connections on l until Accept fails.
func (f *Forwarder) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go f.handle(c)
	}
}

func (f *Forwarder) logf(format string, args ...any) {
	if f.Logf != nil {
		f.Logf(format, args...)
	}
}

func (f *Forwarder) allowDirect(a netip.Addr) bool {
	if f.AllowDirectAddr != nil {
		return f.AllowDirectAddr(a)
	}
	return proxy.DefaultAllowAddr(a)
}

func (f *Forwarder) directDial(ctx context.Context, addr string) (net.Conn, error) {
	if f.DirectDial != nil {
		return f.DirectDial(ctx, "tcp", addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}

func (f *Forwarder) handle(c net.Conn) {
	if f.ShouldTunnel == nil {
		f.handleRaw(c)
		return
	}
	f.handleSmart(c)
}

func (f *Forwarder) handleRaw(c net.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), DialTimeout)
	up, err := f.Dial(ctx)
	cancel()
	if err != nil {
		f.logf("forward: dial tunnel: %v", err)
		c.Close()
		return
	}
	proxy.Pipe(c, c, up)
}

func (f *Forwarder) handleSmart(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(headerTimeout))
	br := bufio.NewReader(c)
	raw, err := readRawHeader(br, maxHeaderBytes)
	if err != nil {
		f.logf("forward: bad request: %v", err)
		c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		f.logf("forward: parse request: %v", err)
		c.Close()
		return
	}

	host, port, splitErr := net.SplitHostPort(req.Host)
	portNum := strictPort(port)
	if v := rules.ProxyRequest(req.Method == http.MethodConnect, splitErr == nil && host != "", uint32(rules.TLSPort)); v != rules.ProxyGo {
		switch v {
		case rules.ProxyMethodNotAllowed:
			f.logf("forward: %s %s -> 405", req.Method, req.Host)
		default:
			f.logf("forward: CONNECT %q -> 400", req.Host)
		}
		reply(c, v)
		c.Close()
		return
	}
	wantTunnel := f.ShouldTunnel(c.RemoteAddr(), host)
	if wantTunnel {
		if v := rules.ProxyRequest(true, true, portNum); v != rules.ProxyGo {
			f.logf("forward: CONNECT %s -> %d port", req.Host, v)
			reply(c, v)
			c.Close()
			return
		}
	} else if portNum == 0 {
		f.logf("forward: CONNECT %s -> %d port", req.Host, rules.ProxyForbidden)
		reply(c, rules.ProxyForbidden)
		c.Close()
		return
	}

	if f.ShouldTunnel(c.RemoteAddr(), host) {
		ctx, cancel := context.WithTimeout(context.Background(), DialTimeout)
		up, err := f.Dial(ctx)
		cancel()
		if err != nil {
			f.logf("forward: dial tunnel: %v", err)
			c.Close()
			return
		}
		_ = up.SetWriteDeadline(time.Now().Add(DialTimeout))
		if _, err := up.Write(raw); err != nil {
			f.logf("forward: write tunnel header: %v", err)
			up.Close()
			c.Close()
			return
		}
		_ = up.SetWriteDeadline(time.Time{})
		proxy.Pipe(c, br, up)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), DialTimeout)
	defer cancel()

	addrs, err := resolve(ctx, host)
	var allowed []netip.Addr
	if err == nil {
		for _, a := range addrs {
			if f.allowDirect(a) {
				allowed = append(allowed, a.Unmap())
			}
		}
	}
	switch v := rules.ProxyAfterResolve(err == nil, len(allowed)); v {
	case rules.ProxyGo:
	case rules.ProxyBadGateway:
		f.logf("forward: direct CONNECT %s -> 502 resolve: %v", req.Host, err)
		reply(c, v)
		c.Close()
		return
	default:
		f.logf("forward: direct CONNECT %s -> %d address %v", req.Host, v, addrs)
		reply(c, v)
		c.Close()
		return
	}

	var up net.Conn
	var dialErr error
	for _, a := range allowed {
		upAddr := netip.AddrPortFrom(a, uint16(portNum)).String()
		up, dialErr = f.directDial(ctx, upAddr)
		if dialErr == nil {
			break
		}
	}
	if v := rules.ProxyAfterDial(up != nil); v != rules.ProxyGo {
		f.logf("forward: direct CONNECT %s -> %d dial: %v", req.Host, v, dialErr)
		reply(c, v)
		c.Close()
		return
	}
	cancel()

	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		c.Close()
		up.Close()
		return
	}
	proxy.Pipe(c, br, up)
}

func readRawHeader(br *bufio.Reader, limit int) ([]byte, error) {
	raw := make([]byte, 0, 256)
	for len(raw) < limit {
		b, err := br.ReadByte()
		if err != nil {
			return nil, err
		}
		raw = append(raw, b)
		if bytes.HasSuffix(raw, []byte("\r\n\r\n")) {
			return raw, nil
		}
	}
	return nil, errors.New("header exceeds maximum size")
}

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
