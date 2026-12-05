package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func allowAll(netip.Addr) bool { return true }

// mapDial returns a Dial that sends every "ip:443" to target and records the
// address it was asked for.
func mapDial(target string, seen *[]string, mu *sync.Mutex) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if mu != nil {
			mu.Lock()
			*seen = append(*seen, addr)
			mu.Unlock()
		}
		var d net.Dialer
		return d.DialContext(ctx, network, target)
	}
}

func startProxy(t *testing.T, s *Server) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go s.Serve(l)
	return l.Addr().String()
}

// connect sends raw bytes to the proxy and parses the first response.
func connect(t *testing.T, proxyAddr, raw string) (*net.TCPConn, *bufio.Reader, *http.Response) {
	t.Helper()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return c.(*net.TCPConn), br, resp
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func TestConnectTLSEcho(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		io.WriteString(w, "echo:"+string(body))
	}))
	defer ts.Close()

	var mu sync.Mutex
	var seen []string
	addr := startProxy(t, &Server{AllowAddr: allowAll, Dial: mapDial(ts.Listener.Addr().String(), &seen, &mu)})

	c, br, resp := connect(t, addr, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d, want 200", resp.StatusCode)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	tc := tls.Client(bufConn{c, br}, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"})
	req, _ := http.NewRequest("POST", "https://127.0.0.1/echo", strings.NewReader("hello"))
	req.Close = true
	if err := req.Write(tc); err != nil {
		t.Fatal(err)
	}
	r2, err := http.ReadResponse(bufio.NewReader(tc), req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r2.Body)
	if string(got) != "echo:hello" {
		t.Fatalf("body %q", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || seen[0] != "127.0.0.1:443" {
		t.Fatalf("dialed %v", seen)
	}
}

func TestPort80Forbidden(t *testing.T) {
	addr := startProxy(t, &Server{AllowAddr: allowAll, Dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("dial must not be called")
		return nil, io.EOF
	}})
	_, _, resp := connect(t, addr, "CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\n\r\n")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403", resp.StatusCode)
	}
}

func TestGetNotAllowed(t *testing.T) {
	addr := startProxy(t, &Server{AllowAddr: allowAll})
	_, _, resp := connect(t, addr, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status %d, want 405", resp.StatusCode)
	}
}

func TestDefaultDenyLoopback(t *testing.T) {
	addr := startProxy(t, &Server{Dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("dial must not be called")
		return nil, io.EOF
	}})
	_, _, resp := connect(t, addr, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403", resp.StatusCode)
	}
}

func TestDialsIPNotName(t *testing.T) {
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		c, err := up.Accept()
		if err == nil {
			c.Close()
		}
	}()
	var mu sync.Mutex
	var seen []string
	addr := startProxy(t, &Server{AllowAddr: allowAll, Dial: mapDial(up.Addr().String(), &seen, &mu)})
	_, _, resp := connect(t, addr, "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d, want 200", resp.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 {
		t.Fatal("no dial")
	}
	ap, err := netip.ParseAddrPort(seen[0])
	if err != nil || !ap.Addr().IsLoopback() || ap.Port() != 443 {
		t.Fatalf("dialed %q, want a loopback IP on 443", seen[0])
	}
}

func TestDefaultAllowAddr(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1":            false,
		"10.0.0.1":             false,
		"192.168.1.1":          false,
		"172.16.0.1":           false,
		"100.64.0.1":           false,
		"100.127.255.254":      false,
		"169.254.1.1":          false,
		"0.0.0.0":              false,
		"::1":                  false,
		"fd00::1":              false,
		"fe80::1":              false,
		"::ffff:127.0.0.1":     false,
		"::ffff:10.0.0.1":      false,
		"160.79.104.10":        true,
		"2607:6bc0::10":        true,
		"::ffff:160.79.104.10": true,
	}
	for s, want := range cases {
		if got := DefaultAllowAddr(netip.MustParseAddr(s)); got != want {
			t.Errorf("DefaultAllowAddr(%s) = %v, want %v", s, got, want)
		}
	}
}

// startUpstream starts a raw TCP server that reads until EOF, then writes
// "got:<data>|tail" and closes.
func startUpstream(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				data, _ := io.ReadAll(c)
				io.WriteString(c, "got:"+string(data)+"|tail")
			}(c)
		}
	}()
	return l.Addr().String()
}

func TestHalfClose(t *testing.T) {
	addr := startProxy(t, &Server{AllowAddr: allowAll, Dial: mapDial(startUpstream(t), nil, nil)})
	c, br, resp := connect(t, addr, "CONNECT 160.79.104.10:443 HTTP/1.1\r\nHost: 160.79.104.10:443\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if _, err := io.WriteString(c, "ping"); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "got:ping|tail" {
		t.Fatalf("got %q", rest)
	}
}

func TestBytesAfterHeaderKept(t *testing.T) {
	addr := startProxy(t, &Server{AllowAddr: allowAll, Dial: mapDial(startUpstream(t), nil, nil)})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	// Header and payload in one write, so the proxy buffers the payload.
	if _, err := io.WriteString(c, "CONNECT 160.79.104.10:443 HTTP/1.1\r\nHost: x\r\n\r\nearly-bytes"); err != nil {
		t.Fatal(err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	rest, _ := io.ReadAll(br)
	if string(rest) != "got:early-bytes|tail" {
		t.Fatalf("got %q", rest)
	}
}

// TestGarbageThenConnect: a connection that sends garbage must not stop
// the server; the next CONNECT still works.
func TestGarbageThenConnect(t *testing.T) {
	addr := startProxy(t, &Server{AllowAddr: allowAll, Dial: mapDial(startUpstream(t), nil, nil)})

	g, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = g.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(g, "\x00\x01garbage that is not HTTP\r\n\r\n")
	if n, _ := g.Read(make([]byte, 64)); n != 0 {
		t.Fatalf("garbage got %d bytes back", n)
	}
	g.Close()

	c, br, resp := connect(t, addr, "CONNECT 160.79.104.10:443 HTTP/1.1\r\nHost: x\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d after garbage", resp.StatusCode)
	}
	io.WriteString(c, "after")
	c.CloseWrite()
	rest, _ := io.ReadAll(br)
	if string(rest) != "got:after|tail" {
		t.Fatalf("got %q", rest)
	}
}

// flakyListener fails its first Accept with a non-close error.
type flakyListener struct {
	net.Listener
	mu     sync.Mutex
	failed bool
}

type tempErr struct{}

func (tempErr) Error() string   { return "accept: too many open files" }
func (tempErr) Timeout() bool   { return false }
func (tempErr) Temporary() bool { return true }

func (f *flakyListener) Accept() (net.Conn, error) {
	f.mu.Lock()
	first := !f.failed
	f.failed = true
	f.mu.Unlock()
	if first {
		return nil, tempErr{}
	}
	return f.Listener.Accept()
}

func TestServeSurvivesAcceptErrorAndStopsOnClose(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fl := &flakyListener{Listener: l}
	var mu sync.Mutex
	var logs []string
	s := &Server{AllowAddr: allowAll, Dial: mapDial(startUpstream(t), nil, nil), Logf: func(f string, a ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(f, a...))
		mu.Unlock()
	}}
	done := make(chan error, 1)
	go func() { done <- s.Serve(fl) }()

	_, _, resp := connect(t, l.Addr().String(), "CONNECT 160.79.104.10:443 HTTP/1.1\r\nHost: x\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d after accept error", resp.StatusCode)
	}
	l.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve returned %v, want net.ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after Close")
	}
	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "accept: too many open files") {
		t.Errorf("accept error not logged:\n%s", joined)
	}
}

func TestOneLogLinePerConnect(t *testing.T) {
	var mu sync.Mutex
	var logs []string
	logf := func(f string, a ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(f, a...))
		mu.Unlock()
	}
	addr := startProxy(t, &Server{AllowAddr: allowAll, Dial: mapDial(startUpstream(t), nil, nil), Logf: logf})

	c, br, resp := connect(t, addr, "CONNECT 160.79.104.10:443 HTTP/1.1\r\nHost: x\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	io.WriteString(c, "SECRET-PAYLOAD")
	c.CloseWrite()
	io.ReadAll(br)
	_, _, resp = connect(t, addr, "CONNECT example.com:80 HTTP/1.1\r\nHost: x\r\n\r\n")
	if resp.StatusCode != 403 {
		t.Fatal(resp.StatusCode)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(logs) != 2 {
		t.Fatalf("want 2 log lines, got %d:\n%s", len(logs), strings.Join(logs, "\n"))
	}
	want := []string{"proxy: 127.0.0.1 CONNECT 160.79.104.10:443 -> 200 ", "proxy: 127.0.0.1 CONNECT example.com:80 -> 403 port"}
	for i, w := range want {
		if !strings.HasPrefix(logs[i], w) {
			t.Errorf("log %d = %q, want prefix %q", i, logs[i], w)
		}
		if strings.Contains(logs[i], "SECRET") {
			t.Errorf("payload in log: %q", logs[i])
		}
	}
}

// refAllowAddr is DefaultAllowAddr as it was in Go before the rule moved to
// t27 (specs/proxy_rules.t27); the parity test compares the two.
func refAllowAddr(a netip.Addr) bool {
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	thisNet := netip.MustParsePrefix("0.0.0.0/8")
	a = a.Unmap()
	switch {
	case !a.IsValid(),
		a.IsUnspecified(),
		a.IsLoopback(),
		a.IsPrivate(),
		a.IsLinkLocalUnicast(),
		a.IsLinkLocalMulticast(),
		a.IsInterfaceLocalMulticast(),
		a.IsMulticast(),
		cgnat.Contains(a),
		thisNet.Contains(a):
		return false
	}
	return true
}

// prefixEdges returns the first and last address of p, and the addresses
// just outside it (when they exist).
func prefixEdges(p netip.Prefix) []netip.Addr {
	first := p.Masked().Addr()
	last := first
	b := last.AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	last, _ = netip.AddrFromSlice(b)
	out := []netip.Addr{first, last}
	if prev := first.Prev(); prev.IsValid() {
		out = append(out, prev)
	}
	if next := last.Next(); next.IsValid() {
		out = append(out, next)
	}
	return out
}

func mapped(a netip.Addr) netip.Addr {
	if a.Is4() {
		return netip.AddrFrom16(a.As16())
	}
	return a
}

func TestAllowAddrParity(t *testing.T) {
	var addrs []netip.Addr
	for _, s := range []string{
		"127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "100.64.0.1", "100.127.255.254", "169.254.1.1",
		"0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "160.79.104.10",
		"2607:6bc0::10", "::ffff:160.79.104.10", "255.255.255.255", "::", "::ffff:0.0.0.0", "ff01::1", "ff02::1",
		"fe80::1%en0", "::1.2.3.4", "64:ff9b::1.2.3.4",
	} {
		addrs = append(addrs, netip.MustParseAddr(s))
	}
	for _, p := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "224.0.0.0/24",
		"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "ff01::/16", "ff02::/16", "::ffff:0.0.0.0/96",
	} {
		for _, a := range prefixEdges(netip.MustParsePrefix(p)) {
			addrs = append(addrs, a, mapped(a))
		}
	}

	// Seeded random addresses, biased towards the special ranges.
	r := rand.New(rand.NewPCG(27, 2026))
	v4first := []byte{0, 1, 9, 10, 11, 99, 100, 101, 126, 127, 128, 169, 172, 192, 223, 224, 239, 240, 255}
	v6first := []byte{0x00, 0x20, 0x26, 0xfb, 0xfc, 0xfd, 0xfe, 0xff}
	for i := 0; i < 200000; i++ {
		var b [16]byte
		for j := range b {
			b[j] = byte(r.Uint32())
		}
		switch i % 3 {
		case 0, 1: // IPv4, or IPv4-mapped IPv6
			v4 := [4]byte{b[0], b[1], b[2], b[3]}
			if r.IntN(2) == 0 {
				v4[0] = v4first[r.IntN(len(v4first))]
			}
			a := netip.AddrFrom4(v4)
			if i%3 == 1 {
				a = mapped(a)
			}
			addrs = append(addrs, a)
		case 2: // IPv6
			switch r.IntN(4) {
			case 0:
				b[0] = v6first[r.IntN(len(v6first))]
			case 1: // mostly zero: near ::, ::1 and the mapped prefix
				for j := 0; j < 15; j++ {
					if r.IntN(8) != 0 {
						b[j] = 0
					}
				}
				b[15] = byte(r.IntN(3))
			}
			addrs = append(addrs, netip.AddrFrom16(b))
		}
	}
	bad, refused := 0, 0
	for _, a := range addrs {
		got, want := DefaultAllowAddr(a), refAllowAddr(a)
		if got != want {
			if bad++; bad <= 20 {
				t.Errorf("DefaultAllowAddr(%s) = %v, Go rule says %v", a, got, want)
			}
		}
		if !want {
			refused++
		}
	}
	if DefaultAllowAddr(netip.Addr{}) || refAllowAddr(netip.Addr{}) {
		t.Error("the invalid address is allowed")
	}
	// Both answers must be well represented, or the comparison proves little.
	if refused < len(addrs)/10 || refused > len(addrs)*9/10 {
		t.Errorf("%d of %d addresses are refused", refused, len(addrs))
	}
	t.Logf("%d addresses compared, %d refused, %d differ", len(addrs), refused, bad)
}

// refPortVerdict is the request check as it was in Go before the rule
// moved to t27: 400 without a host, 403 unless the port text is "443".
func refPortVerdict(reqHost string) int {
	host, port, err := net.SplitHostPort(reqHost)
	if err != nil || host == "" {
		return http.StatusBadRequest
	}
	if port != "443" {
		return http.StatusForbidden
	}
	return http.StatusOK
}

func TestPortStrict(t *testing.T) {
	for port, want := range map[string]uint32{
		"443": 443, "80": 80, "65535": 65535, "0": 0, "0443": 0, "+443": 0, "443 ": 0, " 443": 0, "": 0,
		"65536": 0, "4_43": 0, "0x1bb": 0, "-443": 0,
	} {
		if got := strictPort(port); got != want {
			t.Errorf("strictPort(%q) = %d, want %d", port, got, want)
		}
	}

	// Through the proxy, for every target the request line can carry.
	// ("+443" and "443 " never get this far: http.ReadRequest refuses them,
	// before and after the change.)
	addr := startProxy(t, &Server{AllowAddr: allowAll, Dial: mapDial(startUpstream(t), nil, nil)})
	for _, target := range []string{
		"160.79.104.10:443", "example.com:0443", "example.com:", "example.com:80", "example.com:65536",
		"example.com:4430", "example.com", ":443", "[::1]:0443",
	} {
		_, _, resp := connect(t, addr, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
		if want := refPortVerdict(target); resp.StatusCode != want {
			t.Errorf("CONNECT %s: status %d, want %d as before", target, resp.StatusCode, want)
		}
	}
}

// startEcho starts a TCP server that echoes every byte back.
func startEcho(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return l.Addr().String()
}

// echoOnce writes msg into the tunnel and reads it back.
func echoOnce(t *testing.T, c net.Conn, br *bufio.Reader, msg string) {
	t.Helper()
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != msg {
		t.Fatalf("echo %q: got %q, %v", msg, got, err)
	}
}

func TestDisableClosesAndRefuses(t *testing.T) {
	var mu sync.Mutex
	var logs []string
	s := &Server{AllowAddr: allowAll, Dial: mapDial(startEcho(t), nil, nil), Logf: func(f string, a ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(f, a...))
		mu.Unlock()
	}}
	addr := startProxy(t, s)
	const req = "CONNECT 160.79.104.10:443 HTTP/1.1\r\nHost: x\r\n\r\n"
	if !s.Enabled() {
		t.Fatal("the zero Server is not enabled")
	}

	c, br, resp := connect(t, addr, req)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	echoOnce(t, c, br, "ping")

	s.SetEnabled(false)
	if s.Enabled() {
		t.Fatal("still enabled")
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := br.ReadByte()
	if err == nil {
		t.Fatal("open tunnel still delivers data after SetEnabled(false)")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("open tunnel was not closed within 2 s")
	}

	// A new CONNECT gets no 200: the connection is closed at once.
	n, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	_ = n.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(n, req)
	rest, _ := io.ReadAll(n)
	if strings.Contains(string(rest), "200") {
		t.Fatalf("off server answered %q", rest)
	}
	mu.Lock()
	refused := strings.Contains(strings.Join(logs, "\n"), "refused: server is off")
	mu.Unlock()
	if !refused {
		t.Error("no refused log line")
	}

	s.SetEnabled(true)
	c2, br2, resp := connect(t, addr, req)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d after SetEnabled(true)", resp.StatusCode)
	}
	echoOnce(t, c2, br2, "again")
}

func TestDisableRace(t *testing.T) {
	s := &Server{AllowAddr: allowAll, Dial: mapDial(startEcho(t), nil, nil)}
	addr := startProxy(t, s)
	const req = "CONNECT 160.79.104.10:443 HTTP/1.1\r\nHost: x\r\n\r\n"

	var wg sync.WaitGroup
	done := make(chan struct{})
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := net.Dial("tcp", addr)
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.WriteString(c, req); err != nil {
				return
			}
			br := bufio.NewReader(c)
			resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
			if err != nil || resp.StatusCode != 200 {
				return
			}
			msg := fmt.Sprintf("client-%d", i)
			io.WriteString(c, msg)
			io.ReadFull(br, make([]byte, len(msg)))
		}(i)
	}
	go func() {
		wg.Wait()
		close(done)
	}()
	on := true
	for toggles := 0; ; toggles++ {
		select {
		case <-done:
			s.SetEnabled(true)
			c, br, resp := connect(t, addr, req)
			if resp.StatusCode != 200 {
				t.Fatalf("status %d after %d toggles", resp.StatusCode, toggles)
			}
			echoOnce(t, c, br, "last")
			return
		default:
		}
		on = !on
		s.SetEnabled(on)
		_ = s.Enabled()
		runtime.Gosched()
	}
}

func TestStatsAndOnChange(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	curTime := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var changes atomic.Int32
	var snapshots []Stats
	var snapMu sync.Mutex
	var s *Server
	s = &Server{
		AllowAddr: allowAll,
		Dial:      mapDial(startUpstream(t), nil, nil),
		Now:       curTime,
		OnChange: func() {
			changes.Add(1)
			// Calling Stats() inside OnChange must never deadlock.
			st := s.Stats()
			snapMu.Lock()
			snapshots = append(snapshots, st)
			snapMu.Unlock()
		},
	}
	addr := startProxy(t, s)

	// Rejected requests (403, 405, garbage) must not count or fire OnChange.
	_, _, resp := connect(t, addr, "CONNECT example.com:80 HTTP/1.1\r\nHost: example.com:80\r\n\r\n")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("403 status %d", resp.StatusCode)
	}
	_, _, resp = connect(t, addr, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("405 status %d", resp.StatusCode)
	}
	g, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = g.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(g, "not-http\r\n\r\n")
	_, _ = io.ReadAll(g)
	g.Close()

	if changes.Load() != 0 {
		t.Fatalf("rejected requests fired OnChange %d times", changes.Load())
	}
	if st := s.Stats(); st.TotalConns != 0 || st.ActiveConns != 0 || !st.LastActivity.IsZero() || len(st.Peers) != 0 || len(st.Hosts) != 0 {
		t.Fatalf("rejected requests mutated stats: %+v", st)
	}

	if got := normalizeHost("API.Claude.AI."); got != "api.claude.ai" {
		t.Fatalf("normalizeHost = %q, want api.claude.ai", got)
	}
	if got := normalizePeer("::ffff:192.0.2.1"); got != "192.0.2.1" {
		t.Fatalf("normalizePeer = %q, want 192.0.2.1", got)
	}

	// Open an active tunnel with mixed-case trailing-dot host (LOCALHOST. resolves locally).
	c, br, resp := connect(t, addr, "CONNECT LOCALHOST.:443 HTTP/1.1\r\nHost: LOCALHOST.:443\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	// Wait for beginTunnel OnChange (open).
	deadline := time.Now().Add(2 * time.Second)
	for changes.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	st := s.Stats()
	if st.ActiveConns != 1 || st.TotalConns != 1 || !st.LastActivity.Equal(curTime()) {
		t.Fatalf("open stats = %+v", st)
	}
	if len(st.Hosts) != 1 || st.Hosts[0].Host != "localhost" || st.Hosts[0].ActiveConns != 1 {
		t.Fatalf("open hosts = %+v", st.Hosts)
	}
	if len(st.Peers) != 1 || st.Peers[0].IP != "127.0.0.1" || st.Peers[0].ActiveConns != 1 || st.Peers[0].LastTarget != "localhost" {
		t.Fatalf("open peers = %+v", st.Peers)
	}

	advance(5 * time.Second)
	if _, err := io.WriteString(c, "hello"); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "got:hello|tail" {
		t.Fatalf("reply %q", rest)
	}
	c.Close()

	// Wait for endTunnel OnChange (close).
	deadline = time.Now().Add(2 * time.Second)
	for changes.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := changes.Load(); got != 2 {
		t.Fatalf("OnChange count = %d, want 2", got)
	}

	st = s.Stats()
	wantUp := int64(len("hello"))
	wantDown := int64(len("got:hello|tail"))
	if st.ActiveConns != 0 || st.TotalConns != 1 || st.BytesUp != wantUp || st.BytesDown != wantDown {
		t.Fatalf("closed stats = %+v, want active=0 total=1 up=%d down=%d", st, wantUp, wantDown)
	}
	if !st.LastActivity.Equal(curTime()) {
		t.Fatalf("LastActivity = %v, want %v", st.LastActivity, curTime())
	}
	if len(st.Peers) != 1 || st.Peers[0].ActiveConns != 0 || st.Peers[0].BytesUp != wantUp || st.Peers[0].BytesDown != wantDown {
		t.Fatalf("closed peers = %+v", st.Peers)
	}
	if len(st.Hosts) != 1 || st.Hosts[0].ActiveConns != 0 || st.Hosts[0].TotalConns != 1 {
		t.Fatalf("closed hosts = %+v", st.Hosts)
	}
	snapMu.Lock()
	if len(snapshots) != 2 || snapshots[0].ActiveConns != 1 || snapshots[1].ActiveConns != 0 {
		t.Fatalf("OnChange snapshots = %+v", snapshots)
	}
	snapMu.Unlock()
}

func TestStatsCapsAndEviction(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	s := &Server{
		Now: func() time.Time {
			now = now.Add(time.Second)
			return now
		},
	}
	for i := 0; i < 80; i++ {
		peer := fmt.Sprintf("::ffff:192.0.2.%d", i%250)
		if i >= 64 {
			peer = fmt.Sprintf("203.0.113.%d", i)
		}
		host := fmt.Sprintf("h%d.example.com.", i)
		pe, he, phe := s.beginTunnel(peer, host)
		s.endTunnel(pe, he, phe)
	}
	st := s.Stats()
	if len(st.Peers) != maxTrackedPeers {
		t.Fatalf("len(Peers) = %d, want %d", len(st.Peers), maxTrackedPeers)
	}
	if len(st.Hosts) != maxTrackedHosts {
		t.Fatalf("len(Hosts) = %d, want %d", len(st.Hosts), maxTrackedHosts)
	}
	if st.TotalConns != 80 || st.ActiveConns != 0 {
		t.Fatalf("TotalConns=%d ActiveConns=%d", st.TotalConns, st.ActiveConns)
	}
}

func TestStatsConcurrentRace(t *testing.T) {
	var s *Server
	s = &Server{
		AllowAddr: allowAll,
		Dial:      mapDial(startEcho(t), nil, nil),
		OnChange: func() {
			_ = s.Stats()
		},
	}
	addr := startProxy(t, s)
	const req = "CONNECT 160.79.104.10:443 HTTP/1.1\r\nHost: api.claude.ai:443\r\n\r\n"

	var wg sync.WaitGroup
	done := make(chan struct{})
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := net.Dial("tcp", addr)
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.WriteString(c, req); err != nil {
				return
			}
			br := bufio.NewReader(c)
			resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
			if err != nil || resp.StatusCode != 200 {
				return
			}
			msg := fmt.Sprintf("race-%d", i)
			_, _ = io.WriteString(c, msg)
			_, _ = io.ReadFull(br, make([]byte, len(msg)))
		}(i)
	}
	go func() {
		wg.Wait()
		close(done)
	}()
	on := true
	for {
		select {
		case <-done:
			s.SetEnabled(true)
			st := s.Stats()
			if st.ActiveConns != 0 {
				t.Fatalf("ActiveConns after completion = %d, want 0", st.ActiveConns)
			}
			return
		default:
		}
		on = !on
		s.SetEnabled(on)
		_ = s.Stats()
		runtime.Gosched()
	}
}

func TestAllowPeerBlockedAndNoActivity(t *testing.T) {
	now := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)
	var dialCalled atomic.Bool
	var logs []string
	var logMu sync.Mutex
	s := &Server{
		AllowAddr: allowAll,
		AllowPeer: func(peerIP string) bool { return false },
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialCalled.Store(true)
			return nil, errors.New("must not dial")
		},
		Now: func() time.Time { return now },
		Logf: func(f string, a ...any) {
			logMu.Lock()
			logs = append(logs, fmt.Sprintf(f, a...))
			logMu.Unlock()
		},
	}
	addr := startProxy(t, s)
	_, _, resp := connect(t, addr, "CONNECT api.claude.ai:443 HTTP/1.1\r\nHost: api.claude.ai:443\r\n\r\n")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if dialCalled.Load() {
		t.Fatal("Dial was called for blocked peer")
	}
	st := s.Stats()
	if st.ActiveConns != 0 || st.TotalConns != 0 || !st.LastActivity.IsZero() {
		t.Fatalf("blocked attempt mutated activity: %+v", st)
	}
	if len(st.Peers) != 1 || st.Peers[0].BlockedConns != 1 || !st.Peers[0].LastBlocked.Equal(now) ||
		!st.Peers[0].LastSeen.IsZero() || !st.Peers[0].FirstSeen.Equal(now) || st.Peers[0].LastTarget != "api.claude.ai" {
		t.Fatalf("blocked peer stats = %+v", st.Peers)
	}
	logMu.Lock()
	joined := strings.Join(logs, "\n")
	logMu.Unlock()
	if !strings.Contains(joined, "403 peer blocked") {
		t.Fatalf("missing peer blocked log: %s", joined)
	}
}

type fakeConn struct {
	net.Conn
	remote net.Addr
}

func (f fakeConn) RemoteAddr() net.Addr { return f.remote }

func TestClosePeerDropsOnlyTargetPeer(t *testing.T) {
	s := &Server{AllowAddr: allowAll, Dial: mapDial(startEcho(t), nil, nil)}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	// Use custom listener wrapping RemoteAddr so two peers have distinct IPs.
	p1Addr := &net.TCPAddr{IP: net.ParseIP("100.64.0.1"), Port: 40001}
	p2Addr := &net.TCPAddr{IP: net.ParseIP("100.64.0.2"), Port: 40002}
	var nextIsP2 atomic.Bool
	wrapped := &peerOverrideListener{
		Listener: l,
		addrFor: func() net.Addr {
			if nextIsP2.Load() {
				return p2Addr
			}
			return p1Addr
		},
	}
	go s.Serve(wrapped)

	c1, br1, resp1 := connect(t, l.Addr().String(), "CONNECT 160.79.104.10:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n")
	if resp1.StatusCode != 200 {
		t.Fatalf("p1 status = %d", resp1.StatusCode)
	}
	echoOnce(t, c1, br1, "p1-ok")

	nextIsP2.Store(true)
	c2, br2, resp2 := connect(t, l.Addr().String(), "CONNECT 160.79.104.10:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\n")
	if resp2.StatusCode != 200 {
		t.Fatalf("p2 status = %d", resp2.StatusCode)
	}
	echoOnce(t, c2, br2, "p2-ok")

	// Close only peer 100.64.0.1.
	if closed := s.ClosePeer("100.64.0.1", "fd7a:115c:a1e0::1"); closed != 1 {
		t.Fatalf("ClosePeer closed %d, want 1", closed)
	}
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := br1.ReadByte(); err == nil {
		t.Fatal("p1 still open after ClosePeer")
	}
	// Sibling peer 100.64.0.2 continues streaming cleanly.
	echoOnce(t, c2, br2, "p2-still-alive")
}

type peerOverrideListener struct {
	net.Listener
	addrFor func() net.Addr
}

func (l *peerOverrideListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return fakeConn{Conn: c, remote: l.addrFor()}, nil
}

func TestPerPeerHostsCapAndSort(t *testing.T) {
	now := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)
	s := &Server{
		Now: func() time.Time {
			now = now.Add(time.Second)
			return now
		},
	}
	for i := 0; i < 12; i++ {
		pe, he, phe := s.beginTunnel("100.64.0.1", fmt.Sprintf("h%02d.example.com", i))
		if i < 10 {
			s.endTunnel(pe, he, phe)
		}
	}
	st := s.Stats()
	if len(st.Peers) != 1 {
		t.Fatalf("peers = %d", len(st.Peers))
	}
	hosts := st.Peers[0].Hosts
	if len(hosts) != maxPeerHosts {
		t.Fatalf("len(peer.Hosts) = %d, want %d", len(hosts), maxPeerHosts)
	}
	// Active hosts (h10, h11) must be sorted first!
	if hosts[0].ActiveConns == 0 || hosts[1].ActiveConns == 0 {
		t.Fatalf("active hosts not sorted first: %+v", hosts)
	}
}

func TestServeConn(t *testing.T) {
	s := &Server{
		AllowAddr: allowAll,
		Dial:      mapDial(startEcho(t), nil, nil),
	}

	// Accepted pre-established connection behaves identically to Serve.
	a, b := net.Pipe()
	pAddr := &net.TCPAddr{IP: net.ParseIP("203.0.113.55"), Port: 0}
	go s.ServeConn(fakeConn{Conn: a, remote: pAddr})
	defer b.Close()

	_, err := io.WriteString(b, "CONNECT 160.79.104.10:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(b)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("ServeConn CONNECT status = %d, want 200", resp.StatusCode)
	}
	echoOnce(t, b, br, "serveconn-hello")
	_ = b.Close()

	st := s.Stats()
	found := false
	for _, p := range st.Peers {
		if p.IP == "203.0.113.55" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected peer 203.0.113.55 in stats: %+v", st.Peers)
	}

	// Refused cleanly when server is disabled.
	s.SetEnabled(false)
	a2, b2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		s.ServeConn(fakeConn{Conn: a2, remote: pAddr})
		close(done)
	}()
	<-done
	var buf [1]byte
	if _, err := b2.Read(buf[:]); err == nil {
		t.Fatal("expected refused ServeConn while disabled")
	}
	_ = b2.Close()
}

func TestBridgeConfigEndpoint(t *testing.T) {
	var blockPeer atomic.Bool
	s := &Server{
		AllowPeer: func(string) bool {
			return !blockPeer.Load()
		},
		BridgeConfig: func() string {
			return "ctbridge://demo-payload"
		},
	}
	addr := startProxy(t, s)

	// Allowed peer gets 200 Connection Established followed by share link line, without touching Stats.Hosts.
	c, br, resp := connect(t, addr, "CONNECT "+BridgeConfigHost+":443 HTTP/1.1\r\nHost: "+BridgeConfigHost+":443\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Fatalf("allowed peer BridgeConfig status = %d, want 200", resp.StatusCode)
	}
	body, err := io.ReadAll(br)
	c.Close()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(body)) != "ctbridge://demo-payload" {
		t.Fatalf("BridgeConfig body = %q, want ctbridge://demo-payload", string(body))
	}
	if hosts := s.Stats().Hosts; len(hosts) != 0 {
		t.Fatalf("Stats().Hosts = %+v, want empty", hosts)
	}

	// Blocked peer gets 403 and no bridge config.
	blockPeer.Store(true)
	c2, _, resp2 := connect(t, addr, "CONNECT "+BridgeConfigHost+":443 HTTP/1.1\r\nHost: "+BridgeConfigHost+":443\r\n\r\n")
	c2.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("blocked peer BridgeConfig status = %d, want 403", resp2.StatusCode)
	}
}
