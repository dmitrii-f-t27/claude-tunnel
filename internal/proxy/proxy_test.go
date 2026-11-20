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
