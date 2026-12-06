package forward

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func dialTo(addr string) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
}

func startForwarder(t *testing.T, f *Forwarder) string {
	t.Helper()
	l := listen(t)
	go f.Serve(l)
	return l.Addr().String()
}

func TestEchoThroughStubDialer(t *testing.T) {
	up := listen(t)
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(c)
		}
	}()
	addr := startForwarder(t, &Forwarder{Dial: dialTo(up.Addr().String())})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	for _, msg := range []string{"abc", "second message"} {
		if _, err := io.WriteString(c, msg); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatal(err)
		}
		if string(buf) != msg {
			t.Fatalf("got %q, want %q", buf, msg)
		}
	}
}

func TestDialErrorClosesConnection(t *testing.T) {
	addr := startForwarder(t, &Forwarder{Dial: func(context.Context) (net.Conn, error) {
		return nil, errors.New("tunnel down")
	}})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Read(make([]byte, 1))
	if n != 0 || err == nil {
		t.Fatalf("read n=%d err=%v, want closed connection", n, err)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("connection was not closed; read timed out")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("close took %v", time.Since(start))
	}
}

func TestHalfClose(t *testing.T) {
	up := listen(t)
	go func() {
		c, err := up.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		data, _ := io.ReadAll(c)
		io.WriteString(c, "got:"+string(data)+"|tail")
	}()
	addr := startForwarder(t, &Forwarder{Dial: dialTo(up.Addr().String())})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, "request"); err != nil {
		t.Fatal(err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "got:request|tail" {
		t.Fatalf("got %q", rest)
	}
}

func readHTTPStatus(t *testing.T, br *bufio.Reader) int {
	t.Helper()
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestSmartForwardSplitAndLiveToggle(t *testing.T) {
	tunnelUp := listen(t)
	go func() {
		for {
			c, err := tunnelUp.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				buf, _ := io.ReadAll(br)
				io.WriteString(c, "TUNNEL:"+string(buf))
			}(c)
		}
	}()

	directUp := listen(t)
	go func() {
		for {
			c, err := directUp.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf, _ := io.ReadAll(c)
				io.WriteString(c, "DIRECT:"+string(buf))
			}(c)
		}
	}()

	var useTunnel atomic.Bool
	useTunnel.Store(true)
	addr := startForwarder(t, &Forwarder{
		Dial: dialTo(tunnelUp.Addr().String()),
		ShouldTunnel: func(_ net.Addr, host string) bool {
			return useTunnel.Load()
		},
		AllowDirectAddr: func(a netip.Addr) bool {
			return a == netip.MustParseAddr("198.51.100.10")
		},
		DirectDial: func(ctx context.Context, network, gotAddr string) (net.Conn, error) {
			if gotAddr != "198.51.100.10:443" {
				t.Errorf("DirectDial addr = %q, want 198.51.100.10:443", gotAddr)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, directUp.Addr().String())
		},
	})

	roundTrip := func(payload string) string {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, "CONNECT 198.51.100.10:443 HTTP/1.1\r\nHost: 198.51.100.10:443\r\n\r\n")
		br := bufio.NewReader(c)
		if code := readHTTPStatus(t, br); code != 200 {
			t.Fatalf("status = %d, want 200", code)
		}
		io.WriteString(c, payload)
		_ = c.(*net.TCPConn).CloseWrite()
		out, err := io.ReadAll(br)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}

	if got := roundTrip("hello"); got != "TUNNEL:hello" {
		t.Fatalf("tunnel = %q, want TUNNEL:hello", got)
	}
	useTunnel.Store(false)
	if got := roundTrip("world"); got != "DIRECT:world" {
		t.Fatalf("direct = %q, want DIRECT:world", got)
	}
	useTunnel.Store(true)
	if got := roundTrip("again"); got != "TUNNEL:again" {
		t.Fatalf("tunnel again = %q, want TUNNEL:again", got)
	}
}

func TestSmartForwardTunnelFailClosed(t *testing.T) {
	var directCalled atomic.Bool
	addr := startForwarder(t, &Forwarder{
		Dial: func(context.Context) (net.Conn, error) {
			return nil, errors.New("tunnel down")
		},
		ShouldTunnel: func(net.Addr, string) bool { return true },
		DirectDial: func(context.Context, string, string) (net.Conn, error) {
			directCalled.Store(true)
			return nil, errors.New("must not be called")
		},
	})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "CONNECT 198.51.100.10:443 HTTP/1.1\r\nHost: 198.51.100.10:443\r\n\r\n")
	buf, err := io.ReadAll(c)
	if len(buf) != 0 || err != nil {
		t.Fatalf("expected immediate EOF on tunnel failure, got %q err=%v", buf, err)
	}
	if directCalled.Load() {
		t.Fatal("DirectDial was called when ShouldTunnel returned true")
	}
}

func TestSmartForwardDirectSSRFAndBadRequests(t *testing.T) {
	var directCalled atomic.Bool
	addr := startForwarder(t, &Forwarder{
		Dial: func(context.Context) (net.Conn, error) {
			return nil, errors.New("should not dial tunnel")
		},
		ShouldTunnel: func(net.Addr, string) bool { return false },
		DirectDial: func(context.Context, string, string) (net.Conn, error) {
			directCalled.Store(true)
			return nil, errors.New("must not reach direct dial")
		},
	})
	cases := []struct {
		name string
		req  string
		want int
	}{
		{"SSRF loopback", "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n", 403},
		{"SSRF loopback non-443", "CONNECT 127.0.0.1:8443 HTTP/1.1\r\nHost: 127.0.0.1:8443\r\n\r\n", 403},
		{"SSRF RFC1918", "CONNECT 10.0.0.1:443 HTTP/1.1\r\nHost: 10.0.0.1:443\r\n\r\n", 403},
		{"method not allowed", "GET http://198.51.100.10/ HTTP/1.1\r\nHost: 198.51.100.10\r\n\r\n", 405},
		{"bad host", "CONNECT :443 HTTP/1.1\r\nHost: :443\r\n\r\n", 400},
		{"invalid port zero", "CONNECT 198.51.100.10:0 HTTP/1.1\r\nHost: 198.51.100.10:0\r\n\r\n", 403},
	}
	for _, tc := range cases {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, tc.req)
		code := readHTTPStatus(t, bufio.NewReader(c))
		c.Close()
		if code != tc.want {
			t.Errorf("%s: status = %d, want %d", tc.name, code, tc.want)
		}
	}
	if directCalled.Load() {
		t.Fatal("DirectDial called for blocked/invalid requests")
	}

	// Oversized header closes connection without hanging.
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "CONNECT 198.51.100.10:443 HTTP/1.1\r\nX-Pad: "+strings.Repeat("a", maxHeaderBytes)+"\r\n\r\n")
	n, err := c.Read(make([]byte, 1))
	if n != 0 || err == nil {
		t.Fatalf("oversized header: n=%d err=%v, want closed", n, err)
	}
}

func TestSmartForwardEarlyPipelinedBytes(t *testing.T) {
	tunnelUp := listen(t)
	go func() {
		for {
			c, err := tunnelUp.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				rest, _ := io.ReadAll(br)
				io.WriteString(c, "TUN-PIPE:"+string(rest))
			}(c)
		}
	}()

	directUp := listen(t)
	go func() {
		for {
			c, err := directUp.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				rest, _ := io.ReadAll(c)
				io.WriteString(c, "DIR-PIPE:"+string(rest))
			}(c)
		}
	}()

	var useTunnel atomic.Bool
	addr := startForwarder(t, &Forwarder{
		Dial: dialTo(tunnelUp.Addr().String()),
		ShouldTunnel: func(net.Addr, string) bool {
			return useTunnel.Load()
		},
		AllowDirectAddr: func(a netip.Addr) bool {
			return a == netip.MustParseAddr("198.51.100.10")
		},
		DirectDial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, directUp.Addr().String())
		},
	})

	for _, tc := range []struct {
		tunnel bool
		want   string
	}{
		{true, "TUN-PIPE:EARLY_DATA"},
		{false, "DIR-PIPE:EARLY_DATA"},
	} {
		useTunnel.Store(tc.tunnel)
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, "CONNECT 198.51.100.10:443 HTTP/1.1\r\nHost: 198.51.100.10:443\r\n\r\nEARLY_DATA")
		_ = c.(*net.TCPConn).CloseWrite()
		br := bufio.NewReader(c)
		if code := readHTTPStatus(t, br); code != 200 {
			t.Fatalf("tunnel=%v status=%d", tc.tunnel, code)
		}
		got, err := io.ReadAll(br)
		c.Close()
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != tc.want {
			t.Fatalf("tunnel=%v pipelined = %q, want %q", tc.tunnel, got, tc.want)
		}
	}
}

func TestSmartForwardNon443Ports(t *testing.T) {
	directUp := listen(t)
	go func() {
		for {
			c, err := directUp.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf, _ := io.ReadAll(c)
				io.WriteString(c, "DIRECT8443:"+string(buf))
			}(c)
		}
	}()

	var useTunnel atomic.Bool
	var tunnelDialCalled atomic.Bool
	var gotDirectAddr atomic.Value

	addr := startForwarder(t, &Forwarder{
		Dial: func(ctx context.Context) (net.Conn, error) {
			tunnelDialCalled.Store(true)
			return nil, errors.New("tunnel dial should not be called on non-443")
		},
		ShouldTunnel: func(net.Addr, string) bool {
			return useTunnel.Load()
		},
		AllowDirectAddr: func(a netip.Addr) bool {
			return a == netip.MustParseAddr("198.51.100.10")
		},
		DirectDial: func(ctx context.Context, network, targetAddr string) (net.Conn, error) {
			gotDirectAddr.Store(targetAddr)
			var d net.Dialer
			return d.DialContext(ctx, network, directUp.Addr().String())
		},
	})

	// 1. Tunneled non-443 port must remain blocked with 403.
	useTunnel.Store(true)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "CONNECT 198.51.100.10:8443 HTTP/1.1\r\nHost: 198.51.100.10:8443\r\n\r\n")
	code := readHTTPStatus(t, bufio.NewReader(c))
	c.Close()
	if code != 403 {
		t.Fatalf("tunneled :8443 status = %d, want 403", code)
	}
	if tunnelDialCalled.Load() {
		t.Fatal("tunnel dial called on non-443 port")
	}

	// 2. Direct SSRF loopback on non-443 port must remain blocked with 403.
	useTunnel.Store(false)
	c, err = net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "CONNECT 127.0.0.1:8443 HTTP/1.1\r\nHost: 127.0.0.1:8443\r\n\r\n")
	code = readHTTPStatus(t, bufio.NewReader(c))
	c.Close()
	if code != 403 {
		t.Fatalf("SSRF :8443 status = %d, want 403", code)
	}

	// 3. Direct non-443 port on public IP succeeds and preserves target port.
	c, err = net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "CONNECT 198.51.100.10:8443 HTTP/1.1\r\nHost: 198.51.100.10:8443\r\n\r\n")
	br := bufio.NewReader(c)
	if code := readHTTPStatus(t, br); code != 200 {
		c.Close()
		t.Fatalf("direct :8443 status = %d, want 200", code)
	}
	io.WriteString(c, "hi")
	_ = c.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(br)
	c.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "DIRECT8443:hi" {
		t.Fatalf("direct :8443 body = %q, want DIRECT8443:hi", got)
	}
	if da, _ := gotDirectAddr.Load().(string); da != "198.51.100.10:8443" {
		t.Fatalf("DirectDial addr = %q, want 198.51.100.10:8443", da)
	}
}
