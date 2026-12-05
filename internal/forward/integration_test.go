package forward

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"claude-tunnel/internal/proxy"
)

// TestLoopbackChain runs the full chain without Tailscale:
// HTTP client (Proxy=forwarder) -> forwarder -> proxy.Server -> TLS server.
func TestLoopbackChain(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "hello from "+r.Host)
	}))
	defer ts.Close()
	tsAddr := ts.Listener.Addr().String()

	// Server side: proxy on loopback; port 443 maps to the test server.
	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ps := &proxy.Server{
		AllowAddr: func(a netip.Addr) bool { return a.IsLoopback() },
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != "127.0.0.1:443" {
				t.Errorf("proxy dial %q", addr)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, tsAddr)
		},
	}
	go ps.Serve(pl)
	proxyAddr := pl.Addr().String()

	// Client side: forwarder whose tunnel dial goes to the proxy.
	fl := listen(t)
	go (&Forwarder{Dial: dialTo(proxyAddr)}).Serve(fl)

	tr := ts.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: fl.Addr().String()})
	tr.DisableKeepAlives = true
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}

	resp, err := client.Get("https://127.0.0.1/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello from 127.0.0.1" {
		t.Fatalf("body %q", body)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits %d, want 1", hits.Load())
	}

	// Stop the proxy: the client must fail, and nothing reaches the
	// server by another path.
	pl.Close()
	if _, err := client.Get("https://127.0.0.1/"); err == nil {
		t.Fatal("request succeeded with the proxy stopped")
	}
	if hits.Load() != 1 {
		t.Fatalf("hits %d after proxy stop, want 1 (a direct path exists)", hits.Load())
	}
}

// TestSmartLoopbackChain verifies per-connection tunnel vs direct routing over
// real TLS connections through proxy.Server on the tunnel path and DirectDial
// on the direct path.
func TestSmartLoopbackChain(t *testing.T) {
	var tunnelHits, directHits atomic.Int32
	tsTunnel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tunnelHits.Add(1)
		io.WriteString(w, "via-tunnel")
	}))
	defer tsTunnel.Close()

	tsDirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		io.WriteString(w, "via-direct")
	}))
	defer tsDirect.Close()

	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ps := &proxy.Server{
		AllowAddr: func(a netip.Addr) bool { return a == netip.MustParseAddr("198.51.100.1") },
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, tsTunnel.Listener.Addr().String())
		},
	}
	go ps.Serve(pl)
	defer pl.Close()

	var tunnelFlag atomic.Bool
	tunnelFlag.Store(true)
	fl := listen(t)
	go (&Forwarder{
		Dial: dialTo(pl.Addr().String()),
		ShouldTunnel: func(net.Addr, string) bool {
			return tunnelFlag.Load()
		},
		AllowDirectAddr: func(a netip.Addr) bool { return a == netip.MustParseAddr("198.51.100.1") },
		DirectDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, tsDirect.Listener.Addr().String())
		},
	}).Serve(fl)

	tr := tsTunnel.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: fl.Addr().String()})
	tr.DisableKeepAlives = true
	tr.TLSClientConfig.InsecureSkipVerify = true
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}

	get := func() string {
		resp, err := client.Get("https://198.51.100.1/")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return string(b)
	}

	if got := get(); got != "via-tunnel" {
		t.Fatalf("tunnel path = %q, want via-tunnel", got)
	}
	tunnelFlag.Store(false)
	if got := get(); got != "via-direct" {
		t.Fatalf("direct path = %q, want via-direct", got)
	}
	if tunnelHits.Load() != 1 || directHits.Load() != 1 {
		t.Fatalf("hits tunnel=%d direct=%d, want 1/1", tunnelHits.Load(), directHits.Load())
	}

	// Tunnel down + ShouldTunnel=true must fail closed.
	pl.Close()
	tunnelFlag.Store(true)
	if _, err := client.Get("https://198.51.100.1/"); err == nil {
		t.Fatal("request succeeded with tunnel down")
	}
	if directHits.Load() != 1 {
		t.Fatalf("directHits = %d, want 1 (fail-closed violated)", directHits.Load())
	}
}
