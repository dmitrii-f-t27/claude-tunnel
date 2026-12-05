package status

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"claude-tunnel/internal/proxy"
)

func TestTunnelAnyHTTPResponse(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer ts.Close()
	if err := Tunnel(context.Background(), ts.Client(), ts.URL); err != nil {
		t.Fatalf("404 must pass: %v", err)
	}
}

// TestNewClientUsesOnlyTheProxy checks that the status client goes
// through the proxy, and fails when the proxy is down although the
// target is reachable directly.
func TestNewClientUsesOnlyTheProxy(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	defer ts.Close()
	tlsCfg := ts.Client().Transport.(*http.Transport).TLSClientConfig

	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tsAddr := ts.Listener.Addr().String()
	go (&proxy.Server{
		AllowAddr: func(netip.Addr) bool { return true },
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, tsAddr)
		},
	}).Serve(pl)

	c := NewClient(pl.Addr().String())
	c.Transport.(*http.Transport).TLSClientConfig = tlsCfg
	if err := Tunnel(context.Background(), c, "https://127.0.0.1/"); err != nil {
		t.Fatalf("through proxy: %v", err)
	}

	pl.Close()
	if err := Tunnel(context.Background(), c, ts.URL); err == nil {
		t.Fatal("request succeeded with the proxy down")
	}
}

func TestExitIP(t *testing.T) {
	body := `{"ip": "203.0.113.7", "city": "Example City", "country": "XX"}`
	code := http.StatusOK
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
		io.WriteString(w, body)
	}))
	defer ts.Close()

	ip, country, err := ExitIP(context.Background(), ts.Client(), ts.URL)
	if err != nil || ip != "203.0.113.7" || country != "XX" {
		t.Fatalf("got %q %q %v", ip, country, err)
	}
	body = `{"country": "XX"}`
	if _, _, err := ExitIP(context.Background(), ts.Client(), ts.URL); err == nil {
		t.Fatal("missing ip accepted")
	}
	body, code = `{"ip": "1.1.1.1"}`, http.StatusTooManyRequests
	if _, _, err := ExitIP(context.Background(), ts.Client(), ts.URL); err == nil {
		t.Fatal("HTTP 429 accepted")
	}
}

func TestDirectBlocked(t *testing.T) {
	var asked string
	failing := func(ctx context.Context, network, addr string) (net.Conn, error) {
		asked = addr
		if _, ok := ctx.Deadline(); !ok {
			t.Error("no deadline on the direct dial")
		}
		return nil, errors.New("connection refused")
	}
	if !DirectBlocked(context.Background(), failing, DirectAddr) {
		t.Fatal("failed dial not reported as blocked")
	}
	if asked != "160.79.104.10:443" {
		t.Fatalf("dialed %q", asked)
	}
	working := func(ctx context.Context, network, addr string) (net.Conn, error) {
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}
	if DirectBlocked(context.Background(), working, DirectAddr) {
		t.Fatal("working dial reported as blocked")
	}
}

func TestClaudeCodeConfigured(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	if ClaudeCodeConfigured(path, "http://127.0.0.1:17890") {
		t.Fatal("missing file reported as configured")
	}
	os.WriteFile(path, []byte(`{"env":{"HTTPS_PROXY":"http://127.0.0.1:17890"}}`), 0o600)
	if !ClaudeCodeConfigured(path, "http://127.0.0.1:17890") {
		t.Fatal("configured file not detected")
	}
	os.WriteFile(path, []byte(`{"env":{"HTTPS_PROXY":"http://other:1"}}`), 0o600)
	if ClaudeCodeConfigured(path, "http://127.0.0.1:17890") {
		t.Fatal("foreign proxy reported as ours")
	}
}

type fakeRunner struct {
	t       *testing.T
	proxies map[string]string
}

func (f fakeRunner) Run(name string, args ...string) ([]byte, error) {
	if name != "/usr/sbin/networksetup" {
		f.t.Fatalf("unexpected command %s", name)
	}
	switch {
	case len(args) == 1 && args[0] == "-listallnetworkservices":
		return []byte("An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Off\nUSB LAN\n"), nil
	case len(args) == 2 && args[0] == "-getautoproxyurl":
		return []byte(f.proxies[args[1]]), nil
	}
	f.t.Fatalf("unexpected args %q", args)
	return nil, nil
}

func TestPACConfigured(t *testing.T) {
	const pacURL = "http://127.0.0.1:17891/proxy.pac"
	on := "URL: " + pacURL + "\nEnabled: Yes\n"
	cases := []struct {
		name    string
		proxies map[string]string
		want    bool
	}{
		{"all set", map[string]string{"Wi-Fi": on, "USB LAN": on}, true},
		{"one unset", map[string]string{"Wi-Fi": on, "USB LAN": "URL: (null)\nEnabled: No\n"}, false},
		{"one disabled", map[string]string{"Wi-Fi": on, "USB LAN": strings.Replace(on, "Yes", "No", 1)}, false},
		{"other url", map[string]string{"Wi-Fi": "URL: http://corp/p.pac\nEnabled: Yes\n", "USB LAN": on}, false},
	}
	for _, c := range cases {
		if got := PACConfigured(fakeRunner{t, c.proxies}, pacURL); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPACStates(t *testing.T) {
	const pacURL = "http://127.0.0.1:17891/proxy.pac"
	r := fakeRunner{t, map[string]string{
		"Wi-Fi":   "URL: " + pacURL + "\nEnabled: Yes\n",
		"USB LAN": "URL: http://corp.example/secret.pac\nEnabled: Yes\n",
	}}
	got, err := PACStates(r, pacURL)
	if err != nil {
		t.Fatal(err)
	}
	want := []ServicePAC{{"Wi-Fi", PACOurs}, {"USB LAN", PACOther}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %+v", got)
	}
	r.proxies["USB LAN"] = "URL: " + pacURL + "\nEnabled: No\n"
	got, _ = PACStates(r, pacURL)
	if got[1].State != PACNone {
		t.Fatalf("disabled ours = %q, want none", got[1].State)
	}
	if AllOurs(got) || AllOurs(nil) {
		t.Fatal("AllOurs")
	}
}

func TestInternetReachable(t *testing.T) {
	okDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		c2.Close()
		return c1, nil
	}
	if InternetReachable(context.Background(), okDial, nil) {
		t.Fatal("empty addrs should return false")
	}

	failDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("unreachable")
	}
	if InternetReachable(context.Background(), failDial, []string{"1.1.1.1:443", "8.8.8.8:443"}) {
		t.Fatal("all-failing addrs should return false")
	}

	var wg sync.WaitGroup
	wg.Add(1)
	slowCancelled := make(chan struct{})
	mixedDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "fast:443" {
			c1, c2 := net.Pipe()
			c2.Close()
			return c1, nil
		}
		<-ctx.Done()
		close(slowCancelled)
		wg.Done()
		return nil, ctx.Err()
	}

	start := time.Now()
	if !InternetReachable(context.Background(), mixedDial, []string{"hang:443", "fast:443"}) {
		t.Fatal("expected true when one probe succeeds")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("took %v waiting for fast success", d)
	}
	select {
	case <-slowCancelled:
	case <-time.After(time.Second):
		t.Fatal("hanging probe context was not cancelled")
	}
	wg.Wait()
}
