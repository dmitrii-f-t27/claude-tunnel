package bridge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"claude-tunnel/internal/proxy"
)

const testBridgeSecret = "test-bridge-secret-key-2026"

func TestConfigAndShareLinks(t *testing.T) {
	// DetectProviderName checks Yandex, VK, and fallback host.
	cases := map[string]string{
		"https://bba123.containers.yandexcloud.net": "Yandex Cloud",
		"https://relay.yandex.net/sub":              "Yandex Cloud",
		"https://bridge.yandex.ru":                  "Yandex Cloud",
		"https://node.ya.ru:8443":                   "Yandex Cloud",
		"https://my-yandex-vm.example.org":          "Yandex Cloud",
		"https://app.containers.vk.com":             "VK Cloud",
		"https://relay.vk.ru":                       "VK Cloud",
		"https://edge.mail.ru":                      "VK Cloud",
		"https://box.vkcs.ru":                       "VK Cloud",
		"https://svc.mcs.mail.ru":                   "VK Cloud",
		"https://node-vkcloud.example.org":          "VK Cloud",
		"https://relay.example.org:8443/v1":         "relay.example.org",
	}
	for raw, want := range cases {
		if got := DetectProviderName(raw); got != want {
			t.Errorf("DetectProviderName(%q) = %q, want %q", raw, got, want)
		}
	}

	// NormalizeURL accepts https/wss, strips trailing slash and fragment, preserves loopback host:port.
	normCases := []struct {
		raw  string
		want string
	}{
		{"https://a.yandexcloud.net/", "https://a.yandexcloud.net"},
		{"WSS://a.vkcs.ru/base/#secret", "https://a.vkcs.ru/base"},
		{"https://127.0.0.1:18443/", "https://127.0.0.1:18443"},
		{"https://[::1]:8443/path/", "https://[::1]:8443/path"},
		{"https://localhost:9443", "https://localhost:9443"},
	}
	for _, tc := range normCases {
		got, err := NormalizeURL(tc.raw)
		if err != nil || got != tc.want {
			t.Errorf("NormalizeURL(%q) = (%q, %v), want %q", tc.raw, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "http://a.example.org", "ws://a.example.org", "https:///nohost", "https://bad host"} {
		if _, err := NormalizeURL(bad); err == nil {
			t.Errorf("NormalizeURL(%q) unexpectedly succeeded", bad)
		}
	}

	sec1, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	sec2, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	if len(sec1) != 32 || sec1 == sec2 {
		t.Fatalf("GenerateSecret unexpected outputs: %q, %q", sec1, sec2)
	}

	// ParseInput: line format with comments + blank lines.
	lineInput := fmt.Sprintf(`
# comment line
https://a.yandexcloud.net/#%s
wss://b.vkcs.ru:8443/v#%s
`, testBridgeSecret, testBridgeSecret+"-vk")
	parsed, err := ParseInput(lineInput)
	if err != nil {
		t.Fatalf("ParseInput lines: %v", err)
	}
	if len(parsed) != 2 || parsed[0].Name != "Yandex Cloud" || parsed[1].Name != "VK Cloud" || !parsed[0].Enabled || !parsed[1].Enabled {
		t.Fatalf("unexpected parsed lines: %+v", parsed)
	}

	// ParseInput: single JSON & envelope JSON default Enabled = true when omitted.
	singleJSON := fmt.Sprintf(`{"url":"https://one.yandexcloud.net","secret":"%s"}`, testBridgeSecret)
	pSingle, err := ParseInput(singleJSON)
	if err != nil || len(pSingle) != 1 || !pSingle[0].Enabled || pSingle[0].Name != "Yandex Cloud" {
		t.Fatalf("ParseInput single JSON = (%+v, %v)", pSingle, err)
	}
	envJSON := fmt.Sprintf(`{"bridges":[{"url":"https://two.vk.ru","secret":"%s","enabled":false},{"url":"https://three.yandex.net","secret":"%s"}]}`, testBridgeSecret, testBridgeSecret)
	pEnv, err := ParseInput(envJSON)
	if err != nil || len(pEnv) != 2 || pEnv[0].Enabled || !pEnv[1].Enabled {
		t.Fatalf("ParseInput envelope = (%+v, %v)", pEnv, err)
	}

	// EncodeShareLink encodes only enabled bridges and embeds into multi-line text.
	shareLink, err := EncodeShareLink(pEnv)
	if err != nil {
		t.Fatal(err)
	}
	hintText := "BRIDGE_SECRET=demo\nClient link:\n" + shareLink + "\nDone.\n"
	pLink, err := ParseInput(hintText)
	if err != nil || len(pLink) != 1 || pLink[0].URL != "https://three.yandex.net" {
		t.Fatalf("ParseInput from multi-line hint = (%+v, %v)", pLink, err)
	}

	// Also accept standard URLEncoding with '=' padding.
	rawPart := strings.TrimPrefix(shareLink, "ctbridge://")
	decodedJSON, err := base64.RawURLEncoding.DecodeString(rawPart)
	if err != nil {
		t.Fatal(err)
	}
	paddedLink := "ctbridge://" + base64.URLEncoding.EncodeToString(decodedJSON)
	pPadded, err := ParseInput(paddedLink)
	if err != nil || len(pPadded) != 1 || pPadded[0].URL != "https://three.yandex.net" {
		t.Fatalf("ParseInput padded ctbridge:// = (%+v, %v)", pPadded, err)
	}

	// Invalid secret / missing #secret / raw clipboard input must never leak into error text.
	for _, bad := range []string{
		"https://a.example.org#short",
		"https://a.example.org",
		"my-private-clipboard-password",
		"https://a.example.org/my-private-clipboard-password",
		"my-private-clipboard-password://host#secret1234",
		"https://bad host/my-private-clipboard-password#secret1234",
		`[{"url":"https://a.example.org","secret":"bad secret value"}]`,
	} {
		_, err := ParseInput(bad)
		if err == nil {
			t.Errorf("ParseInput(%q) should fail", bad)
		} else if strings.Contains(err.Error(), "my-private-clipboard-password") {
			t.Errorf("ParseInput error leaked clipboard content: %v", err)
		}
	}

	// Merge deduplicates by normalized URL and overrides bundled entries.
	bundled := []Bridge{
		{Name: "Old", URL: "https://a.yandexcloud.net/", Secret: "old-secret-1234", Enabled: true},
		{Name: "VK", URL: "https://b.vkcs.ru", Secret: "vk-secret-12345", Enabled: true},
	}
	user := []Bridge{
		{Name: "New", URL: "wss://a.yandexcloud.net", Secret: "new-secret-1234", Enabled: false},
	}
	merged := Merge(bundled, user)
	if len(merged) != 2 || merged[0].Name != "New" || merged[0].Enabled || merged[0].Secret != "new-secret-1234" || merged[1].Name != "VK" {
		t.Fatalf("Merge unexpected: %+v", merged)
	}

	// SaveFile + LoadFile roundtrip and permissions.
	cfgPath := filepath.Join(t.TempDir(), FileName)
	if err := SaveFile(cfgPath, merged); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
		}
	}
	loaded, err := LoadFile(cfgPath)
	if err != nil || len(loaded) != 2 || loaded[0].Secret != "new-secret-1234" {
		t.Fatalf("LoadFile = (%+v, %v)", loaded, err)
	}
}

func testTLSConfigForServer(srv *httptest.Server) *tls.Config {
	cfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	cfg.MinVersion = tls.VersionTLS13
	return cfg
}

func TestWSConnFramesAndControl(t *testing.T) {
	serverErr := make(chan error, 1)
	pingSeen := make(chan struct{}, 2)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := AcceptWS(w, r)
		if err != nil {
			serverErr <- err
			return
		}
		defer ws.Close()
		ws.OnPing = func() {
			select {
			case pingSeen <- struct{}{}:
			default:
			}
		}

		// 1. Echo >100 KiB payload back to client.
		payload := make([]byte, 128*1024+37)
		if _, err := io.ReadFull(ws, payload); err != nil {
			serverErr <- fmt.Errorf("server ReadFull: %w", err)
			return
		}
		if _, err := ws.Write(payload); err != nil {
			serverErr <- fmt.Errorf("server Write: %w", err)
			return
		}

		// 2. Receive fragmented frame interleaved with Ping.
		fragGot := make([]byte, 11)
		if _, err := io.ReadFull(ws, fragGot); err != nil {
			serverErr <- fmt.Errorf("server read frag: %w", err)
			return
		}
		if string(fragGot) != "hello-world" {
			serverErr <- fmt.Errorf("frag got %q", fragGot)
			return
		}

		// 3. Wait for Close handshake -> Read returns io.EOF.
		var one [1]byte
		if _, err := ws.Read(one[:]); err != io.EOF {
			serverErr <- fmt.Errorf("expected io.EOF on close, got %v", err)
			return
		}
		serverErr <- nil
	}))
	defer srv.Close()

	tlsCfg := testTLSConfigForServer(srv)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ws, err := DialWS(ctx, srv.URL, "/ws", testBridgeSecret, tlsCfg)
	if err != nil {
		t.Fatalf("DialWS: %v", err)
	}
	defer ws.Close()

	big := make([]byte, 128*1024+37)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	if _, err := ws.Write(big); err != nil {
		t.Fatalf("client Write: %v", err)
	}
	got := make([]byte, len(big))
	if _, err := io.ReadFull(ws, got); err != nil {
		t.Fatalf("client ReadFull: %v", err)
	}
	if !bytes.Equal(got, big) {
		t.Fatal("roundtrip large payload mismatch")
	}

	// Send manually fragmented frame (FIN=0, op=0x2) + Ping + continuation (FIN=1, op=0x0).
	if err := writeTestMaskedFrame(ws, false, opBin, []byte("hello-")); err != nil {
		t.Fatal(err)
	}
	if err := ws.Ping([]byte("chk")); err != nil {
		t.Fatal(err)
	}
	if err := writeTestMaskedFrame(ws, true, opCont, []byte("world")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-pingSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("OnPing was not invoked")
	}

	if err := ws.Close(); err != nil {
		t.Fatalf("client Close: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server handler failed: %v", err)
	}

	// Unmasked client frame rejection & oversized frame limit.
	testUnmaskedAndOversizedRejected(t)
}

func writeTestMaskedFrame(ws *WSConn, fin bool, opcode byte, payload []byte) error {
	ws.writeMu.Lock()
	defer ws.writeMu.Unlock()
	var head [2]byte
	if fin {
		head[0] = 0x80
	}
	head[0] |= opcode & 0x0F
	head[1] = 0x80 | byte(len(payload))
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	buf := append(head[:], mask[:]...)
	for i, b := range payload {
		buf = append(buf, b^mask[i&3])
	}
	return writeAll(ws.raw, buf)
}

func testUnmaskedAndOversizedRejected(t *testing.T) {
	t.Helper()
	// 1. Server WSConn rejects unmasked client frame.
	c1, c2 := net.Pipe()
	srvWS := &WSConn{raw: c1, br: bufio.NewReader(c1), isClient: false}
	defer srvWS.Close()
	defer c2.Close()

	go func() {
		_, _ = c2.Write([]byte{0x82, 0x03, 'a', 'b', 'c'}) // MASK=0 from client!
		_, _ = io.Copy(io.Discard, c2)
	}()
	var out [8]byte
	if _, err := srvWS.Read(out[:]); err == nil {
		t.Fatal("expected error reading unmasked client frame")
	}

	// 2. Oversized >1 MiB frame rejected without large allocation.
	c3, c4 := net.Pipe()
	cliWS := &WSConn{raw: c3, br: bufio.NewReader(c3), isClient: true}
	defer cliWS.Close()
	defer c4.Close()

	go func() {
		var hdr [10]byte
		hdr[0] = 0x82
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(maxFrameSize+1))
		_, _ = c4.Write(hdr[:])
		_, _ = io.Copy(io.Discard, c4)
	}()
	if _, err := cliWS.Read(out[:]); err == nil {
		t.Fatal("expected error reading oversized frame")
	}
}

func TestBridgeEndToEndWithProxy(t *testing.T) {
	relay := &Relay{
		Secret:       testBridgeSecret,
		TrustProxy:   true,
		PingInterval: 100 * time.Millisecond,
		MatchTimeout: 4 * time.Second,
	}
	srv := httptest.NewTLSServer(relay.Handler())
	defer srv.Close()
	tlsCfg := testTLSConfigForServer(srv)

	// Start local TCP echo upstream target.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoAddr := echoLn.Addr().String()

	var blockPeer atomic.Bool
	ps := &proxy.Server{
		AllowAddr: func(netip.Addr) bool { return true },
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, echoAddr)
		},
		AllowPeer: func(ip string) bool {
			if ip == "203.0.113.42" && blockPeer.Load() {
				return false
			}
			return true
		},
	}

	changed := make(chan struct{}, 32)
	pool := NewProviderPool(
		func(c net.Conn) { ps.ServeConn(c) },
		func() {
			select {
			case changed <- struct{}{}:
			default:
			}
		},
		nil,
		tlsCfg,
	)
	defer pool.Close()

	liveBridge := Bridge{
		Name:    "Yandex Cloud",
		URL:     srv.URL,
		Secret:  testBridgeSecret,
		Enabled: true,
	}
	pool.SetBridges([]Bridge{liveBridge})

	// Wait until all 4 warm standby connections are ready.
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer waitCancel()
	for {
		sts := pool.Status()
		if len(sts) == 1 && sts[0].Ready >= DefaultStandbyPerBridge && sts[0].Connected {
			break
		}
		select {
		case <-changed:
		case <-waitCtx.Done():
			t.Fatalf("timed out waiting for provider standby pool: %+v", pool.Status())
		}
	}

	// Dead port to force race fallback in ClientDialer.Dial.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadURL := "https://" + deadLn.Addr().String()
	_ = deadLn.Close()

	dialer := NewClientDialer(tlsCfg)
	dialer.SetBridges([]Bridge{
		{Name: "Dead", URL: deadURL, Secret: testBridgeSecret, Enabled: true},
		liveBridge,
	})
	if !dialer.HasEnabled() || len(dialer.EnabledSummary()) != 2 {
		t.Fatalf("unexpected dialer summary: %v", dialer.EnabledSummary())
	}

	// 1. E2E race through ClientDialer -> Relay -> ProviderPool -> proxy.Server -> echo.
	conn, wonName, err := dialer.Dial(waitCtx)
	if err != nil {
		t.Fatalf("ClientDialer.Dial: %v", err)
	}
	if wonName != "Yandex Cloud" {
		t.Fatalf("wonName = %q, want Yandex Cloud", wonName)
	}
	defer conn.Close()

	if _, err := io.WriteString(conn, "CONNECT 160.79.104.10:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT via bridge = (%v, %v)", resp, err)
	}
	msg := "hello-through-bridge"
	if _, err := io.WriteString(conn, msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != msg {
		t.Fatalf("echo via bridge = (%q, %v)", buf, err)
	}
	_ = conn.Close()

	// 2. Verify X-Forwarded-For real client IP reaches proxy.Server & triggers AllowPeer block.
	xffConn := dialWSWithXFF(t, srv.URL, testBridgeSecret, "203.0.113.42", tlsCfg)
	if _, err := io.WriteString(xffConn, "CONNECT 160.79.104.10:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	brXFF := bufio.NewReader(xffConn)
	respXFF, err := http.ReadResponse(brXFF, &http.Request{Method: http.MethodConnect})
	if err != nil || respXFF.StatusCode != 200 {
		t.Fatalf("XFF CONNECT = (%v, %v)", respXFF, err)
	}
	_ = xffConn.Close()

	var seenXFF bool
	for _, p := range ps.Stats().Peers {
		if p.IP == "203.0.113.42" {
			seenXFF = true
			break
		}
	}
	if !seenXFF {
		t.Fatalf("expected PeerStats.IP == 203.0.113.42, got %+v", ps.Stats().Peers)
	}

	// Enable block for 203.0.113.42 and verify 403 rejection.
	blockPeer.Store(true)
	blkConn := dialWSWithXFF(t, srv.URL, testBridgeSecret, "203.0.113.42", tlsCfg)
	defer blkConn.Close()
	if _, err := io.WriteString(blkConn, "CONNECT 160.79.104.10:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	respBlk, err := http.ReadResponse(bufio.NewReader(blkConn), &http.Request{Method: http.MethodConnect})
	if err != nil || respBlk.StatusCode != http.StatusForbidden {
		t.Fatalf("blocked peer CONNECT status = (%v, %v), want 403", respBlk, err)
	}

	// 3. Bad secret must fail with 401.
	if _, err := DialWS(waitCtx, srv.URL, "/v1/connect", "wrong-secret-key-2026", tlsCfg); err == nil {
		t.Fatal("expected DialWS with wrong secret to fail")
	}
}

func dialWSWithXFF(t *testing.T, baseURL, secret, xff string, tlsCfg *tls.Config) *WSConn {
	t.Helper()
	u, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	cfg := tlsCfg.Clone()
	cfg.ServerName = u.Hostname()
	tlsConn := tls.Client(raw, cfg)
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	wsKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	req := fmt.Sprintf(
		"GET /v1/connect HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nAuthorization: Bearer %s\r\nX-Forwarded-For: %s\r\n\r\n",
		u.Host, wsKey, secret, xff,
	)
	if err := writeAll(tlsConn, []byte(req)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(tlsConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("XFF WS upgrade = (%v, %v)", resp, err)
	}
	h := sha1.New()
	_, _ = io.WriteString(h, wsKey+wsGUID)
	wantAccept := base64.StdEncoding.EncodeToString(h.Sum(nil))
	if resp.Header.Get("Sec-WebSocket-Accept") != wantAccept {
		t.Fatalf("unexpected Sec-WebSocket-Accept")
	}
	return &WSConn{raw: tlsConn, br: br, isClient: true}
}

func TestProviderPoolConcurrentLifecycle(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadURL := "https://" + ln.Addr().String()
	_ = ln.Close()

	pool := NewProviderPool(nil, func() {}, nil, nil)
	b1 := Bridge{Name: "B1", URL: deadURL, Secret: testBridgeSecret, Enabled: true}
	b2 := Bridge{Name: "B2", URL: deadURL, Secret: testBridgeSecret + "-2", Enabled: false}

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				if (id+i)%2 == 0 {
					pool.SetBridges([]Bridge{b1})
				} else {
					pool.SetBridges([]Bridge{b1, b2})
				}
				_ = pool.Status()
				_ = pool.Bridges()
			}
		}(g)
	}
	for g := 0; g < 2; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 16; i++ {
				_ = pool.Status()
				_ = pool.Bridges()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		pool.Close()
	}()
	wg.Wait()

	// Calling SetBridges or Close after Close must be a safe no-op.
	pool.SetBridges([]Bridge{b1})
	pool.Close()
	if got := pool.Status(); len(got) != 0 {
		t.Fatalf("Status after Close = %+v, want empty or non-panicking snapshot", got)
	}
}
