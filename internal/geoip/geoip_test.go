package geoip

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestExtractPublicIP(t *testing.T) {
	cases := []struct {
		name    string
		curAddr string
		addrs   []string
		want    string
	}{
		{"curAddr public", "203.0.113.10:41641", []string{"192.168.1.2:41641", "198.51.100.20:41641"}, "203.0.113.10"},
		{"curAddr private falls back to v4 over v6", "192.168.1.5:41641", []string{"[2001:db8::1]:41641", "100.64.0.1:41641", "198.51.100.20:41641"}, "198.51.100.20"},
		{"rejects private CGNAT loopback ULA", "", []string{"127.0.0.1:1", "10.0.0.1:1", "172.16.0.1:1", "192.168.0.1:1", "100.64.0.1:1", "[fd7a:115c:a1e0::1]:1", "[fe80::1]:1"}, ""},
		{"uses public v6 when no public v4", "", []string{"10.0.0.1:1", "[2606:4700:4700::1111]:41641"}, "2606:4700:4700::1111"},
		{"raw IP without port", "203.0.113.10", nil, "203.0.113.10"},
	}
	for _, tc := range cases {
		if got := ExtractPublicIP(tc.curAddr, tc.addrs); got != tc.want {
			t.Errorf("%s: ExtractPublicIP(%q, %v) = %q, want %q", tc.name, tc.curAddr, tc.addrs, got, tc.want)
		}
	}
	if !IsPublicIP("203.0.113.42") || !IsPublicIP("2606:4700:4700::1111") {
		t.Error("expected public IPv4/IPv6 to be accepted by IsPublicIP")
	}
	for _, bad := range []string{"", "10.0.0.1", "100.64.0.1", "127.0.0.1", "fd7a:115c:a1e0::1", "not-an-ip"} {
		if IsPublicIP(bad) {
			t.Errorf("IsPublicIP(%q) = true, want false", bad)
		}
	}
}

func TestFlagCountryAndDERP(t *testing.T) {
	if got := Flag("br"); got != "🇧🇷" {
		t.Errorf("Flag(br) = %q", got)
	}
	if got := Flag("US"); got != "🇺🇸" {
		t.Errorf("Flag(US) = %q", got)
	}
	if got := Flag("1A"); got != "" {
		t.Errorf("Flag(1A) = %q, want empty", got)
	}
	if got := CountryRU("br"); got != "Бразилия" {
		t.Errorf("CountryRU(br) = %q", got)
	}
	if got := CountryRU("zz"); got != "ZZ" {
		t.Errorf("CountryRU(zz) = %q, want ZZ", got)
	}
	info, ok := DERPLocation("SAO")
	if !ok || info.CountryCode != "BR" || info.CountryName != "Бразилия" || info.City != "Сан-Паулу" || info.Flag != "🇧🇷" || info.Source != "derp" {
		t.Errorf("DERPLocation(SAO) = %+v, %v", info, ok)
	}
	if _, ok := DERPLocation("unknown"); ok {
		t.Error("unknown DERP matched")
	}
}

func TestResolverAsyncCachingBackoffAndClose(t *testing.T) {
	var hits atomic.Int32
	var failMode atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if failMode.Load() {
			http.Error(w, "rate limit", http.StatusTooManyRequests)
			return
		}
		switch r.URL.Path {
		case "/json":
			io.WriteString(w, `{"ip":"203.0.113.1","city":"Sao Paulo","region":"SP","country":"BR","org":"AS123 Example"}`)
		case "/203.0.113.10/json":
			io.WriteString(w, `{"ip":"203.0.113.10","city":"Florianopolis","region":"SC","country":"BR","org":"AS456 Net"}`)
		case "/198.51.100.20/json":
			io.WriteString(w, `{"ip":"198.51.100.20","city":"Frankfurt","region":"HE","country":"DE","org":"AS789"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var nowMu sync.Mutex
	curNow := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	updated := make(chan struct{}, 16)

	res := NewResolver()
	res.Client = srv.Client()
	res.BaseURL = srv.URL
	res.Now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curNow
	}
	res.OnUpdate = func() {
		select {
		case updated <- struct{}{}:
		default:
		}
	}
	defer res.Close()

	// Coalesce concurrent misses for same IP.
	for i := 0; i < 5; i++ {
		if _, ok := res.Lookup("203.0.113.10"); ok {
			t.Fatal("initial lookup unexpectedly synchronous hit")
		}
	}
	select {
	case <-updated:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async GeoIP update")
	}
	if h := hits.Load(); h != 1 {
		t.Fatalf("coalesced hits = %d, want 1", h)
	}

	info, ok := res.Lookup("203.0.113.10")
	if !ok || info.CountryCode != "BR" || info.CountryName != "Бразилия" || info.City != "Florianopolis" || info.Flag != "🇧🇷" || info.Source != "geoip" {
		t.Fatalf("cached info = %+v, ok=%v", info, ok)
	}

	// Self lookup.
	if _, ok := res.LookupSelf(); ok {
		t.Fatal("initial LookupSelf hit")
	}
	select {
	case <-updated:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for self GeoIP update")
	}
	selfInfo, ok := res.LookupSelf()
	if !ok || selfInfo.IP != "203.0.113.1" || selfInfo.CountryCode != "BR" {
		t.Fatalf("selfInfo = %+v, ok=%v", selfInfo, ok)
	}
	snapSelf, snapPeers := res.Snapshot()
	if snapSelf == nil || snapSelf.IP != "203.0.113.1" || snapPeers["203.0.113.10"].City != "Florianopolis" {
		t.Fatalf("Snapshot mismatch: self=%+v peers=%+v", snapSelf, snapPeers)
	}

	// Negative backoff for 2 minutes.
	failMode.Store(true)
	prevHits := hits.Load()
	if _, ok := res.Lookup("198.51.100.20"); ok {
		t.Fatal("expected miss on 198.51.100.20")
	}
	deadline := time.Now().Add(2 * time.Second)
	for hits.Load() == prevHits && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	// Poll until inflight clears.
	for time.Now().Before(deadline) {
		res.mu.Lock()
		inf := res.inflight["198.51.100.20"]
		res.mu.Unlock()
		if !inf {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Within 2m backoff, Lookup does not trigger another HTTP request.
	if _, ok := res.Lookup("198.51.100.20"); ok {
		t.Fatal("failed lookup returned ok")
	}
	if got := hits.Load(); got != prevHits+1 {
		t.Fatalf("negative backoff did not prevent immediate retry: hits=%d, want %d", got, prevHits+1)
	}

	// Private/invalid IPs are ignored without hitting server.
	if _, ok := res.Lookup("100.64.0.1"); ok {
		t.Fatal("CGNAT IP returned ok")
	}
	if _, ok := res.Lookup("127.0.0.1"); ok {
		t.Fatal("loopback IP returned ok")
	}
	if got := hits.Load(); got != prevHits+1 {
		t.Fatalf("invalid IPs triggered HTTP hits")
	}

	// Advance clock > 2m and succeed.
	failMode.Store(false)
	nowMu.Lock()
	curNow = curNow.Add(3 * time.Minute)
	nowMu.Unlock()
	if _, ok := res.Lookup("198.51.100.20"); ok {
		t.Fatal("expected miss after backoff expiry")
	}
	select {
	case <-updated:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for retry GeoIP update")
	}
	deInfo, ok := res.Lookup("198.51.100.20")
	if !ok || deInfo.CountryCode != "DE" || deInfo.CountryName != "Германия" {
		t.Fatalf("deInfo = %+v, ok=%v", deInfo, ok)
	}

	// Cache bound at 256 entries.
	for i := 0; i < 270; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i%250)
		if i >= 250 {
			ip = fmt.Sprintf("198.51.100.%d", i)
		}
		res.mu.Lock()
		if _, exists := res.cache[ip]; !exists && len(res.cache) >= maxCacheSize {
			res.evictOldestLocked(curNow, peerCacheTTL)
		}
		res.cache[ip] = cacheEntry{info: Info{IP: ip, CountryCode: "US"}, ok: true, at: curNow}
		res.mu.Unlock()
	}
	res.mu.Lock()
	sz := len(res.cache)
	res.mu.Unlock()
	if sz > maxCacheSize {
		t.Fatalf("cache len = %d, want <= %d", sz, maxCacheSize)
	}
}

func TestResolverZeroValueSafe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"ip":"203.0.113.5","country":"JP","city":"Tokyo"}`)
	}))
	defer srv.Close()

	done := make(chan struct{}, 1)
	r := &Resolver{
		Client:   srv.Client(),
		BaseURL:  srv.URL,
		OnUpdate: func() { done <- struct{}{} },
	}
	defer r.Close()
	r.Lookup("203.0.113.5")
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("zero-value Resolver did not complete lookup")
	}
	info, ok := r.Lookup("203.0.113.5")
	if !ok || info.CountryName != "Япония" {
		t.Fatalf("info = %+v, ok=%v", info, ok)
	}
	var nilRes *Resolver
	nilRes.Close()
	if _, ok := nilRes.Lookup("203.0.113.5"); ok {
		t.Fatal("nil Resolver returned ok")
	}
	if _, ok := nilRes.LookupSelf(); ok {
		t.Fatal("nil Resolver LookupSelf returned ok")
	}
	if s, m := nilRes.Snapshot(); s != nil || m != nil {
		t.Fatal("nil Resolver Snapshot non-nil")
	}
	_ = strings.TrimSpace("")
}
