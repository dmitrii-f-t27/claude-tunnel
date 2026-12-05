package pac

import (
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"claude-tunnel/internal/config"
)

func TestTextContainsEveryDomain(t *testing.T) {
	text := Text(config.ClientProxyAddr, config.ClaudeDomains())
	for _, d := range config.ClaudeDomains() {
		if !strings.Contains(text, `host == "`+d+`"`) {
			t.Errorf("no equality test for %s", d)
		}
		if !strings.Contains(text, `dnsDomainIs(host, ".`+d+`")`) {
			t.Errorf("no subdomain test for %s", d)
		}
	}
	if strings.Contains(text, "dnsResolve") {
		t.Fatal("PAC must never call dnsResolve")
	}
}

func TestClaudeBranchIsFirstAndFailClosed(t *testing.T) {
	text := Text(config.ClientProxyAddr, config.ClaudeDomains())
	start := strings.Index(text, "if (host ==")
	if start < 0 {
		t.Fatal("no Claude branch")
	}
	end := strings.Index(text[start:], "}")
	if end < 0 {
		t.Fatal("unterminated Claude branch")
	}
	branch := text[start : start+end]
	if n := strings.Count(branch, "return"); n != 1 {
		t.Fatalf("Claude branch has %d returns, want 1:\n%s", n, branch)
	}
	if strings.Contains(branch, "DIRECT") {
		t.Fatalf("Claude branch contains DIRECT:\n%s", branch)
	}
	if !strings.Contains(branch, `return "PROXY 127.0.0.1:17890";`) {
		t.Fatalf("Claude branch does not return fail-closed proxy:\n%s", branch)
	}
	for _, d := range []string{"orca.dev", "onorca.dev"} {
		if !strings.Contains(branch, `host == "`+d+`"`) || !strings.Contains(branch, `dnsDomainIs(host, ".`+d+`")`) {
			t.Fatalf("fail-closed branch missing %s:\n%s", d, branch)
		}
	}
	// Claude branch must come before scheme/local checks.
	if schemeIdx := strings.Index(text, `scheme != "https:"`); schemeIdx < 0 || schemeIdx < start {
		t.Fatalf("scheme check (%d) must follow Claude branch (%d)", schemeIdx, start)
	}
	// Public HTTPS/WSS fallback uses PROXY <addr>; DIRECT at the end.
	wantFallback := `return "PROXY 127.0.0.1:17890; DIRECT";`
	trimmed := strings.TrimSpace(text)
	if !strings.HasSuffix(trimmed, wantFallback+"\n}") && !strings.Contains(trimmed, wantFallback) {
		t.Fatalf("missing public fallback %q in:\n%s", wantFallback, text)
	}
	// Bypass rules present for non-HTTPS/WSS, local hostnames, and private IPv4/IPv6.
	for _, needle := range []string{
		`scheme != "https:"`,
		`url.substring(0, 4).toLowerCase() != "wss:"`,
		`isPlainHostName(host)`,
		`host == "localhost"`,
		`dnsDomainIs(host, ".localhost")`,
		`dnsDomainIs(host, ".local")`,
		`dnsDomainIs(host, ".ts.net")`,
		`a == 127`,
		`a == 10`,
		`a == 192 && b == 168`,
		`a == 169 && b == 254`,
		`a == 172 && b >= 16 && b <= 31`,
		`a == 100 && b >= 64 && b <= 127`,
		`h6 == "::1"`,
		`h6.substring(0, 2) == "fc"`,
		`h6.substring(0, 2) == "fd"`,
		`h6.substring(0, 5) == "fe80:"`,
		`return "DIRECT";`,
	} {
		if !strings.Contains(text, needle) {
			t.Errorf("PAC missing %q", needle)
		}
	}
}

func TestMatch(t *testing.T) {
	cases := map[string]bool{
		"claude.ai":              true,
		"CLAUDE.AI":              true,
		"claude.ai.":             true,
		"api.anthropic.com":      true,
		"anthropic.com":          true,
		"x.claude.com":           true,
		"a.b.claude.com":         true,
		"notclaude.ai":           false,
		"anthropic.com.evil.org": false,
		"orca.dev":               true,
		"app.orca.dev":           true,
		"onorca.dev":             true,
		"login.onorca.dev":       true,
		"notorca.dev":            false,
		"orca.dev.evil.org":      false,
		"example.com":            false,
		"claude.aix":             false,
		"":                       false,
	}
	for host, want := range cases {
		if got := Match(host); got != want {
			t.Errorf("Match(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestHandler(t *testing.T) {
	srv := httptest.NewServer(Handler(config.ClientProxyAddr, config.ClaudeDomains()))
	defer srv.Close()

	resp, err := http.Get(srv.URL + config.PACPath)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != ContentType {
		t.Fatalf("content type %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("cache-control %q, want no-store", cc)
	}
	if string(body) != Text(config.ClientProxyAddr, config.ClaudeDomains()) {
		t.Fatal("body differs from Text")
	}

	resp, err = http.Get(srv.URL + "/other")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("other path status %d, want 404", resp.StatusCode)
	}
}

// refMatchIn is Match as it was in Go before the rule moved to t27.
func refMatchIn(host string, domains []string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	for _, d := range domains {
		d = strings.ToLower(d)
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

func TestMatchParityASCII(t *testing.T) {
	domains := config.ClaudeDomains()
	frags := []string{"claude", "ai", "com", "anthropic", "api", "orca", "onorca", "dev", "x", "not", "evil", "org", "a", "aix",
		"claude.ai", "claude.com", "anthropic.com", "orca.dev", "onorca.dev", "", "-", "1"}
	r := rand.New(rand.NewPCG(27, 17891))
	bad, matched := 0, 0
	for i := 0; i < 100000; i++ {
		var b strings.Builder
		for n := r.IntN(5); n >= 0; n-- {
			b.WriteString(frags[r.IntN(len(frags))])
			switch r.IntN(4) {
			case 0, 1:
				b.WriteByte('.')
			case 2:
				if r.IntN(4) == 0 {
					b.WriteString("..")
				}
			}
		}
		h := []byte(b.String())
		for j := range h {
			if r.IntN(3) == 0 && h[j] >= 'a' && h[j] <= 'z' {
				h[j] -= 'a' - 'A'
			}
		}
		host := string(h)
		got, want := Match(host), refMatchIn(host, domains)
		if got != want {
			if bad++; bad <= 20 {
				t.Errorf("Match(%q) = %v, Go rule says %v", host, got, want)
			}
		}
		if want {
			matched++
		}
	}
	// Both answers must be well represented, or the comparison proves little.
	if matched < 10000 || matched > 90000 {
		t.Errorf("%d of 100000 hosts are Claude hosts", matched)
	}
	t.Logf("100000 hosts compared, %d Claude hosts, %d differ", matched, bad)
}

func TestMatchNonASCII(t *testing.T) {
	// U+0130 lowers to "i" + U+0307 in Go, never in the PAC JavaScript.
	if Match("claude.aİ") {
		t.Error(`Match("claude.aİ") = true`)
	}
	long := strings.Repeat("a", 300-len(".claude.ai")) + ".claude.ai"
	if len(long) != 300 || Match(long) {
		t.Errorf("a %d-byte host matched", len(long))
	}
	if !Match(strings.Repeat("a", 256-len(".claude.ai")) + ".claude.ai") {
		t.Error("a 256-byte Claude host did not match")
	}
}
