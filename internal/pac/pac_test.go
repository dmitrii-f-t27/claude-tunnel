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
}

func TestClaudeBranchHasOnlyProxy(t *testing.T) {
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
		t.Fatalf("Claude branch does not return the proxy:\n%s", branch)
	}
	if n := strings.Count(text, "DIRECT"); n != 1 {
		t.Fatalf("DIRECT appears %d times, want 1", n)
	}
	if n := strings.Count(text, "return"); n != 2 {
		t.Fatalf("%d returns in total, want 2", n)
	}
	tail := strings.TrimSpace(text[start+end+1:])
	if !strings.HasPrefix(tail, `return "DIRECT";`) {
		t.Fatalf("default is not DIRECT:\n%s", tail)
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
	domains := []string{"claude.ai", "claude.com", "anthropic.com"}
	frags := []string{"claude", "ai", "com", "anthropic", "api", "x", "not", "evil", "org", "a", "aix", "claude.ai",
		"claude.com", "anthropic.com", "", "-", "1"}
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
