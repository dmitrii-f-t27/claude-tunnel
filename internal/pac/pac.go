// Package pac builds and serves the proxy auto-config file.
//
// Claude hosts get only "PROXY <addr>", with no DIRECT fallback, so they
// fail closed when the local proxy is down. Every other host is DIRECT.
package pac

import (
	"fmt"
	"net/http"
	"strings"

	"claude-tunnel/internal/config"
	"claude-tunnel/internal/rules"
)

// ContentType is the MIME type of a PAC file.
const ContentType = "application/x-ns-proxy-autoconfig"

// Text returns the PAC JavaScript for the given proxy and domains.
func Text(proxyAddr string, domains []string) string {
	var cond []string
	for _, d := range domains {
		d = strings.ToLower(d)
		cond = append(cond, fmt.Sprintf("host == %q || dnsDomainIs(host, %q)", d, "."+d))
	}
	return fmt.Sprintf(`function FindProxyForURL(url, host) {
	host = host.toLowerCase();
	if (host.length > 0 && host.charAt(host.length - 1) == ".") {
		host = host.substring(0, host.length - 1);
	}
	if (%s) {
		return "PROXY %s";
	}
	return "DIRECT";
}
`, strings.Join(cond, " ||\n\t    "), proxyAddr)
}

// Match reports whether host is a Claude host, by the same rule as the
// PAC file: equal to a domain or ending in "." + domain, after one
// trailing dot is dropped and A-Z is lowered. The rule is ASCII only and
// reads at most rules.PACHostMax bytes (specs/pac_rules.t27).
func Match(host string) bool {
	return rules.PACHostMatches(host)
}

// Handler serves the PAC text at config.PACPath.
func Handler(proxyAddr string, domains []string) http.Handler {
	body := Text(proxyAddr, domains)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != config.PACPath {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", ContentType)
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write([]byte(body))
	})
}
