// Package pac builds and serves the proxy auto-config file.
//
// Claude hosts get only "PROXY <addr>", with no DIRECT fallback, so they
// fail closed when the local proxy is down. Non-HTTPS/WSS schemes, local
// hostnames, and private/loopback IP literals go DIRECT. All other public
// HTTPS/WSS hosts get "PROXY <addr>; DIRECT" so the local forwarder can
// route per-app traffic selectively.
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
	var scheme = url.substring(0, 6).toLowerCase();
	if (scheme != "https:" && url.substring(0, 4).toLowerCase() != "wss:") {
		return "DIRECT";
	}
	if (isPlainHostName(host) || host == "localhost" ||
	    dnsDomainIs(host, ".localhost") ||
	    dnsDomainIs(host, ".local") ||
	    dnsDomainIs(host, ".ts.net")) {
		return "DIRECT";
	}
	var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
	if (m) {
		var a = parseInt(m[1], 10);
		var b = parseInt(m[2], 10);
		if (a == 0 || a == 10 || a == 127 ||
		    (a == 169 && b == 254) ||
		    (a == 192 && b == 168) ||
		    (a == 172 && b >= 16 && b <= 31) ||
		    (a == 100 && b >= 64 && b <= 127)) {
			return "DIRECT";
		}
	}
	var h6 = host;
	if (h6.length >= 2 && h6.charAt(0) == "[" && h6.charAt(h6.length - 1) == "]") {
		h6 = h6.substring(1, h6.length - 1);
	}
	if (h6.indexOf(":") >= 0 &&
	    (h6 == "::1" || h6 == "::" ||
	     h6.substring(0, 2) == "fc" ||
	     h6.substring(0, 2) == "fd" ||
	     h6.substring(0, 5) == "fe80:")) {
		return "DIRECT";
	}
	return "PROXY %s; DIRECT";
}
`, strings.Join(cond, " ||\n\t    "), proxyAddr, proxyAddr)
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
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write([]byte(body))
	})
}
