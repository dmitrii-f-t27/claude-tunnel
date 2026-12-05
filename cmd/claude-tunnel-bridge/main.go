// Command claude-tunnel-bridge runs a stateless HTTPS/WebSocket relay so
// clients in restricted networks can reach the home Claude Tunnel server over 443.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"claude-tunnel/internal/bridge"
)

const minSecretLen = 16

func main() {
	listenFlag := flag.String("listen", "", "HTTP listen address (default from PORT env or :8080)")
	flag.Parse()

	addr := resolveListenAddr(*listenFlag, os.Getenv("PORT"))
	secret := os.Getenv("BRIDGE_SECRET")
	if len(secret) < minSecretLen || strings.ContainsAny(secret, " \t\r\n") {
		log.Fatalf("BRIDGE_SECRET must be set to at least %d non-whitespace characters", minSecretLen)
	}
	trustProxy := parseBoolDefaultTrue(os.Getenv("TRUST_PROXY"))

	relay := &bridge.Relay{
		Secret:     secret,
		TrustProxy: trustProxy,
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           relay.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("claude-tunnel-bridge listening on %s (trust_proxy=%v)", addr, trustProxy)
		err := srv.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errCh <- err
	}()

	select {
	case err := <-errCh:
		if err != nil {
			log.Fatalf("server error: %v", err)
		}
	case <-ctx.Done():
		stop()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutCtx); err != nil {
			log.Printf("graceful shutdown error: %v", err)
		}
		if err := <-errCh; err != nil {
			log.Fatalf("server exit error: %v", err)
		}
	}
}

func resolveListenAddr(flagVal, portEnv string) string {
	if s := strings.TrimSpace(flagVal); s != "" {
		return s
	}
	if p := strings.TrimSpace(portEnv); p != "" {
		if strings.Contains(p, ":") {
			return p
		}
		return ":" + p
	}
	return ":8080"
}

func parseBoolDefaultTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "false", "no", "off":
		return false
	default:
		return true
	}
}
