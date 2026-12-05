package bridge

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultStandbyLimit = 64
	defaultActiveLimit  = 256
	defaultPingInterval = 25 * time.Second
	defaultMatchTimeout = 10 * time.Second
	preambleTimeout     = 5 * time.Second
)

// Relay is a stateless HTTPS/WebSocket relay pairing outbound home-server
// provider connections with inbound client tunnel requests.
type Relay struct {
	Secret       string
	TrustProxy   bool
	StandbyLimit int
	ActiveLimit  int
	PingInterval time.Duration
	MatchTimeout time.Duration
}

type standbySlot struct {
	ws      *WSConn
	pingMu  sync.Mutex
	claimed atomic.Bool
	claimCh chan struct{}
}

type relayRuntime struct {
	relay        *Relay
	standbyLimit int
	activeLimit  int
	pingInterval time.Duration
	matchTimeout time.Duration

	mu     sync.Mutex
	slots  []*standbySlot
	notify chan struct{}

	active atomic.Int64
}

type clientPreamble struct {
	ClientIP string `json:"client_ip"`
}

// Handler returns an http.Handler serving /, /healthz, /v1/provider, and /v1/connect.
func (r *Relay) Handler() http.Handler {
	rt := &relayRuntime{
		relay:        r,
		standbyLimit: r.StandbyLimit,
		activeLimit:  r.ActiveLimit,
		pingInterval: r.PingInterval,
		matchTimeout: r.MatchTimeout,
		notify:       make(chan struct{}),
	}
	if rt.standbyLimit <= 0 {
		rt.standbyLimit = defaultStandbyLimit
	}
	if rt.activeLimit <= 0 {
		rt.activeLimit = defaultActiveLimit
	}
	if rt.pingInterval <= 0 {
		rt.pingInterval = defaultPingInterval
	}
	if rt.matchTimeout <= 0 {
		rt.matchTimeout = defaultMatchTimeout
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", rt.handleRoot)
	mux.HandleFunc("/healthz", rt.handleHealthz)
	mux.HandleFunc("/v1/provider", rt.handleProvider)
	mux.HandleFunc("/v1/connect", rt.handleConnect)
	return mux
}

func (rt *relayRuntime) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	rt.handleHealthz(w, r)
}

func (rt *relayRuntime) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok\n")
}

func (rt *relayRuntime) authorized(r *http.Request) bool {
	if rt.relay.Secret == "" {
		return false
	}
	const prefix = "Bearer "
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, prefix) {
		return false
	}
	token := auth[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(token), []byte(rt.relay.Secret)) == 1
}

func (rt *relayRuntime) handleProvider(w http.ResponseWriter, r *http.Request) {
	if !rt.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	rt.mu.Lock()
	full := len(rt.slots) >= rt.standbyLimit
	rt.mu.Unlock()
	if full {
		http.Error(w, "standby pool full", http.StatusServiceUnavailable)
		return
	}

	ws, err := AcceptWS(w, r)
	if err != nil {
		return
	}

	slot := &standbySlot{
		ws:      ws,
		claimCh: make(chan struct{}),
	}
	if !rt.enqueueSlot(slot) {
		_ = ws.Close()
		return
	}
	rt.keepaliveSlot(slot)
}

func (rt *relayRuntime) enqueueSlot(slot *standbySlot) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.slots) >= rt.standbyLimit {
		return false
	}
	rt.slots = append(rt.slots, slot)
	close(rt.notify)
	rt.notify = make(chan struct{})
	return true
}

func (rt *relayRuntime) removeSlot(target *standbySlot) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for i, s := range rt.slots {
		if s == target {
			rt.slots = append(rt.slots[:i], rt.slots[i+1:]...)
			return true
		}
	}
	return false
}

func (rt *relayRuntime) popSlotOrWait(ctx context.Context, deadline time.Time) (*standbySlot, bool) {
	for {
		rt.mu.Lock()
		if len(rt.slots) > 0 {
			slot := rt.slots[0]
			copy(rt.slots, rt.slots[1:])
			rt.slots[len(rt.slots)-1] = nil
			rt.slots = rt.slots[:len(rt.slots)-1]
			slot.claimed.Store(true)
			close(slot.claimCh)
			rt.mu.Unlock()

			// Wait for any concurrent keepalive ping to finish clearing its deadline.
			slot.pingMu.Lock()
			slot.pingMu.Unlock()
			return slot, true
		}
		waitCh := rt.notify
		rt.mu.Unlock()

		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, false
		}
		timer := time.NewTimer(rem)
		select {
		case <-waitCh:
			timer.Stop()
		case <-timer.C:
			return nil, false
		case <-ctx.Done():
			timer.Stop()
			return nil, false
		}
	}
}

func (rt *relayRuntime) keepaliveSlot(slot *standbySlot) {
	ticker := time.NewTicker(rt.pingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-slot.claimCh:
			return
		case <-ticker.C:
			slot.pingMu.Lock()
			if slot.claimed.Load() {
				slot.pingMu.Unlock()
				return
			}
			_ = slot.ws.SetWriteDeadline(time.Now().Add(preambleTimeout))
			err := slot.ws.Ping([]byte("ka"))
			_ = slot.ws.SetWriteDeadline(time.Time{})
			slot.pingMu.Unlock()
			if err != nil {
				if rt.removeSlot(slot) {
					_ = slot.ws.Close()
				}
				return
			}
		}
	}
}

func (rt *relayRuntime) tryAcquireActive() bool {
	for {
		cur := rt.active.Load()
		if cur >= int64(rt.activeLimit) {
			return false
		}
		if rt.active.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (rt *relayRuntime) handleConnect(w http.ResponseWriter, r *http.Request) {
	if !rt.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !rt.tryAcquireActive() {
		http.Error(w, "active connection limit reached", http.StatusServiceUnavailable)
		return
	}
	defer rt.active.Add(-1)

	clientIP := extractClientIP(r, rt.relay.TrustProxy)
	wsClient, err := AcceptWS(w, r)
	if err != nil {
		return
	}

	deadline := time.Now().Add(rt.matchTimeout)
	var prov *WSConn
	for {
		slot, ok := rt.popSlotOrWait(r.Context(), deadline)
		if !ok {
			_ = wsClient.Close()
			return
		}
		preamble, err := json.Marshal(clientPreamble{ClientIP: clientIP})
		if err != nil {
			_ = slot.ws.Close()
			continue
		}
		preamble = append(preamble, '\n')

		_ = slot.ws.SetWriteDeadline(time.Now().Add(preambleTimeout))
		_, werr := slot.ws.Write(preamble)
		_ = slot.ws.SetWriteDeadline(time.Time{})
		if werr != nil {
			_ = slot.ws.Close()
			continue
		}
		prov = slot.ws
		break
	}

	pipeConns(wsClient, prov)
}

func extractClientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			for _, part := range strings.Split(xff, ",") {
				if ip, ok := parseAddrCandidate(part); ok {
					return ip
				}
			}
		}
		if xri := r.Header.Get("X-Real-IP"); xri != "" {
			if ip, ok := parseAddrCandidate(xri); ok {
				return ip
			}
		}
	}
	if ip, ok := parseAddrCandidate(r.RemoteAddr); ok {
		return ip
	}
	return r.RemoteAddr
}

func parseAddrCandidate(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String(), true
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		if addr, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
			return addr.Unmap().String(), true
		}
	}
	return "", false
}

func pipeConns(a, b net.Conn) {
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = a.Close()
			_ = b.Close()
		})
	}
	var wg sync.WaitGroup
	wg.Add(2)
	copySide := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		closeBoth()
	}
	go copySide(a, b)
	go copySide(b, a)
	wg.Wait()
}
