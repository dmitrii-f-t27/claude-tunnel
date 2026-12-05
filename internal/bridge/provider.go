package bridge

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultStandbyPerBridge is the number of warm standby WebSocket
	// connections maintained per enabled bridge by ProviderPool.
	DefaultStandbyPerBridge = 4

	standbyIdleTimeout = 90 * time.Second
	maxPreambleBytes   = 512
	backoffMin         = 1 * time.Second
	backoffMax         = 30 * time.Second
)

// BridgeStatus describes the live standby pool state for one bridge.
type BridgeStatus struct {
	Name      string
	URL       string
	Host      string
	Ready     int
	Connected bool
	LastErr   string
}

type poolState struct {
	bridge  Bridge
	host    string
	ready   int
	lastErr string
}

// ProviderPool maintains outbound standby WebSocket connections from the home
// server to each enabled bridge and promotes them to onConn upon client pairing.
type ProviderPool struct {
	onConn   func(net.Conn)
	onChange func()
	logf     func(string, ...any)
	tlsCfg   *tls.Config

	mu      sync.Mutex
	opMu    sync.Mutex
	bridges []Bridge
	states  []*poolState
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	closed  bool
}

// NewProviderPool creates a ProviderPool invoking onConn for each incoming
// bridged client stream.
func NewProviderPool(onConn func(net.Conn), onChange func(), logf func(string, ...any), tlsCfg *tls.Config) *ProviderPool {
	return &ProviderPool{
		onConn:   onConn,
		onChange: onChange,
		logf:     logf,
		tlsCfg:   tlsCfg,
	}
}

// SetBridges replaces the active bridge set and restarts standby workers.
func (p *ProviderPool) SetBridges(bridges []Bridge) {
	p.opMu.Lock()
	defer p.opMu.Unlock()

	cleaned := Merge(nil, bridges)

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	prevCancel := p.cancel
	p.bridges = cleaned
	p.states = nil
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel

	var enabledStates []*poolState
	for _, b := range cleaned {
		if !b.Enabled {
			continue
		}
		st := &poolState{
			bridge: b,
			host:   urlHostname(b.URL),
		}
		p.states = append(p.states, st)
		enabledStates = append(enabledStates, st)
	}
	if prevCancel != nil {
		prevCancel()
	}
	p.mu.Unlock()

	p.wg.Wait()

	p.mu.Lock()
	if p.closed || p.cancel == nil {
		p.mu.Unlock()
		cancel()
		return
	}
	for _, st := range enabledStates {
		for i := 0; i < DefaultStandbyPerBridge; i++ {
			p.wg.Add(1)
			go func(state *poolState) {
				defer p.wg.Done()
				p.runWorker(ctx, state)
			}(st)
		}
	}
	p.mu.Unlock()
	p.notifyChange()
}

// Bridges returns a copy of all configured bridges.
func (p *ProviderPool) Bridges() []Bridge {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Bridge, len(p.bridges))
	copy(out, p.bridges)
	return out
}

// Status returns a snapshot of standby pool statuses for enabled bridges.
func (p *ProviderPool) Status() []BridgeStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]BridgeStatus, len(p.states))
	for i, st := range p.states {
		out[i] = BridgeStatus{
			Name:      st.bridge.Name,
			URL:       st.bridge.URL,
			Host:      st.host,
			Ready:     st.ready,
			Connected: st.ready > 0,
			LastErr:   st.lastErr,
		}
	}
	return out
}

// Close shuts down all standby workers and waits for them to exit.
func (p *ProviderPool) Close() {
	p.opMu.Lock()
	defer p.opMu.Unlock()

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.states = nil
	cancel := p.cancel
	p.cancel = nil
	p.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	p.wg.Wait()
}

func (p *ProviderPool) notifyChange() {
	if p.onChange != nil {
		p.onChange()
	}
}

func (p *ProviderPool) setStateErr(st *poolState, msg string) {
	p.mu.Lock()
	changed := st.lastErr != msg
	st.lastErr = msg
	p.mu.Unlock()
	if changed {
		p.notifyChange()
	}
}

func (p *ProviderPool) addReady(st *poolState, delta int, clearErr bool) {
	p.mu.Lock()
	st.ready += delta
	if st.ready < 0 {
		st.ready = 0
	}
	if clearErr {
		st.lastErr = ""
	}
	p.mu.Unlock()
	p.notifyChange()
}

func (p *ProviderPool) runWorker(ctx context.Context, st *poolState) {
	backoff := backoffMin
	for {
		if ctx.Err() != nil {
			return
		}
		ws, err := DialWS(ctx, st.bridge.URL, "/v1/provider", st.bridge.Secret, p.tlsCfg)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			p.setStateErr(st, err.Error())
			if p.logf != nil {
				p.logf("bridge %s (%s) dial failed: %v", st.bridge.Name, st.host, err)
			}
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff *= 2
			if backoff > backoffMax {
				backoff = backoffMax
			}
			continue
		}

		// Ensure pool cancellation tears down idle standby sockets immediately.
		stopClose := context.AfterFunc(ctx, func() {
			_ = ws.Close()
		})

		_ = ws.SetReadDeadline(time.Now().Add(standbyIdleTimeout))
		ws.OnPing = func() {
			_ = ws.SetReadDeadline(time.Now().Add(standbyIdleTimeout))
		}

		started := time.Now()
		p.addReady(st, 1, true)
		line, perr := readPreambleLine(ws, maxPreambleBytes)
		p.addReady(st, -1, false)
		stopped := stopClose()
		if !stopped || ctx.Err() != nil {
			_ = ws.Close()
			return
		}

		if perr != nil {
			_ = ws.Close()
			if time.Since(started) > 15*time.Second {
				backoff = backoffMin
			} else {
				p.setStateErr(st, perr.Error())
				if !sleepCtx(ctx, backoff) {
					return
				}
				backoff *= 2
				if backoff > backoffMax {
					backoff = backoffMax
				}
			}
			continue
		}

		ws.OnPing = nil
		_ = ws.SetReadDeadline(time.Time{})

		var pre clientPreamble
		if err := json.Unmarshal(line, &pre); err != nil {
			_ = ws.Close()
			p.setStateErr(st, err.Error())
			continue
		}

		backoff = backoffMin
		bc := &bridgeConn{
			Conn:       ws,
			remoteAddr: parseBridgeRemoteAddr(pre.ClientIP),
		}
		if p.onConn != nil {
			go p.onConn(bc)
		} else {
			_ = bc.Close()
		}
	}
}

func readPreambleLine(conn net.Conn, maxBytes int) ([]byte, error) {
	line := make([]byte, 0, 64)
	var b [1]byte
	for len(line) < maxBytes {
		n, err := conn.Read(b[:])
		if n > 0 {
			if b[0] == '\n' {
				return line, nil
			}
			line = append(line, b[0])
		}
		if err != nil {
			return nil, err
		}
	}
	return nil, errors.New("bridge: preamble exceeds max length")
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func urlHostname(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(u.Hostname())
}

type bridgeAddr string

func (a bridgeAddr) Network() string { return "bridge" }
func (a bridgeAddr) String() string  { return string(a) }

type bridgeConn struct {
	net.Conn
	remoteAddr net.Addr
}

func (c *bridgeConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func parseBridgeRemoteAddr(ipStr string) net.Addr {
	s := strings.TrimSpace(ipStr)
	if addr, err := netip.ParseAddr(s); err == nil {
		unmapped := addr.Unmap()
		return &net.TCPAddr{IP: net.IP(unmapped.AsSlice()), Port: 0}
	}
	if s != "" {
		return bridgeAddr(fmt.Sprintf("%s:0", s))
	}
	return bridgeAddr("bridge:0")
}
