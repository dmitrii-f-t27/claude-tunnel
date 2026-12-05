package bridge

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

const perBridgeDialTimeout = 6 * time.Second

// ClientDialer races parallel HTTPS/WebSocket bridge connections and returns
// the first connected tunnel stream.
type ClientDialer struct {
	tlsCfg *tls.Config

	mu      sync.Mutex
	bridges []Bridge
}

// NewClientDialer creates a ClientDialer with optional custom TLS configuration
// (for testing).
func NewClientDialer(tlsCfg *tls.Config) *ClientDialer {
	return &ClientDialer{tlsCfg: tlsCfg}
}

// SetBridges updates the active bridge configurations.
func (d *ClientDialer) SetBridges(bridges []Bridge) {
	cleaned := Merge(nil, bridges)
	d.mu.Lock()
	d.bridges = cleaned
	d.mu.Unlock()
}

// Bridges returns a copy of all configured bridges.
func (d *ClientDialer) Bridges() []Bridge {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]Bridge, len(d.bridges))
	copy(out, d.bridges)
	return out
}

// HasEnabled reports whether at least one bridge is enabled.
func (d *ClientDialer) HasEnabled() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, b := range d.bridges {
		if b.Enabled {
			return true
		}
	}
	return false
}

// EnabledSummary returns display labels "Provider (host)" for all enabled bridges.
func (d *ClientDialer) EnabledSummary() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for _, b := range d.bridges {
		if !b.Enabled {
			continue
		}
		host := urlHostname(b.URL)
		name := b.Name
		if name == "" {
			name = DetectProviderName(b.URL)
		}
		if host != "" {
			out = append(out, fmt.Sprintf("%s (%s)", name, host))
		} else {
			out = append(out, name)
		}
	}
	return out
}

type dialResult struct {
	conn net.Conn
	name string
	err  error
}

// Dial connects through enabled bridges in parallel (6s per-bridge timeout) and
// returns the winning connection along with the winning bridge name. Slower
// dials are cancelled and closed cleanly.
func (d *ClientDialer) Dial(ctx context.Context) (net.Conn, string, error) {
	d.mu.Lock()
	var enabled []Bridge
	for _, b := range d.bridges {
		if b.Enabled {
			enabled = append(enabled, b)
		}
	}
	d.mu.Unlock()

	if len(enabled) == 0 {
		return nil, "", errors.New("bridge: no enabled bridges")
	}

	raceCtx, cancelRace := context.WithCancel(ctx)
	resCh := make(chan dialResult, len(enabled))
	var wg sync.WaitGroup

	for _, b := range enabled {
		wg.Add(1)
		go func(br Bridge) {
			defer wg.Done()
			bCtx, bCancel := context.WithTimeout(raceCtx, perBridgeDialTimeout)
			defer bCancel()
			ws, err := DialWS(bCtx, br.URL, "/v1/connect", br.Secret, d.tlsCfg)
			resCh <- dialResult{conn: ws, name: br.Name, err: err}
		}(b)
	}

	// Clean up any non-winning connections after Dial returns so zero sockets leak.
	defer func() {
		cancelRace()
		go func() {
			wg.Wait()
			close(resCh)
			for r := range resCh {
				if r.conn != nil {
					_ = r.conn.Close()
				}
			}
		}()
	}()

	errs := make([]error, 0, len(enabled))
	for i := 0; i < len(enabled); i++ {
		select {
		case r := <-resCh:
			if r.err == nil && r.conn != nil {
				return r.conn, r.name, nil
			}
			errs = append(errs, fmt.Errorf("%s: %w", r.name, r.err))
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}
	return nil, "", errors.Join(errs...)
}
