// Package forward is the client-side raw TCP forwarder.
//
// Every accepted connection is piped to one injected dialer, the tunnel.
// When the dial fails, the client connection is closed at once: there is no
// direct path.
package forward

import (
	"context"
	"net"
	"time"

	"claude-tunnel/internal/proxy"
)

// DialTimeout bounds the wait for the tunnel dial.
const DialTimeout = 15 * time.Second

// Forwarder pipes local connections to the tunnel.
type Forwarder struct {
	// Dial opens one connection to the server proxy.
	Dial func(ctx context.Context) (net.Conn, error)
	// Logf, if set, receives one line per failed dial.
	Logf func(format string, args ...any)
}

// Serve accepts connections on l until Accept fails.
func (f *Forwarder) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go f.handle(c)
	}
}

func (f *Forwarder) handle(c net.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), DialTimeout)
	up, err := f.Dial(ctx)
	cancel()
	if err != nil {
		if f.Logf != nil {
			f.Logf("forward: dial tunnel: %v", err)
		}
		c.Close()
		return
	}
	proxy.Pipe(c, c, up)
}
