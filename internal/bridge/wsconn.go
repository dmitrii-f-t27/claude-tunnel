package bridge

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	wsGUID         = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxFrameSize   = 1 << 20 // 1 MiB
	writeChunkSize = 32 * 1024

	opCont  = 0x0
	opText  = 0x1
	opBin   = 0x2
	opClose = 0x8
	opPing  = 0x9
	opPong  = 0xA
)

// WSConn implements net.Conn over an RFC 6455 WebSocket connection.
type WSConn struct {
	// OnPing is invoked (on the reader goroutine) whenever a Ping frame arrives.
	// Callers should assign it before starting concurrent Read calls.
	OnPing func()

	raw      net.Conn
	br       *bufio.Reader
	isClient bool

	readMu  sync.Mutex
	readBuf []byte

	writeMu       sync.Mutex
	closeOnce     sync.Once
	sendCloseOnce sync.Once
	closed        atomic.Bool
}

func computeAcceptKey(wsKey string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, wsKey)
	_, _ = io.WriteString(h, wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerHasToken(headerVal, token string) bool {
	for _, part := range strings.Split(headerVal, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func joinWSPath(basePath, reqPath string) string {
	bp := strings.TrimRight(basePath, "/")
	if reqPath == "" {
		if bp == "" {
			return "/"
		}
		return bp
	}
	if !strings.HasPrefix(reqPath, "/") {
		reqPath = "/" + reqPath
	}
	return bp + reqPath
}

// DialWS opens a direct TCP+TLS 1.3 connection to baseURL (bypassing system
// HTTP proxy/PAC settings) and upgrades it to RFC 6455 WebSocket at path.
func DialWS(ctx context.Context, baseURL, path, secret string, tlsCfg *tls.Config) (*WSConn, error) {
	norm, err := NormalizeURL(baseURL)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(norm)
	if err != nil {
		return nil, err
	}
	hostname := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(hostname, port)
	reqPath := joinWSPath(u.EscapedPath(), path)

	var d net.Dialer
	rawConn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ws dial %s: %w", addr, err)
	}

	var cfg *tls.Config
	if tlsCfg != nil {
		cfg = tlsCfg.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" {
		cfg.ServerName = hostname
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS13
	}
	tlsConn := tls.Client(rawConn, cfg)

	if dl, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() {
		_ = tlsConn.SetDeadline(time.Unix(1, 0))
	})

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = stop()
		_ = tlsConn.Close()
		return nil, fmt.Errorf("ws tls %s: %w", hostname, err)
	}

	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		_ = stop()
		_ = tlsConn.Close()
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", reqPath)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", wsKey)
	fmt.Fprintf(&reqBuf, "Authorization: Bearer %s\r\n", secret)
	reqBuf.WriteString("\r\n")

	if err := writeAll(tlsConn, []byte(reqBuf.String())); err != nil {
		_ = stop()
		_ = tlsConn.Close()
		return nil, fmt.Errorf("ws write upgrade: %w", err)
	}

	br := bufio.NewReader(tlsConn)
	fakeReq := &http.Request{Method: http.MethodGet}
	resp, err := http.ReadResponse(br, fakeReq)
	stopped := stop()
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("ws read upgrade: %w", err)
	}
	if !stopped || ctx.Err() != nil {
		_ = tlsConn.Close()
		return nil, ctx.Err()
	}
	_ = tlsConn.SetDeadline(time.Time{})

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		_ = tlsConn.Close()
		return nil, fmt.Errorf("ws upgrade unexpected HTTP %d", resp.StatusCode)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") ||
		!headerHasToken(resp.Header.Get("Connection"), "upgrade") ||
		resp.Header.Get("Sec-WebSocket-Accept") != computeAcceptKey(wsKey) {
		_ = tlsConn.Close()
		return nil, errors.New("ws upgrade rejected: invalid headers or accept key")
	}

	return &WSConn{
		raw:      tlsConn,
		br:       br,
		isClient: true,
	}, nil
}

// AcceptWS upgrades an incoming HTTP request to a server-side WebSocket connection.
func AcceptWS(w http.ResponseWriter, r *http.Request) (*WSConn, error) {
	if r.Method != http.MethodGet ||
		!headerHasToken(r.Header.Get("Connection"), "upgrade") ||
		!strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		r.Header.Get("Sec-WebSocket-Version") != "13" {
		http.Error(w, "websocket upgrade required", http.StatusBadRequest)
		return nil, errors.New("ws: invalid upgrade headers")
	}
	wsKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if wsKey == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New("ws: missing Sec-WebSocket-Key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return nil, errors.New("ws: ResponseWriter does not support Hijack")
	}
	rawConn, brw, err := hj.Hijack()
	if err != nil {
		return nil, fmt.Errorf("ws hijack: %w", err)
	}

	var resp strings.Builder
	resp.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	resp.WriteString("Upgrade: websocket\r\n")
	resp.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&resp, "Sec-WebSocket-Accept: %s\r\n\r\n", computeAcceptKey(wsKey))
	if _, err := brw.Writer.WriteString(resp.String()); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("ws write 101: %w", err)
	}
	if err := brw.Writer.Flush(); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("ws flush 101: %w", err)
	}

	return &WSConn{
		raw:      rawConn,
		br:       brw.Reader,
		isClient: false,
	}, nil
}

// Ping sends an RFC 6455 Ping frame with payload (max 125 bytes).
func (w *WSConn) Ping(payload []byte) error {
	if len(payload) > 125 {
		return errors.New("ws: ping payload exceeds 125 bytes")
	}
	return w.writeFrame(opPing, payload)
}

// Write transmits p as one or more 32 KiB binary WebSocket frames.
func (w *WSConn) Write(p []byte) (int, error) {
	if w.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > writeChunkSize {
			n = writeChunkSize
		}
		if err := w.writeFrame(opBin, p[:n]); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (w *WSConn) writeFrame(opcode byte, payload []byte) error {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.closed.Load() {
		return net.ErrClosed
	}
	return w.writeFrameLocked(opcode, payload)
}

func (w *WSConn) writeFrameLocked(opcode byte, payload []byte) error {
	plen := len(payload)
	headerLen := 2
	switch {
	case plen >= 126 && plen <= 65535:
		headerLen += 2
	case plen > 65535:
		headerLen += 8
	}
	if w.isClient {
		headerLen += 4
	}

	frame := make([]byte, headerLen+plen)
	frame[0] = 0x80 | (opcode & 0x0F)

	var maskBit byte
	if w.isClient {
		maskBit = 0x80
	}
	off := 2
	switch {
	case plen < 126:
		frame[1] = maskBit | byte(plen)
	case plen <= 65535:
		frame[1] = maskBit | 126
		binary.BigEndian.PutUint16(frame[2:4], uint16(plen))
		off = 4
	default:
		frame[1] = maskBit | 127
		binary.BigEndian.PutUint64(frame[2:10], uint64(plen))
		off = 10
	}

	if w.isClient {
		var mask [4]byte
		if _, err := rand.Read(mask[:]); err != nil {
			return err
		}
		copy(frame[off:off+4], mask[:])
		off += 4
		for i := 0; i < plen; i++ {
			frame[off+i] = payload[i] ^ mask[i&3]
		}
	} else if plen > 0 {
		copy(frame[off:], payload)
	}

	return writeAll(w.raw, frame)
}

func writeAll(conn io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

// Read returns buffered payload bytes or reads the next complete binary/text
// WebSocket message, handling Ping, Pong, and Close control frames transparently.
func (w *WSConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.readMu.Lock()
	defer w.readMu.Unlock()

	for len(w.readBuf) == 0 {
		msg, err := w.readMessageLocked()
		if err != nil {
			return 0, err
		}
		w.readBuf = msg
	}

	n := copy(p, w.readBuf)
	if n == len(w.readBuf) {
		w.readBuf = nil
	} else {
		w.readBuf = w.readBuf[n:]
	}
	return n, nil
}

func (w *WSConn) readMessageLocked() ([]byte, error) {
	var msgBuf []byte
	inFrag := false

	for {
		var hdr [2]byte
		if _, err := io.ReadFull(w.br, hdr[:]); err != nil {
			return nil, err
		}
		fin := hdr[0]&0x80 != 0
		if hdr[0]&0x70 != 0 {
			_ = w.Close()
			return nil, errors.New("ws: non-zero RSV bits")
		}
		opcode := hdr[0] & 0x0F
		masked := hdr[1]&0x80 != 0
		if !w.isClient && !masked {
			w.sendCloseCode(1002)
			_ = w.Close()
			return nil, errors.New("ws: unmasked client frame")
		}
		if w.isClient && masked {
			w.sendCloseCode(1002)
			_ = w.Close()
			return nil, errors.New("ws: masked server frame")
		}

		var plen uint64
		lenCode := hdr[1] & 0x7F
		switch lenCode {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return nil, err
			}
			plen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return nil, err
			}
			plen = binary.BigEndian.Uint64(ext[:])
			if plen&(1<<63) != 0 {
				w.sendCloseCode(1002)
				_ = w.Close()
				return nil, errors.New("ws: invalid 64-bit length")
			}
		default:
			plen = uint64(lenCode)
		}

		if plen > maxFrameSize {
			w.sendCloseCode(1009)
			_ = w.Close()
			return nil, fmt.Errorf("ws: frame size %d exceeds limit %d", plen, maxFrameSize)
		}

		isCtrl := opcode >= 0x8
		if isCtrl {
			if !fin {
				w.sendCloseCode(1002)
				_ = w.Close()
				return nil, errors.New("ws: fragmented control frame")
			}
			if plen > 125 {
				w.sendCloseCode(1002)
				_ = w.Close()
				return nil, errors.New("ws: control frame payload too large")
			}
		}

		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, mask[:]); err != nil {
				return nil, err
			}
		}

		var payload []byte
		if plen > 0 {
			payload = make([]byte, int(plen))
			if _, err := io.ReadFull(w.br, payload); err != nil {
				return nil, err
			}
			if masked {
				for i := range payload {
					payload[i] ^= mask[i&3]
				}
			}
		}

		switch opcode {
		case opPing:
			if w.OnPing != nil {
				w.OnPing()
			}
			_ = w.writeFrame(opPong, payload)
			continue
		case opPong:
			continue
		case opClose:
			var closePayload []byte
			if len(payload) >= 2 {
				closePayload = payload[:2]
			}
			w.trySendClose(closePayload)
			_ = w.Close()
			return nil, io.EOF
		case opCont:
			if !inFrag {
				w.sendCloseCode(1002)
				_ = w.Close()
				return nil, errors.New("ws: unexpected continuation frame")
			}
		case opBin, opText:
			if inFrag {
				w.sendCloseCode(1002)
				_ = w.Close()
				return nil, errors.New("ws: data frame during fragmented message")
			}
		default:
			w.sendCloseCode(1002)
			_ = w.Close()
			return nil, fmt.Errorf("ws: unsupported opcode %#x", opcode)
		}

		if len(msgBuf)+len(payload) > maxFrameSize {
			w.sendCloseCode(1009)
			_ = w.Close()
			return nil, fmt.Errorf("ws: fragmented message exceeds limit %d", maxFrameSize)
		}
		msgBuf = append(msgBuf, payload...)
		if fin {
			if len(msgBuf) == 0 {
				inFrag = false
				continue
			}
			return msgBuf, nil
		}
		inFrag = true
	}
}

func (w *WSConn) trySendClose(payload []byte) {
	w.sendCloseOnce.Do(func() {
		if w.writeMu.TryLock() {
			if !w.closed.Load() {
				_ = w.raw.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
				_ = w.writeFrameLocked(opClose, payload)
			}
			w.writeMu.Unlock()
		}
	})
}

func (w *WSConn) sendCloseCode(code uint16) {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], code)
	w.trySendClose(buf[:])
}

// Close closes the underlying WebSocket connection idempotently.
func (w *WSConn) Close() error {
	var err error
	w.closeOnce.Do(func() {
		w.sendCloseCode(1000)
		w.closed.Store(true)
		err = w.raw.Close()
	})
	return err
}

func (w *WSConn) LocalAddr() net.Addr                { return w.raw.LocalAddr() }
func (w *WSConn) RemoteAddr() net.Addr               { return w.raw.RemoteAddr() }
func (w *WSConn) SetDeadline(t time.Time) error      { return w.raw.SetDeadline(t) }
func (w *WSConn) SetReadDeadline(t time.Time) error  { return w.raw.SetReadDeadline(t) }
func (w *WSConn) SetWriteDeadline(t time.Time) error { return w.raw.SetWriteDeadline(t) }
