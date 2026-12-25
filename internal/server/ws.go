package server

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID         = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsMaxFrameSize = 64 << 10 // 64 KiB cap per frame

	wsOpContinuation = 0x0
	wsOpText         = 0x1
	wsOpBinary       = 0x2
	wsOpClose        = 0x8
	wsOpPing         = 0x9
	wsOpPong         = 0xA
)

var (
	errWSClosed     = errors.New("websocket closed")
	errWSFrameLarge = errors.New("websocket frame exceeds 64 KiB limit")
	errWSProtocol   = errors.New("websocket protocol violation")
)

// wsConn is a minimal, pure-stdlib RFC 6455 server WebSocket connection.
// It enforces client masking, rejects RSV bits and oversized frames, and serializes writes.
type wsConn struct {
	conn      net.Conn
	br        *bufio.Reader
	wmu       sync.Mutex
	closeSent bool
	cmu       sync.Mutex
	done      bool
}

func upgradeWebSocket(w http.ResponseWriter, r *http.Request) (*wsConn, error) {
	if r.Method != http.MethodGet {
		return nil, errors.New("websocket requires GET")
	}
	if !headerHasToken(r.Header.Get("Connection"), "upgrade") ||
		!strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return nil, errors.New("missing websocket upgrade headers")
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		return nil, errors.New("unsupported websocket version")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		return nil, errors.New("missing Sec-WebSocket-Key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("response writer does not support hijacking")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	accept := computeWSAccept(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n" +
		"X-Content-Type-Options: nosniff\r\n" +
		"\r\n"
	if _, err := conn.Write([]byte(resp)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &wsConn{conn: conn, br: rw.Reader}, nil
}

func computeWSAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key+wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerHasToken(val, want string) bool {
	for _, part := range strings.Split(val, ",") {
		if strings.EqualFold(strings.TrimSpace(part), want) {
			return true
		}
	}
	return false
}

// readMessage reads a single RFC 6455 message (handling fragmented messages up to wsMaxFrameSize)
// and automatically replies to Ping frames with Pong.
func (c *wsConn) readMessage(timeout time.Duration) (opcode byte, payload []byte, err error) {
	var msgOp byte
	var buf []byte
	for {
		if timeout > 0 {
			_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
		}
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			return 0, nil, err
		}
		fin := hdr[0]&0x80 != 0
		rsv := hdr[0] & 0x70
		op := hdr[0] & 0x0F
		masked := hdr[1]&0x80 != 0
		ln := uint64(hdr[1] & 0x7F)

		if rsv != 0 || !masked {
			return 0, nil, errWSProtocol
		}
		isControl := op >= 0x8
		if isControl && (!fin || ln > 125) {
			return 0, nil, errWSProtocol
		}

		switch ln {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			ln = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			ln = binary.BigEndian.Uint64(ext[:])
		}
		if ln > wsMaxFrameSize {
			_ = c.writeClose(1009, "frame too large")
			return 0, nil, errWSFrameLarge
		}

		var mask [4]byte
		if _, err := io.ReadFull(c.br, mask[:]); err != nil {
			return 0, nil, err
		}
		data := make([]byte, int(ln))
		if ln > 0 {
			if _, err := io.ReadFull(c.br, data); err != nil {
				return 0, nil, err
			}
			for i := range data {
				data[i] ^= mask[i&3]
			}
		}

		switch op {
		case wsOpClose:
			_ = c.writeClose(1000, "")
			return wsOpClose, nil, errWSClosed
		case wsOpPing:
			_ = c.writeFrame(wsOpPong, data)
			continue
		case wsOpPong:
			continue
		case wsOpText, wsOpBinary:
			if msgOp != 0 {
				return 0, nil, errWSProtocol
			}
			msgOp = op
			buf = data
		case wsOpContinuation:
			if msgOp == 0 {
				return 0, nil, errWSProtocol
			}
			if len(buf)+len(data) > wsMaxFrameSize {
				_ = c.writeClose(1009, "message too large")
				return 0, nil, errWSFrameLarge
			}
			buf = append(buf, data...)
		default:
			return 0, nil, errWSProtocol
		}
		if fin {
			return msgOp, buf, nil
		}
	}
}

func (c *wsConn) writeText(data []byte) error {
	return c.writeFrame(wsOpText, data)
}

func (c *wsConn) writeBinary(data []byte) error {
	return c.writeFrame(wsOpBinary, data)
}

func (c *wsConn) writePing() error {
	return c.writeFrame(wsOpPing, nil)
}

func (c *wsConn) writeClose(code uint16, reason string) error {
	if len(reason) > 120 {
		reason = reason[:120]
	}
	payload := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(payload[:2], code)
	copy(payload[2:], reason)
	return c.writeFrame(wsOpClose, payload)
}

func (c *wsConn) writeFrame(opcode byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closeSent {
		return errWSClosed
	}
	if opcode == wsOpClose {
		c.closeSent = true
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))

	n := len(payload)
	var hdr [10]byte
	hdr[0] = 0x80 | opcode
	hlen := 2
	switch {
	case n <= 125:
		hdr[1] = byte(n)
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hlen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hlen = 10
	}
	if n == 0 {
		_, err := c.conn.Write(hdr[:hlen])
		return err
	}
	if n <= 4096 {
		var stack [4096 + 10]byte
		copy(stack[:hlen], hdr[:hlen])
		copy(stack[hlen:hlen+n], payload)
		_, err := c.conn.Write(stack[:hlen+n])
		return err
	}
	if _, err := c.conn.Write(hdr[:hlen]); err != nil {
		return err
	}
	_, err := c.conn.Write(payload)
	return err
}

func (c *wsConn) Close() error {
	c.cmu.Lock()
	defer c.cmu.Unlock()
	if c.done {
		return nil
	}
	c.done = true
	return c.conn.Close()
}
