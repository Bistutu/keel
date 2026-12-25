package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/testsim"
)

type testWSClient struct {
	conn net.Conn
	br   *bufio.Reader
}

func dialTestWS(t *testing.T, serverURL, path string, cookie *http.Cookie, origin string) (*testWSClient, *http.Response, error) {
	t.Helper()
	u, err := url.Parse(serverURL)
	if err != nil {
		return nil, nil, err
	}
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		return nil, nil, err
	}
	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	var req strings.Builder
	req.WriteString("GET " + path + " HTTP/1.1\r\n")
	req.WriteString("Host: " + u.Host + "\r\n")
	req.WriteString("Upgrade: websocket\r\n")
	req.WriteString("Connection: Upgrade\r\n")
	req.WriteString("Sec-WebSocket-Version: 13\r\n")
	req.WriteString("Sec-WebSocket-Key: " + wsKey + "\r\n")
	if origin != "" {
		req.WriteString("Origin: " + origin + "\r\n")
	}
	if cookie != nil {
		req.WriteString("Cookie: " + cookie.Name + "=" + cookie.Value + "\r\n")
	}
	req.WriteString("\r\n")
	if _, err := conn.Write([]byte(req.String())); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, resp, nil
	}
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != computeWSAccept(wsKey) {
		_ = conn.Close()
		return nil, resp, errors.New("Sec-WebSocket-Accept mismatch: " + got)
	}
	_ = conn.SetReadDeadline(time.Time{})
	return &testWSClient{conn: conn, br: br}, resp, nil
}

func writeMaskedFrame(w io.Writer, fin bool, opcode byte, payload []byte) error {
	var hdr []byte
	b0 := opcode & 0x0F
	if fin {
		b0 |= 0x80
	}
	n := len(payload)
	switch {
	case n <= 125:
		hdr = []byte{b0, 0x80 | byte(n)}
	case n <= 65535:
		hdr = []byte{b0, 0x80 | 126, byte(n >> 8), byte(n)}
	default:
		hdr = make([]byte, 10)
		hdr[0] = b0
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
	}
	mask := [4]byte{0x37, 0xfa, 0x21, 0x3d}
	out := make([]byte, len(hdr)+4+n)
	copy(out, hdr)
	copy(out[len(hdr):], mask[:])
	for i := 0; i < n; i++ {
		out[len(hdr)+4+i] = payload[i] ^ mask[i&3]
	}
	_, err := w.Write(out)
	return err
}

func (c *testWSClient) writeMasked(fin bool, opcode byte, payload []byte) error {
	_ = c.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	return writeMaskedFrame(c.conn, fin, opcode, payload)
}

func (c *testWSClient) readFrame(timeout time.Duration) (opcode byte, payload []byte, err error) {
	_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
	var hdr [2]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return 0, nil, err
	}
	op := hdr[0] & 0x0F
	ln := uint64(hdr[1] & 0x7F)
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
	buf := make([]byte, int(ln))
	if ln > 0 {
		if _, err := io.ReadFull(c.br, buf); err != nil {
			return 0, nil, err
		}
	}
	return op, buf, nil
}

func (c *testWSClient) Close() error { return c.conn.Close() }

func TestWSProtocolCodecAndEdgeCases(t *testing.T) {
	// 1. upgradeWebSocket negative validation paths.
	for _, tc := range []struct {
		name string
		req  *http.Request
	}{
		{"non_get", httptest.NewRequest(http.MethodPost, "/ws", nil)},
		{"no_headers", httptest.NewRequest(http.MethodGet, "/ws", nil)},
		{"bad_version", func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/ws", nil)
			r.Header.Set("Connection", "Upgrade")
			r.Header.Set("Upgrade", "websocket")
			r.Header.Set("Sec-WebSocket-Version", "8")
			return r
		}()},
		{"missing_key", func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/ws", nil)
			r.Header.Set("Connection", "keep-alive, Upgrade")
			r.Header.Set("Upgrade", "websocket")
			r.Header.Set("Sec-WebSocket-Version", "13")
			return r
		}()},
		{"no_hijacker", func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/ws", nil)
			r.Header.Set("Connection", "Upgrade")
			r.Header.Set("Upgrade", "websocket")
			r.Header.Set("Sec-WebSocket-Version", "13")
			r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
			return r
		}()},
	} {
		if _, err := upgradeWebSocket(httptest.NewRecorder(), tc.req); err == nil {
			t.Fatalf("upgradeWebSocket(%s): expected error", tc.name)
		}
	}

	// 2. Fragmented continuation frames + Ping -> Pong + Pong ignored + large server write.
	c1, c2 := net.Pipe()
	srvWS := &wsConn{conn: c1, br: bufio.NewReader(c1)}
	cli := &testWSClient{conn: c2, br: bufio.NewReader(c2)}
	defer srvWS.Close()
	defer cli.Close()

	go func() {
		_ = cli.writeMasked(true, wsOpPing, []byte("hb"))
		_ = cli.writeMasked(true, wsOpPong, []byte("ignored"))
		_ = cli.writeMasked(false, wsOpText, []byte("hello "))
		_ = cli.writeMasked(true, wsOpContinuation, []byte("world"))
	}()

	// Client should receive automatic Pong for its Ping while server reads fragmented text.
	pongCh := make(chan []byte, 1)
	go func() {
		op, pl, err := cli.readFrame(2 * time.Second)
		if err == nil && op == wsOpPong {
			pongCh <- pl
		}
	}()

	op, pl, err := srvWS.readMessage(2 * time.Second)
	if err != nil || op != wsOpText || string(pl) != "hello world" {
		t.Fatalf("fragmented readMessage got op=%d pl=%q err=%v", op, pl, err)
	}
	select {
	case p := <-pongCh:
		if string(p) != "hb" {
			t.Fatalf("expected Pong payload 'hb', got %q", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Pong reply")
	}

	// Exercise both small coalesced (<=4096B) and large (>4096B) writeFrame paths.
	bigPayload := bytes.Repeat([]byte("A"), 5000)
	go func() {
		_ = srvWS.writeBinary([]byte("small"))
		_ = srvWS.writeBinary(bigPayload)
		_ = srvWS.writePing()
	}()
	for _, want := range []struct {
		op byte
		pl []byte
	}{
		{wsOpBinary, []byte("small")},
		{wsOpBinary, bigPayload},
		{wsOpPing, nil},
	} {
		gotOp, gotPl, rErr := cli.readFrame(2 * time.Second)
		if rErr != nil || gotOp != want.op || !bytes.Equal(gotPl, want.pl) {
			t.Fatalf("server writeFrame mismatch: op=%d len=%d err=%v (want op=%d len=%d)", gotOp, len(gotPl), rErr, want.op, len(want.pl))
		}
	}

	// 3. >64 KiB frame rejected with close code 1009 (errWSFrameLarge).
	p1, p2 := net.Pipe()
	wsLarge := &wsConn{conn: p1, br: bufio.NewReader(p1)}
	cliLarge := &testWSClient{conn: p2, br: bufio.NewReader(p2)}
	go func() {
		// Header claiming 70,000-byte masked frame (server rejects before reading body).
		var hdr [10]byte
		hdr[0] = 0x80 | wsOpBinary
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], 70000)
		_, _ = p2.Write(hdr[:])
	}()
	closeCodeCh := make(chan uint16, 1)
	go func() {
		op, pl, rErr := cliLarge.readFrame(2 * time.Second)
		if rErr == nil && op == wsOpClose && len(pl) >= 2 {
			closeCodeCh <- binary.BigEndian.Uint16(pl[:2])
		}
	}()
	if _, _, err := wsLarge.readMessage(2 * time.Second); !errors.Is(err, errWSFrameLarge) {
		t.Fatalf("expected errWSFrameLarge, got %v", err)
	}
	select {
	case code := <-closeCodeCh:
		if code != 1009 {
			t.Fatalf("expected close code 1009, got %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for 1009 close frame")
	}
	_ = wsLarge.Close()
	_ = wsLarge.Close() // idempotent
	_ = cliLarge.Close()

	// 4. Unmasked client frame rejected (errWSProtocol).
	u1, u2 := net.Pipe()
	wsUnmasked := &wsConn{conn: u1, br: bufio.NewReader(u1)}
	go func() {
		_, _ = u2.Write([]byte{0x81, 0x02, 'h', 'i'}) // mask bit 0
	}()
	if _, _, err := wsUnmasked.readMessage(2 * time.Second); !errors.Is(err, errWSProtocol) {
		t.Fatalf("expected errWSProtocol for unmasked frame, got %v", err)
	}
	_ = wsUnmasked.Close()
	_ = u2.Close()
}

func TestTerminalWSRoundTripResizeOriginCapAndCleanup(t *testing.T) {
	restoreKDF := auth.SetPBKDF2IterationsForTest(1000)
	defer restoreKDF()

	srv, err := New(Config{
		DataDir:        t.TempDir(),
		BindAddr:       "127.0.0.1:18105",
		AllowShell:     true,
		DeadmanSeconds: 30,
		Version:        "1.3.0-ws",
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	defer srv.Close()

	h := srv.Handler()
	ts := httptest.NewServer(h)
	defer ts.Close()

	sess, csrf := setupAdmin(t, h, "")

	// 1. Before enabling settings.allow_shell, terminal WS must return 403 shell_disabled.
	_, respDis, err := dialTestWS(t, ts.URL, "/api/v1/terminal/ws", sess, ts.URL)
	if err != nil || respDis == nil || respDis.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 while settings.allow_shell=false, got resp=%v err=%v", respDis, err)
	}

	// Enable settings.allow_shell via Settings API.
	curSettings, err := srv.store.LoadSettings()
	if err != nil {
		t.Fatal(err)
	}
	curSettings.AllowShell = true
	if _, _, err := srv.store.SaveSettings(curSettings, "admin", "test"); err != nil {
		t.Fatal(err)
	}
	srv.refreshSettingsCache()
	_ = csrf

	// 2. Cross-origin Origin header must be rejected with 403 origin_denied.
	_, respOrigin, err := dialTestWS(t, ts.URL, "/api/v1/terminal/ws", sess, "https://evil.example")
	if err != nil || respOrigin == nil || respOrigin.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 origin_denied, got resp=%v err=%v", respOrigin, err)
	}

	// 3. Valid upgrade + ready frame + echo command round-trip + resize + fragmented input + Ping/Pong.
	cli, resp, err := dialTestWS(t, ts.URL, "/api/v1/terminal/ws?cols=100&rows=30", sess, ts.URL)
	if err != nil || resp == nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("valid WS upgrade failed: resp=%v err=%v", resp, err)
	}
	defer cli.Close()

	op, readyBytes, err := cli.readFrame(3 * time.Second)
	if err != nil || op != wsOpText {
		t.Fatalf("expected ready text frame, got op=%d err=%v", op, err)
	}
	var readyMsg struct {
		Type        string `json:"type"`
		SessionID   string `json:"session_id"`
		Mode        string `json:"mode"`
		Interactive bool   `json:"interactive"`
	}
	if err := json.Unmarshal(readyBytes, &readyMsg); err != nil || readyMsg.Type != "ready" || readyMsg.SessionID == "" || !readyMsg.Interactive {
		t.Fatalf("unexpected ready payload: %s (err=%v)", string(readyBytes), err)
	}

	// Verify active session appears cleanly in GET /api/v1/terminal/sessions (tests mutex-protected setMode).
	sessRec, _ := doJSON(t, h, http.MethodGet, "/api/v1/terminal/sessions", nil, sess, "", "")
	if sessRec.Code != http.StatusOK || !strings.Contains(sessRec.Body.String(), readyMsg.SessionID) {
		t.Fatalf("expected active session %q in /terminal/sessions, got %d %s", readyMsg.SessionID, sessRec.Code, sessRec.Body.String())
	}

	// Send resize control frame, Ping, and fragmented echo input.
	if err := cli.writeMasked(true, wsOpText, []byte(`{"type":"resize","cols":120,"rows":40}`)); err != nil {
		t.Fatalf("write resize: %v", err)
	}
	if err := cli.writeMasked(true, wsOpPing, []byte("ping-term")); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	if err := cli.writeMasked(false, wsOpText, []byte(`{"type":"input","data":"echo KEEL_`)); err != nil {
		t.Fatalf("write frag1: %v", err)
	}
	if err := cli.writeMasked(true, wsOpContinuation, []byte(`WS_ROUNDTRIP\n"}`)); err != nil {
		t.Fatalf("write frag2: %v", err)
	}

	var output bytes.Buffer
	sawPong := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		fOp, fPl, rErr := cli.readFrame(2 * time.Second)
		if rErr != nil {
			t.Fatalf("readFrame during echo failed: %v (output=%q)", rErr, output.String())
		}
		if fOp == wsOpPong && string(fPl) == "ping-term" {
			sawPong = true
		}
		if fOp == wsOpBinary {
			output.Write(fPl)
		}
		if sawPong && strings.Contains(output.String(), "KEEL_WS_ROUNDTRIP") {
			break
		}
	}
	if !sawPong {
		t.Fatal("did not receive Pong reply for terminal Ping")
	}
	if !strings.Contains(output.String(), "KEEL_WS_ROUNDTRIP") {
		t.Fatalf("expected KEEL_WS_ROUNDTRIP in terminal output, got %q", output.String())
	}

	// 4. Open 3 more sessions (reaching maxTerminalSessions=4), then verify 5th returns 429.
	extra := make([]*testWSClient, 0, maxTerminalSessions-1)
	for i := 1; i < maxTerminalSessions; i++ {
		c, r, dErr := dialTestWS(t, ts.URL, "/api/v1/terminal/ws", sess, ts.URL)
		if dErr != nil || r == nil || r.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("session #%d upgrade failed: resp=%v err=%v", i+1, r, dErr)
		}
		_, _, _ = c.readFrame(3 * time.Second) // drain ready frame
		extra = append(extra, c)
	}
	_, respCap, err := dialTestWS(t, ts.URL, "/api/v1/terminal/ws", sess, ts.URL)
	if err != nil || respCap == nil || respCap.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on session #%d exceeding maxTerminalSessions=%d, got resp=%v err=%v", maxTerminalSessions+1, maxTerminalSessions, respCap, err)
	}

	// 5. Disconnect all sessions cleanly and verify registry drains to 0.
	_ = cli.writeMasked(true, wsOpClose, []byte{0x03, 0xe8})
	_ = cli.Close()
	for _, c := range extra {
		_ = c.writeMasked(true, wsOpClose, []byte{0x03, 0xe8})
		_ = c.Close()
	}
	testsim.Eventually(t, 4*time.Second, func() bool {
		return len(srv.terminals.list()) == 0
	}, "terminal sessions should drain to 0 after disconnect")
}

func TestLinuxPipeShellFallbackAndIdempotentClose(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux pipe fallback test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sh, err := startLinuxPipeShell(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("startLinuxPipeShell: %v", err)
	}
	if sh.Mode() != "pipe" {
		t.Fatalf("expected mode=pipe, got %q", sh.Mode())
	}
	if err := sh.Resize(100, 30); err != nil {
		t.Fatalf("pipe Resize should be nil, got %v", err)
	}
	if _, err := sh.Write([]byte("echo KEEL_PIPE_OK\nexit\n")); err != nil {
		t.Fatalf("pipe Write: %v", err)
	}
	out, _ := io.ReadAll(sh)
	if !strings.Contains(string(out), "KEEL_PIPE_OK") {
		t.Fatalf("expected KEEL_PIPE_OK from pipe shell, got %q", string(out))
	}
	// Close must be safe to invoke multiple times.
	if err := sh.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := sh.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestWSDoubleCloseSuppressedRFC6455(t *testing.T) {
	c1, c2 := net.Pipe()
	srvWS := &wsConn{conn: c1, br: bufio.NewReader(c1)}
	cli := &testWSClient{conn: c2, br: bufio.NewReader(c2)}

	closeCount := make(chan int, 1)
	go func() {
		count := 0
		for {
			op, _, err := cli.readFrame(2 * time.Second)
			if err != nil {
				break
			}
			if op == wsOpClose {
				count++
			}
		}
		closeCount <- count
	}()

	if err := srvWS.writeClose(1000, "first"); err != nil {
		t.Fatalf("first writeClose failed: %v", err)
	}
	if err := srvWS.writeClose(1000, "second"); !errors.Is(err, errWSClosed) {
		t.Fatalf("second writeClose expected errWSClosed, got %v", err)
	}
	if err := srvWS.writeText([]byte("after-close")); !errors.Is(err, errWSClosed) {
		t.Fatalf("writeText after Close expected errWSClosed, got %v", err)
	}
	if err := srvWS.writeBinary([]byte("bin-after-close")); !errors.Is(err, errWSClosed) {
		t.Fatalf("writeBinary after Close expected errWSClosed, got %v", err)
	}
	if err := srvWS.writePing(); !errors.Is(err, errWSClosed) {
		t.Fatalf("writePing after Close expected errWSClosed, got %v", err)
	}
	_ = srvWS.Close()
	_ = cli.Close()

	if got := <-closeCount; got != 1 {
		t.Fatalf("expected exactly 1 Close frame on wire per RFC 6455 §5.5.1, got %d", got)
	}
}
