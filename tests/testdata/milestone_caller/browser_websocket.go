package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"time"
)

func browserWebSocketRequests(ctx context.Context, root, public, keys string) (func(string, string, string) (*http.Response, error), func(), error) {
	roots, err := fixtureRoots(root)
	if err != nil {
		return nil, nil, err
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{Protocols: protocols, ResponseHeaderTimeout: 5 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	origin := "https://" + public
	open := func(role, session, from string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/protected/socket?mode=echo", nil)
		if err != nil {
			return nil, err
		}
		if deadline, ok := ctx.Deadline(); ok {
			// The upgraded body owns the socket. Bound its I/O even after
			// net/http has handed it over to the caller.
			trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
				_ = info.Conn.SetDeadline(deadline)
			}}
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
		}
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		req.Header.Set("Sec-WebSocket-Version", "13")
		if from != "" {
			req.Header.Set("Origin", from)
		}
		if role != "" {
			token, err := fixtureToken(keys, "access", "demo", "browser", role, session)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return client.Do(req)
	}
	return open, transport.CloseIdleConnections, nil
}

func acceptWebSocketResponse(response *http.Response) (io.ReadWriteCloser, error) {
	conn, upgraded := response.Body.(io.ReadWriteCloser)
	if response.StatusCode != http.StatusSwitchingProtocols || !upgraded ||
		response.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		_ = response.Body.Close()
		return nil, fmt.Errorf("invalid public WebSocket handshake (%d)", response.StatusCode)
	}
	return conn, nil
}

func exerciseBrowserWebSocket(root, public, keys string) error {
	origin := "https://" + public
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	open, closeIdle, err := browserWebSocketRequests(ctx, root, public, keys)
	if err != nil {
		return err
	}
	defer closeIdle()
	for _, test := range []struct {
		role, origin string
		status       int
	}{{"", origin, 401}, {"viewer", origin, 403}, {"reader", "https://other.invalid", 403}, {"reader", "", 403}} {
		response, err := open(test.role, "demo-session", test.origin)
		if err != nil {
			return err
		}
		_ = response.Body.Close()
		if response.StatusCode != test.status {
			return fmt.Errorf("WebSocket access check returned %d, want %d", response.StatusCode, test.status)
		}
	}
	watch := func(session string) (io.ReadWriteCloser, error) {
		response, err := open("reader", session, origin)
		if err != nil {
			return nil, err
		}
		return acceptWebSocketResponse(response)
	}
	first, err := watch("demo-session")
	if err != nil {
		return err
	}
	defer first.Close()
	second, err := watch("demo-session")
	if err != nil {
		return err
	}
	defer second.Close()
	// Exercise the connections after the template's handshake handlers returned.
	time.Sleep(1200 * time.Millisecond)
	if err := expectWebSocketEcho(second, "second"); err != nil {
		return err
	}
	response, err := open("reader", "demo-session", origin)
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusTooManyRequests || response.Header.Get("Retry-After") != "1" {
		return fmt.Errorf("WebSocket session quota returned %d", response.StatusCode)
	}
	sibling, err := watch("unrelated-session")
	if err != nil {
		return err
	}
	defer sibling.Close()
	if err := second.Close(); err != nil {
		return err
	}
	var replacement io.ReadWriteCloser
	deadline := time.Now().Add(6 * time.Second)
	for replacement == nil {
		response, err := open("reader", "demo-session", origin)
		if err != nil {
			return err
		}
		if response.StatusCode != http.StatusTooManyRequests {
			replacement, err = acceptWebSocketResponse(response)
			if err != nil {
				return err
			}
			break
		}
		_ = response.Body.Close()
		if !time.Now().Before(deadline) {
			return fmt.Errorf("WebSocket slot stayed occupied after close")
		}
		time.Sleep(200 * time.Millisecond)
	}
	defer replacement.Close()
	if err := expectWebSocketEcho(replacement, "slot reused"); err != nil {
		return err
	}
	if err := expectWebSocketEcho(first, "still open"); err != nil {
		return err
	}
	if err := publishFixture(root); err != nil {
		return err
	}
	published := time.Now()
	for _, conn := range []io.ReadWriteCloser{first, replacement} {
		_, err := conn.Read(make([]byte, 1))
		if timeout, ok := err.(net.Error); err == nil || ok && timeout.Timeout() || ctx.Err() != nil || time.Since(published) > 8*time.Second {
			return fmt.Errorf("revoked public WebSocket stayed open: %v", err)
		}
	}
	if err := expectWebSocketEcho(sibling, "unrelated survives"); err != nil {
		return err
	}
	response, err = open("reader", "demo-session", origin)
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		return fmt.Errorf("revoked session reopened with %d", response.StatusCode)
	}
	return nil
}

// Send and verify one short masked text frame on the live upgraded connection.
func expectWebSocketEcho(conn io.ReadWriter, message string) error {
	frame := make([]byte, 6+len(message))
	frame[0], frame[1] = 0x81, 0x80|byte(len(message))
	if _, err := rand.Read(frame[2:6]); err != nil {
		return err
	}
	for i := range len(message) {
		frame[6+i] = message[i] ^ frame[2+i%4]
	}
	if n, err := conn.Write(frame); err != nil || n != len(frame) {
		return fmt.Errorf("send WebSocket text: %d bytes, %v", n, err)
	}
	echo := make([]byte, 2+len(message))
	if _, err := io.ReadFull(conn, echo); err != nil {
		return fmt.Errorf("read WebSocket echo: %w", err)
	}
	if echo[0] != 0x81 || echo[1] != byte(len(message)) || string(echo[2:]) != message {
		return fmt.Errorf("unexpected WebSocket echo")
	}
	return nil
}
