package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

func exerciseWebSocketDrain(root, public, keys string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	open, closeIdle, err := browserWebSocketRequests(ctx, root, public, keys)
	if err != nil {
		return err
	}
	defer closeIdle()
	origin := "https://" + public
	var active []io.ReadWriteCloser
	for range 2 {
		response, err := open("reader", "draining-session", origin)
		if err != nil {
			return err
		}
		conn, err := acceptWebSocketResponse(response)
		if err != nil {
			return err
		}
		defer conn.Close()
		active = append(active, conn)
		if err := expectWebSocketEcho(conn, "before drain"); err != nil {
			return err
		}
	}
	full, err := open("reader", "draining-session", origin)
	if err != nil {
		return err
	}
	_ = full.Body.Close()
	if full.StatusCode != http.StatusTooManyRequests {
		return fmt.Errorf("expected both session slots to be held, got %d", full.StatusCode)
	}

	// The process owner starts SIGTERM only after both upgraded sockets exist.
	fmt.Println("ready")
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		return err
	}
	started := time.Now()
	probe := func() (int, error) {
		response, err := open("reader", "new-session", origin)
		if err != nil {
			return 0, err
		}
		_ = response.Body.Close()
		return response.StatusCode, nil
	}
	for {
		status, err := probe()
		if err != nil {
			return fmt.Errorf("new Upgrade during drain: %w", err)
		}
		if status == http.StatusServiceUnavailable {
			break
		}
		if status != http.StatusSwitchingProtocols || time.Since(started) > 3*time.Second {
			return fmt.Errorf("new Upgrade returned %d during drain", status)
		}
		time.Sleep(50 * time.Millisecond)
	}
	for {
		status, err := probe()
		if err != nil || status != http.StatusServiceUnavailable {
			return fmt.Errorf("drain readmitted a WebSocket: %d, %v", status, err)
		}
		for _, conn := range active {
			if err := expectWebSocketEcho(conn, "during drain"); err != nil {
				return fmt.Errorf("active WebSocket closed after %s: %w", time.Since(started), err)
			}
		}
		if time.Since(started) >= 28*time.Second {
			break
		}
		time.Sleep(min(time.Second, time.Until(started.Add(28*time.Second))))
	}

	type closure struct {
		elapsed time.Duration
		err     error
	}
	closed := make(chan closure, len(active))
	for _, conn := range active {
		go func() {
			_, err := conn.Read(make([]byte, 1))
			closed <- closure{time.Since(started), err}
		}()
	}
	for range active {
		select {
		case result := <-closed:
			timeout, network := result.err.(net.Error)
			if result.err == nil || network && timeout.Timeout() || result.elapsed < 29*time.Second || result.elapsed > 35*time.Second {
				return fmt.Errorf("WebSocket closure after %s, expected force at 30s: %v", result.elapsed, result.err)
			}
		case <-ctx.Done():
			return fmt.Errorf("WebSockets survived the drain deadline: %w", ctx.Err())
		}
	}
	return nil
}
