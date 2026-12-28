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

func exerciseWebSocketDrain(root, public, keys string, revoke bool) error {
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
		response, err := open("reader", "demo-session", origin)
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
	full, err := open("reader", "demo-session", origin)
	if err != nil {
		return err
	}
	_ = full.Body.Close()
	if full.StatusCode != http.StatusTooManyRequests {
		return fmt.Errorf("expected both session slots to be held, got %d", full.StatusCode)
	}
	if revoke {
		response, err := open("reader", "unrelated-session", origin)
		if err != nil {
			return err
		}
		sibling, err := acceptWebSocketResponse(response)
		if err != nil {
			return err
		}
		defer sibling.Close()
		active = append(active, sibling)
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
		if revoke && time.Since(started) >= 6*time.Second {
			if err := publishFixture(root); err != nil {
				return fmt.Errorf("publish revocation during drain: %w", err)
			}
			if err := awaitWebSocketClosure(ctx, active[:2], time.Now(), 0, 8*time.Second); err != nil {
				return fmt.Errorf("revocation did not close both selected WebSockets during drain: %w", err)
			}
			active = active[2:]
			revoke = false
		}
		if time.Since(started) >= 28*time.Second {
			break
		}
		time.Sleep(min(time.Second, time.Until(started.Add(28*time.Second))))
	}
	return awaitWebSocketClosure(ctx, active, started, 29*time.Second, 35*time.Second)
}

func awaitWebSocketClosure(ctx context.Context, active []io.ReadWriteCloser, started time.Time, earliest, latest time.Duration) error {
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
	timer := time.NewTimer(time.Until(started.Add(latest)))
	defer timer.Stop()
	for range active {
		select {
		case result := <-closed:
			timeout, network := result.err.(net.Error)
			if result.err == nil || network && timeout.Timeout() || result.elapsed < earliest || result.elapsed > latest {
				return fmt.Errorf("unexpected WebSocket closure after %s: %v", result.elapsed, result.err)
			}
		case <-timer.C:
			return fmt.Errorf("WebSocket still open after %s", latest)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
