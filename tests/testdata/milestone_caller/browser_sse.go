package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

func exerciseBrowserSSE(root, public, keys string) error {
	roots, err := fixtureRoots(root)
	if err != nil {
		return err
	}
	transport := &http.Transport{
		ForceAttemptHTTP2: true, MaxConnsPerHost: 1, ResponseHeaderTimeout: 4 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	origin := "https://" + public
	ctx, cancel := context.WithTimeout(context.Background(), 28*time.Second)
	defer cancel()
	open := func(role, session, from string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/protected/events", nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Origin", from)
		if role != "" {
			token, err := fixtureToken(keys, "access", "demo", "browser", role, session)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return client.Do(req)
	}
	for _, test := range []struct {
		role, origin string
		status       int
	}{{"", origin, 401}, {"viewer", origin, 403}, {"reader", "https://other.invalid", 403}} {
		resp, err := open(test.role, "demo-session", test.origin)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != test.status {
			return fmt.Errorf("SSE access check returned %d, want %d", resp.StatusCode, test.status)
		}
	}
	validateStream := func(resp *http.Response) (*http.Response, error) {
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 || resp.Header.Get("Content-Type") != "text/event-stream" || resp.Header.Get("Cache-Control") != "no-store" {
			resp.Body.Close()
			return nil, fmt.Errorf("invalid HTTPS SSE response (%d, %s)", resp.StatusCode, resp.Proto)
		}
		return resp, nil
	}
	watch := func(sid string) (*http.Response, error) {
		resp, err := open("reader", sid, origin)
		if err != nil {
			return nil, err
		}
		return validateStream(resp)
	}
	revoked, err := watch("demo-session")
	if err != nil {
		return err
	}
	defer revoked.Body.Close()
	opened := time.Now()
	second, err := watch("demo-session")
	if err != nil {
		return err
	}
	defer second.Body.Close()
	if err = readHeartbeat(second.Body); err != nil {
		return fmt.Errorf("second stream in the same session did not stream: %w", err)
	}
	limited := func(resp *http.Response) error {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusTooManyRequests || resp.ProtoMajor != 2 || resp.Header.Get("Retry-After") != "1" {
			return fmt.Errorf("expected HTTPS quota response 429 with Retry-After: 1, got %d (%s)", resp.StatusCode, resp.Proto)
		}
		return nil
	}
	blocked, err := open("reader", "demo-session", origin)
	if err != nil {
		return err
	}
	if err = limited(blocked); err != nil {
		return err
	}
	sibling, err := watch("unrelated-session")
	if err != nil {
		return err
	}
	defer sibling.Body.Close()
	if err = readHeartbeat(sibling.Body); err != nil {
		return fmt.Errorf("independent session did not stream while the quota was full: %w", err)
	}
	if err = second.Body.Close(); err != nil {
		return fmt.Errorf("close second stream: %w", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := open("reader", "demo-session", origin)
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusTooManyRequests {
			replacement, err := validateStream(resp)
			if err != nil {
				return fmt.Errorf("open replacement stream: %w", err)
			}
			defer replacement.Body.Close()
			if err = readHeartbeat(replacement.Body); err != nil {
				return fmt.Errorf("replacement did not stream after slot release: %w", err)
			}
			if err = replacement.Body.Close(); err != nil {
				return fmt.Errorf("close replacement stream: %w", err)
			}
			break
		}
		if err = limited(resp); err != nil {
			return err
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("session quota remained full after closing the second stream")
		}
		time.Sleep(time.Second)
	}
	if err = readHeartbeat(revoked.Body); err != nil {
		return fmt.Errorf("session did not stream: %w", err)
	}
	for time.Since(opened) <= 5*time.Second {
		if err = readHeartbeat(revoked.Body); err != nil {
			return fmt.Errorf("SSE did not outlive the initial credential lease: %w", err)
		}
	}
	if err = publishFixture(root); err != nil {
		return err
	}
	published := time.Now()
	for err == nil && time.Since(published) < 8*time.Second {
		err = readHeartbeat(revoked.Body)
	}
	if err == nil || errors.Is(err, io.EOF) || ctx.Err() != nil || time.Since(published) >= 8*time.Second {
		return fmt.Errorf("revoked SSE did not reset within the observation window: %v", err)
	}
	// Drain any buffered heartbeats and observe an additional one from the
	// unrelated session after the other stream was reset.
	observed := time.Now()
	for time.Since(observed) < 1500*time.Millisecond {
		if err = readHeartbeat(sibling.Body); err != nil {
			return fmt.Errorf("unrelated SSE stopped: %w", err)
		}
	}
	reopened, err := open("reader", "demo-session", origin)
	if err != nil {
		return err
	}
	reopened.Body.Close()
	if reopened.StatusCode != http.StatusForbidden {
		return fmt.Errorf("revoked session reopened SSE with %d", reopened.StatusCode)
	}
	return nil
}

func readHeartbeat(body io.Reader) error {
	const event = "event: heartbeat\ndata: ready\n\n"
	var got [len(event)]byte
	if _, err := io.ReadFull(body, got[:]); err != nil {
		return err
	}
	if string(got[:]) != event {
		return fmt.Errorf("unexpected SSE event")
	}
	return nil
}
