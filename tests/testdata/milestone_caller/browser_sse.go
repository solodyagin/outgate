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
		ForceAttemptHTTP2: true, ResponseHeaderTimeout: 4 * time.Second,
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
	watch := func(sid string) (*http.Response, error) {
		resp, err := open("reader", sid, origin)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != 200 || resp.ProtoMajor != 2 || resp.Header.Get("Content-Type") != "text/event-stream" || resp.Header.Get("Cache-Control") != "no-store" {
			resp.Body.Close()
			return nil, fmt.Errorf("invalid HTTPS SSE response (%d, %s)", resp.StatusCode, resp.Proto)
		}
		return resp, nil
	}
	revoked, err := watch("demo-session")
	if err != nil {
		return err
	}
	defer revoked.Body.Close()
	sibling, err := watch("unrelated-session")
	if err != nil {
		return err
	}
	defer sibling.Body.Close()
	opened := time.Now()
	if err = readHeartbeat(sibling.Body); err != nil {
		return fmt.Errorf("sibling did not stream: %w", err)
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
