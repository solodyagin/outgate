package servicecall

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type trackedBody struct {
	io.ReadCloser
	closed atomic.Bool
	read   atomic.Int64
}

func (b *trackedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.read.Add(int64(n))
	return n, err
}
func (b *trackedBody) Close() error { b.closed.Store(true); return b.ReadCloser.Close() }

func TestSignedBodyLimits(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		for _, scenario := range []string{"request_declared", "request_streamed", "request_exact", "response_declared", "response_streamed", "response_exact"} {
			t.Run(fmt.Sprintf("h2=%v/%s", h2, scenario), func(t *testing.T) {
				f := testFixture(t)
				f.config.HTTP.MaxRequestBodyBytes = 8
				f.config.HTTP.MaxResponseBodyBytes = 8
				requestData := "streamed"
				if strings.HasPrefix(scenario, "request_") && scenario != "request_exact" {
					requestData += "!"
				}
				responseData := "response"
				if strings.HasPrefix(scenario, "response_") && scenario != "response_exact" {
					responseData += "!"
				}
				var calls atomic.Int32
				var uploaded atomic.Int64
				var dispatchContext context.Context
				body := &trackedBody{ReadCloser: io.NopCloser(strings.NewReader(responseData))}
				customTransport(f, func(r *http.Request) (*http.Response, error) {
					calls.Add(1)
					dispatchContext = r.Context()
					n, err := io.Copy(io.Discard, r.Body)
					uploaded.Store(n)
					_ = r.Body.Close()
					if err != nil {
						return nil, err
					}
					length := int64(len(responseData))
					if scenario == "response_streamed" || scenario == "response_exact" {
						length = -1
					}
					return &http.Response{StatusCode: 200, Header: make(http.Header), Body: body, ContentLength: length}, nil
				})
				configured, err := NewServer(f.config)
				must(t, err)
				done := make(chan struct{})
				server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					defer close(done)
					if h2 && r.ProtoMajor != 2 {
						t.Error("HTTP/2 not negotiated")
					}
					configured.Handler.ServeHTTP(w, r)
				}))
				server.TLS = configured.TLSConfig
				server.EnableHTTP2 = h2
				server.StartTLS()
				defer server.Close()
				tr := &http.Transport{TLSClientConfig: f.clientTLS, ForceAttemptHTTP2: h2}
				defer tr.CloseIdleConnections()
				client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
				req := signedRequest(t, server.URL, publicURI, callerID, 0, f.call)
				req.Body = io.NopCloser(strings.NewReader(requestData))
				req.ContentLength = int64(len(requestData))
				if scenario == "request_streamed" || scenario == "request_exact" {
					req.ContentLength = -1
				}
				response, err := client.Do(req)
				must(t, err)
				data, readErr := io.ReadAll(response.Body)
				_ = response.Body.Close()
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Fatal("handler retained ownership")
				}
				wantStatus := 200
				if strings.HasPrefix(scenario, "request_") && scenario != "request_exact" {
					wantStatus = 413
				}
				if scenario == "response_declared" {
					wantStatus = 502
				}
				if response.StatusCode != wantStatus {
					t.Fatalf("status %d, want %d", response.StatusCode, wantStatus)
				}
				if scenario == "request_declared" {
					if calls.Load() != 0 || f.replay.count() != 0 {
						t.Fatal("declared oversize admitted")
					}
					return
				}
				if calls.Load() != 1 || uploaded.Load() > 8 {
					t.Fatal("retry or excess upload", calls.Load(), uploaded.Load())
				}
				if scenario == "request_streamed" || scenario == "response_declared" || scenario == "response_streamed" {
					wantCause := errResponseTooLarge
					if scenario == "request_streamed" {
						wantCause = errRequestTooLarge
					}
					if !errors.Is(context.Cause(dispatchContext), wantCause) {
						t.Fatal("overflow cancellation cause", context.Cause(dispatchContext))
					}
				}
				if scenario == "response_streamed" {
					if readErr == nil || len(data) > 8 || body.read.Load() != 9 {
						t.Fatal("overflow did not abort bounded stream", len(data), readErr, body.read.Load())
					}
				} else if readErr != nil {
					t.Fatal(readErr)
				}
				if strings.HasSuffix(scenario, "exact") && string(data) != "response" {
					t.Fatal("exact boundary truncated", string(data))
				}
				if scenario == "response_declared" && body.read.Load() != 0 {
					t.Fatal("read declared oversized response")
				}
				if strings.HasPrefix(scenario, "response_") && !body.closed.Load() {
					t.Fatal("response body not closed")
				}
			})
		}
	}
}

func TestBodyPolicyValidation(t *testing.T) {
	for _, p := range []HTTPPolicy{{MaxRequestBodyBytes: -1}, {MaxResponseBodyBytes: -1}, {MaxRequestBodyBytes: 9007199254740992}, {MaxResponseBodyBytes: 9007199254740992}} {
		if _, err := p.normalized(); !errors.Is(err, ErrConfig) {
			t.Fatal("invalid body budget accepted", p, err)
		}
	}
	p, err := (HTTPPolicy{}).normalized()
	must(t, err)
	if p.MaxRequestBodyBytes != 100<<20 || p.MaxResponseBodyBytes != 100<<20 {
		t.Fatal("defaults")
	}
}

func TestResponseRepresentationLengthIsNotBodySize(t *testing.T) {
	for _, tc := range []struct {
		method string
		status int
	}{{"HEAD", 200}, {"GET", 204}, {"GET", 304}} {
		t.Run(fmt.Sprintf("%s/%d", tc.method, tc.status), func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			p, err := (HTTPPolicy{MaxResponseBodyBytes: 1}).normalized()
			must(t, err)
			body := &trackedBody{ReadCloser: http.NoBody}
			tr := timedTransport{ctx: ctx, cancel: cancel, policy: p, next: transport{send: func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.status, ContentLength: 100, Body: body}, nil
			}}}
			req := httptest.NewRequest(tc.method, "https://gateway.test/", nil).WithContext(ctx)
			resp, err := tr.RoundTrip(req)
			must(t, err)
			_, err = io.Copy(io.Discard, resp.Body)
			must(t, err)
			must(t, resp.Body.Close())
			if ctx.Err() != nil || !body.closed.Load() {
				t.Fatal("representation length rejected or body leaked")
			}
		})
	}
}

func TestBodyLimitProbeRetainsIdleCancellation(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	source := &trackedBody{ReadCloser: io.NopCloser(io.MultiReader(strings.NewReader("12345678"), &pacedBody{ctx: ctx, delay: time.Hour, remaining: 1}))}
	body := &limitedBody{ReadCloser: &idleBody{ReadCloser: source, ctx: ctx, idle: 20 * time.Millisecond, cancel: cancel, cause: errDownloadIdle, remaining: -1}, remaining: 8, cancel: cancel, cause: errResponseTooLarge}
	n, err := io.Copy(io.Discard, body)
	if n != 8 || !errors.Is(err, errDownloadIdle) || !errors.Is(context.Cause(ctx), errDownloadIdle) {
		t.Fatal("boundary probe lost idle budget", n, err, context.Cause(ctx))
	}
	must(t, body.Close())
	if !source.closed.Load() {
		t.Fatal("body not closed")
	}
}

func TestDeclaredOversizeRejectsWithoutWaitingForUpload(t *testing.T) {
	f := testFixture(t)
	f.config.HTTP.MaxRequestBodyBytes = 8
	configured, err := NewServer(f.config)
	must(t, err)
	address, _ := runServer(t, configured, f.clientTLS)
	parsed, err := url.Parse(address)
	must(t, err)
	conn, err := tls.Dial("tcp", parsed.Host, f.clientTLS)
	must(t, err)
	defer conn.Close()
	must(t, conn.SetDeadline(time.Now().Add(time.Second)))
	req := signedRequest(t, address, publicURI, callerID, 0, f.call)
	_, err = fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 9\r\n", req.URL.RequestURI(), req.Host)
	must(t, err)
	must(t, req.Header.Write(conn))
	_, err = io.WriteString(conn, "\r\n")
	must(t, err)
	response, err := http.ReadResponse(bufio.NewReader(conn), req)
	must(t, err)
	defer response.Body.Close()
	if response.StatusCode != 413 || !response.Close || f.replay.count() != 0 || f.calls.Load() != 0 {
		t.Fatal("oversize upload admitted or left reusable", response.StatusCode, response.Close)
	}
}
