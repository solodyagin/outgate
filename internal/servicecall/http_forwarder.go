package servicecall

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"time"
)

// ErrNoReadyTunnel reports unavailable routing before a request was sent.
var ErrNoReadyTunnel = errors.New("outgate: no ready tunnel for HTTP request")

// NewHTTPForwarder applies the same streaming limits and deadlines as the
// signed listener to ordinary HTTP. The caller selects a single transport
// and validates request metadata before using the handler.
func NewHTTPForwarder(policy HTTPPolicy, transport http.RoundTripper, rewrite func(*httputil.ProxyRequest), modify func(*http.Response) error) (http.Handler, error) {
	policy, err := policy.normalized()
	if err != nil || transport == nil || rewrite == nil {
		return nil, ErrConfig
	}
	logger := log.New(io.Discard, "", 0)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > policy.MaxRequestBodyBytes {
			if r.ProtoMajor == 1 {
				w.Header().Set("Connection", "close")
			}
			reject(w, http.StatusRequestEntityTooLarge)
			return
		}
		base := r.Context()
		if policy.RequestTimeout > 0 {
			var stop context.CancelFunc
			base, stop = context.WithTimeoutCause(base, policy.RequestTimeout, errRequestTimeout)
			defer stop()
		}
		ctx, cancel := context.WithCancelCause(base)
		defer cancel(nil)
		controller := http.NewResponseController(w)
		state := &exchangeIO{controller: controller, cancel: cancel}
		stopped := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			state.abort()
			close(stopped)
		})
		defer func() {
			if !stop() {
				<-stopped
			}
			if ctx.Err() == nil {
				_ = controller.SetReadDeadline(time.Time{})
				_ = controller.SetWriteDeadline(time.Time{})
			}
		}()
		proxy := httputil.ReverseProxy{
			Transport: ordinaryHTTPTransport{timedTransport{next: transport, ctx: ctx, cancel: state.fail, policy: policy, ioState: state}},
			Rewrite:   rewrite,
			ModifyResponse: func(response *http.Response) error {
				if response.StatusCode < 200 || response.StatusCode > 599 {
					return errors.New("outgate: invalid ordinary HTTP response")
				}
				if modify != nil {
					return modify(response)
				}
				return nil
			},
			ErrorLog: logger,
			ErrorHandler: func(_ http.ResponseWriter, req *http.Request, proxyErr error) {
				if req.ProtoMajor == 1 {
					w.Header().Set("Connection", "close")
				}
				status := state.status(ctx, http.StatusBadGateway)
				if status == http.StatusBadGateway {
					var netTimeout interface{ Timeout() bool }
					switch {
					case errors.Is(proxyErr, ErrNoReadyTunnel):
						w.Header().Set("Retry-After", "1")
						status = http.StatusServiceUnavailable
					case errors.As(proxyErr, &netTimeout) && netTimeout.Timeout():
						status = http.StatusGatewayTimeout
					}
				}
				_ = controller.SetWriteDeadline(time.Now().Add(policy.BodyIdleTimeout))
				reject(w, status)
			},
		}
		writer := &deadlineWriter{ResponseWriter: w, ctx: ctx, idle: policy.BodyIdleTimeout, cancel: state.fail, ioState: state}
		proxy.ServeHTTP(writer, r.WithContext(ctx))
		_ = writer.FlushError()
	}), nil
}

// The origin's body reader may populate trailers during Read or Close. Return
// a separate response so they are never advertised or copied to the browser.
type ordinaryHTTPTransport struct{ http.RoundTripper }

func (t ordinaryHTTPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	response, err := t.RoundTripper.RoundTrip(req)
	if err != nil || response == nil {
		return response, err
	}
	result := *response
	result.Trailer = nil
	return &result, nil
}
