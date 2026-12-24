package publichttp

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	"github.com/solodyagin/outgate-sdk/transport/quichttp"
	"github.com/solodyagin/outgate/internal/registry"
	"golang.org/x/net/http/httpguts"
)

const websocketWriteTimeout = 10 * time.Second

func (p *browserPolicy) allowWebSocket(r *http.Request, route registry.Decision, path, service string) bool {
	origins, upgrade := r.Header.Values("Origin"), r.Header.Values("Upgrade")
	return service == route.ServiceID && path == route.Prefix && r.ProtoMajor == 1 && r.ProtoMinor == 1 &&
		r.Method == http.MethodGet && r.ContentLength == 0 && len(r.TransferEncoding) == 0 &&
		len(origins) == 1 && p.origins[origins[0]] &&
		len(upgrade) == 1 && strings.EqualFold(upgrade[0], "websocket") &&
		httpguts.HeaderValuesContainsToken(r.Header.Values("Connection"), "Upgrade")
}

type websocketRoundTripper func(*http.Request) (*http.Response, error)

func (f websocketRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func serveWebSocket(w http.ResponseWriter, r *http.Request, tunnel http.RoundTripper,
	rewrite func(*httputil.ProxyRequest), modify func(*http.Response) error,
) {
	target, ok := tunnel.(interface {
		RoundTripWebSocket(*http.Request) (*http.Response, error)
	})
	if !ok {
		deny(w, r, http.StatusServiceUnavailable)
		return
	}
	proxy := httputil.ReverseProxy{
		Transport: websocketRoundTripper(func(r *http.Request) (*http.Response, error) {
			response, err := target.RoundTripWebSocket(r)
			if err != nil {
				return nil, err
			}
			result := *response
			result.Trailer = nil
			if response.StatusCode == http.StatusSwitchingProtocols {
				if conn, ok := response.Body.(io.ReadWriteCloser); ok {
					result.Body = &websocketBackend{conn}
				}
			}
			return &result, nil
		}),
		Rewrite:        rewrite,
		ModifyResponse: modify,
		ErrorLog:       log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var timeout net.Error
			switch {
			case errors.Is(err, quichttp.ErrBusy), errors.Is(err, quichttp.ErrQuiescing):
				deny(w, r, http.StatusServiceUnavailable)
			case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
				deny(w, r, http.StatusGatewayTimeout)
			default:
				deny(w, r, http.StatusBadGateway)
			}
		},
	}
	proxy.ServeHTTP(websocketWriter{ResponseWriter: w, ctx: r.Context()}, r)
}

type websocketWriter struct {
	http.ResponseWriter
	ctx context.Context
}

func (w websocketWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w websocketWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, buffered, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	// ReverseProxy copies from the hijacked Conn. Read through the HTTP
	// parser's buffer so bytes read ahead with the handshake reach the tunnel.
	context.AfterFunc(w.ctx, func() { _ = conn.Close() })
	client := &websocketClientConn{Conn: conn, reader: buffered.Reader}
	return client, bufio.NewReadWriter(buffered.Reader, bufio.NewWriter(client)), nil
}

type websocketClientConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *websocketClientConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func (c *websocketClientConn) Write(p []byte) (int, error) {
	if err := c.SetWriteDeadline(time.Now().Add(websocketWriteTimeout)); err != nil {
		return 0, err
	}
	defer c.SetWriteDeadline(time.Time{})
	return c.Conn.Write(p)
}

func (c *websocketClientConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return c.Close()
}

type websocketBackend struct{ io.ReadWriteCloser }

func (c *websocketBackend) Write(p []byte) (int, error) {
	stop := time.AfterFunc(websocketWriteTimeout, func() { _ = c.Close() })
	defer stop.Stop()
	return c.ReadWriteCloser.Write(p)
}

func (c *websocketBackend) CloseWrite() error {
	if half, ok := c.ReadWriteCloser.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return c.Close()
}
