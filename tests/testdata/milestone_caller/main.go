// Command milestone_caller exercises the separate mTLS caller in the loopback test.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/solodyagin/outgate-sdk/httpsig"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
)

func main() {
	if len(os.Args) >= 3 && (os.Args[1] == "publish" || os.Args[1] == "revoked" || os.Args[1] == "rotate" || os.Args[1] == "jwks-keys" || os.Args[1] == "browser-sse" || os.Args[1] == "browser-websocket" || os.Args[1] == "websocket-drain") {
		var err error
		switch {
		case os.Args[1] == "publish" && len(os.Args) == 3:
			err = publishFixture(os.Args[2])
		case os.Args[1] == "revoked" && len(os.Args) == 6:
			err = exercise(os.Args[2], os.Args[3], os.Args[4], os.Args[5], "revoked")
			if err == nil {
				err = checkRevokedBrowser(os.Args[2], os.Args[4], os.Args[5])
			}
		case os.Args[1] == "rotate" && len(os.Args) == 6:
			err = exercise(os.Args[2], os.Args[3], os.Args[4], os.Args[5], "rotate")
		case os.Args[1] == "jwks-keys" && len(os.Args) == 3:
			err = writeJWKSFixtures(os.Args[2])
		case os.Args[1] == "browser-sse" && len(os.Args) == 5:
			err = exerciseBrowserSSE(os.Args[2], os.Args[3], os.Args[4])
		case os.Args[1] == "browser-websocket" && len(os.Args) == 5:
			err = exerciseBrowserWebSocket(os.Args[2], os.Args[3], os.Args[4])
		case os.Args[1] == "websocket-drain" && len(os.Args) == 5:
			err = exerciseWebSocketDrain(os.Args[2], os.Args[3], os.Args[4], false)
		case os.Args[1] == "websocket-drain" && len(os.Args) == 6 && os.Args[5] == "revoke":
			err = exerciseWebSocketDrain(os.Args[2], os.Args[3], os.Args[4], true)
		default:
			err = fmt.Errorf("invalid issuer fixture command")
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "keys" {
		if err := writeTestKeys(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 5 {
		if err := exercise(os.Args[1], os.Args[2], os.Args[3], os.Args[4], ""); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "expected installation and service HTTPS authority")
		os.Exit(1)
	}
	if err := exercise(os.Args[1], os.Args[2], "", "", ""); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type fixtureStatusError struct{ got, want int }

func (e fixtureStatusError) Error() string { return fmt.Sprintf("got HTTP %d, want %d", e.got, e.want) }

func exercise(root, authority, public, keys, scenario string) error {
	pair, err := tls.LoadX509KeyPair(filepath.Join(root, "caller.pem"), filepath.Join(root, "caller-key.pem"))
	if err != nil {
		return fmt.Errorf("load caller certificate")
	}
	ca, err := os.ReadFile(filepath.Join(root, "ca.pem"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return fmt.Errorf("load caller trust roots")
	}
	encoded, err := os.ReadFile(filepath.Join(root, "caller.key"))
	if err != nil {
		return fmt.Errorf("load caller signing key")
	}
	defer clear(encoded)
	key, err := base64.StdEncoding.Strict().DecodeString(string(encoded))
	if err != nil || len(key) != 32 {
		return fmt.Errorf("decode caller signing key")
	}
	defer clear(key)
	grant, err := os.ReadFile(filepath.Join(root, "caller-grant-id"))
	if err != nil || len(grant) == 0 {
		return fmt.Errorf("load caller grant")
	}
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{pair}}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	signer, err := httpsig.New(httpsig.Config{Leg: httpsig.Call})
	if err != nil {
		return err
	}
	headers := []v1.Header{
		{"x-outgate-caller-service", "caller"}, {"x-outgate-target-service", "demo"},
		{"x-outgate-context-headers", "[]"}, {"x-outgate-hop-limit", "8"},
		{"x-outgate-deployment-grant-id", string(grant)},
	}
	sign := func(method, path string, fields []v1.Header) (httpsig.Headers, error) {
		return signer.Sign(httpsig.Request{Method: method, Scheme: "https", Authority: authority, RawURI: path, Headers: fields}, "caller-1", key, time.Now())
	}
	send := func(method, path string, fields []v1.Header, signature httpsig.Headers, want int, wantBody string) error {
		req, err := http.NewRequest(method, "https://"+authority+path, nil)
		if err != nil {
			return fmt.Errorf("create signed call")
		}
		for _, header := range fields {
			req.Header.Set(header[0], header[1])
		}
		if signature.Signature != "" {
			req.Header.Set("Signature", signature.Signature)
			req.Header.Set("Signature-Input", signature.SignatureInput)
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("send signed call: %w", err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode != want {
			return fixtureStatusError{got: resp.StatusCode, want: want}
		}
		if err != nil || (want == http.StatusOK && string(body) != wantBody) {
			return fmt.Errorf("%s %s returned %d, want %d with expected response", method, path, resp.StatusCode, want)
		}
		return nil
	}
	withAssertion := func(profile, aud, actor, role, headerRole string) ([]v1.Header, error) {
		assertion, err := signedFixture(keys, profile, aud, actor, role)
		if err != nil {
			return nil, err
		}
		fields := append([]v1.Header(nil), headers...)
		fields[2][1] = "[\"x-user-id\",\"x-user-roles\"]"
		return append(fields, v1.Header{"x-user-id", "demo-user"}, v1.Header{"x-user-roles", fmt.Sprintf("[%q]", headerRole)}, v1.Header{"x-outgate-user-assertion", assertion}), nil
	}
	sendAssertion := func(profile string, status int) error {
		fields, err := withAssertion(profile, "demo", "caller", "reader", "reader")
		if err != nil {
			return err
		}
		sig, err := sign(http.MethodGet, "/protected", fields)
		if err != nil {
			return err
		}
		return send(http.MethodGet, "/protected", fields, sig, status, "protected route\n")
	}
	if scenario == "revoked" {
		return sendAssertion("delegation", http.StatusForbidden)
	}
	if scenario == "rotate" {
		deadline := time.Now().Add(40 * time.Second)
		for {
			err := sendAssertion("delegation-next", http.StatusOK)
			if err == nil {
				break
			}
			var status fixtureStatusError
			if !errors.As(err, &status) || status.got != http.StatusUnauthorized || time.Now().After(deadline) {
				return fmt.Errorf("new delegation key did not become active: %w", err)
			}
			time.Sleep(time.Second)
		}
		if err := sendAssertion("delegation", http.StatusUnauthorized); err != nil {
			return fmt.Errorf("previous delegation key still accepted: %w", err)
		}
		return checkBrowser(public, roots, keys)
	}
	get, err := sign(http.MethodGet, "/hello", headers)
	if err != nil {
		return err
	}
	if err = send(http.MethodGet, "/hello", headers, get, http.StatusOK, "Hello from Outgate service!\n"); err != nil {
		return err
	}
	if err = send(http.MethodGet, "/hello", headers, get, http.StatusUnauthorized, ""); err != nil {
		return err
	}
	if err = send(http.MethodGet, "/hello", headers, httpsig.Headers{}, http.StatusUnauthorized, ""); err != nil {
		return err
	}
	post, err := sign(http.MethodPost, "/hello", headers)
	if err != nil {
		return err
	}
	if err := send(http.MethodPost, "/hello", headers, post, http.StatusForbidden, ""); err != nil || public == "" {
		return err
	}
	if err := checkBrowser(public, roots, keys); err != nil {
		return err
	}
	bg, err := sign(http.MethodGet, "/protected", headers)
	if err != nil {
		return err
	}
	if err := send(http.MethodGet, "/protected", headers, bg, http.StatusForbidden, ""); err != nil {
		return err
	}
	for _, test := range []struct {
		aud, actor, role, headerRole string
		status                       int
	}{
		{"demo", "caller", "reader", "reader", http.StatusOK},
		{"demo", "caller", "guest", "guest", http.StatusForbidden},
		{"other", "caller", "reader", "reader", http.StatusUnauthorized},
		{"demo", "other", "reader", "reader", http.StatusUnauthorized},
		{"demo", "caller", "guest", "reader", http.StatusUnauthorized},
	} {
		// Respect the profile's two signed requests per second.
		time.Sleep(500 * time.Millisecond)
		fields, err := withAssertion("delegation", test.aud, test.actor, test.role, test.headerRole)
		if err != nil {
			return err
		}
		sig, err := sign(http.MethodGet, "/protected", fields)
		if err != nil {
			return err
		}
		if err := send(http.MethodGet, "/protected", fields, sig, test.status, "protected route\n"); err != nil {
			return err
		}
	}
	return nil
}
