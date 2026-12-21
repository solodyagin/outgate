// Command milestone_caller exercises the separate mTLS caller in the loopback test.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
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
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "expected installation and service HTTPS authority")
		os.Exit(1)
	}
	if err := exercise(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func exercise(root, authority string) error {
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
	sign := func(method string) (httpsig.Headers, error) {
		return signer.Sign(httpsig.Request{Method: method, Scheme: "https", Authority: authority, RawURI: "/hello", Headers: headers}, "caller-1", key, time.Now())
	}
	send := func(method string, signature httpsig.Headers, want int) error {
		req, err := http.NewRequest(method, "https://"+authority+"/hello", nil)
		if err != nil {
			return fmt.Errorf("create signed call")
		}
		for _, header := range headers {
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
		if err != nil || resp.StatusCode != want || (want == http.StatusOK && string(body) != "Hello from Outgate service!\n") {
			return fmt.Errorf("%s returned %d, want %d with expected response", method, resp.StatusCode, want)
		}
		return nil
	}
	get, err := sign(http.MethodGet)
	if err != nil {
		return err
	}
	if err = send(http.MethodGet, get, http.StatusOK); err != nil {
		return err
	}
	if err = send(http.MethodGet, get, http.StatusUnauthorized); err != nil {
		return err
	}
	if err = send(http.MethodGet, httpsig.Headers{}, http.StatusUnauthorized); err != nil {
		return err
	}
	post, err := sign(http.MethodPost)
	if err != nil {
		return err
	}
	return send(http.MethodPost, post, http.StatusForbidden)
}
