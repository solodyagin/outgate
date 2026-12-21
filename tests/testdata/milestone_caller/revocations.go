package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/revocation"
)

func publishFixture(root string) error {
	var c struct {
		Authority  string    `json:"authority"`
		GrantID    string    `json:"grant_id"`
		Issuer     string    `json:"issuer"`
		Epoch      [32]byte  `json:"epoch"`
		ValidUntil time.Time `json:"valid_until"`
	}
	data, err := os.ReadFile(filepath.Join(root, "issuer-publisher.json"))
	if err != nil || json.Unmarshal(data, &c) != nil {
		return fmt.Errorf("load issuer installation")
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(root, "issuer.pem"), filepath.Join(root, "issuer-key.pem"))
	if err != nil {
		return err
	}
	roots, err := fixtureRoots(root)
	if err != nil {
		return err
	}
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{pair}}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	origin := "https://" + c.Authority
	req, err := http.NewRequest(http.MethodGet, origin+"/outgate/revocations?scope=user", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Outgate-Deployment-Grant-ID", c.GrantID)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, v1.MaxControlBytes+1))
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		return fmt.Errorf("issuer cursor returned %d", resp.StatusCode)
	}
	snapshot, err := v1.DecodeUserRevocationsResponse(body)
	epoch := hex.EncodeToString(c.Epoch[:])
	if err != nil || snapshot.Epoch != epoch || snapshot.ServiceID != "issuer" || !snapshot.Full || snapshot.Gap {
		return fmt.Errorf("issuer cursor epoch mismatch")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	publisher, err := revocation.NewPublisher(ctx, revocation.PublisherConfig{
		Endpoint: origin + "/outgate/session-revocations", TrustDomain: "outgate.test", ServiceID: "issuer",
		GrantID: c.GrantID, Epoch: c.Epoch, ServerRoots: roots, Certificate: pair,
		CredentialExpiresAt: c.ValidUntil, MaxActive: 1,
	})
	if err != nil {
		return err
	}
	defer publisher.Shutdown(context.Background())
	op, err := uuid.NewV7()
	if err != nil {
		return err
	}
	command := v1.SessionRevocationRequest{
		Epoch: epoch, ExpectedRevision: snapshot.Cursor, Reason: "revoke fixture session",
		Kind: "sid", Issuer: c.Issuer, Value: "demo-session",
		ExpiresAt: v1.U64(c.ValidUntil.Add(30 * time.Second).Unix()),
	}
	receipt, err := publisher.Publish(ctx, op.String(), command)
	if err != nil {
		return err
	}
	retry, err := publisher.Publish(ctx, op.String(), command)
	if err != nil {
		return fmt.Errorf("issuer exact replay did not return the original receipt: %w", err)
	}
	if retry != receipt {
		return fmt.Errorf("issuer exact replay changed the original receipt")
	}
	return nil
}

func fixtureRoots(root string) (*x509.CertPool, error) {
	ca, err := os.ReadFile(filepath.Join(root, "ca.pem"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("load trust roots")
	}
	return roots, nil
}

func checkRevokedBrowser(root, public, keys string) error {
	roots, err := fixtureRoots(root)
	if err != nil {
		return err
	}
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, test := range []struct {
		sid  string
		want int
	}{{"demo-session", http.StatusForbidden}, {"unrelated-session", http.StatusOK}} {
		deadline := time.Now().Add(8 * time.Second)
		for {
			// Each request observes a new snapshot and uses a newly minted access JWT.
			token, err := fixtureToken(keys, "access", "demo", "browser", "reader", test.sid)
			if err != nil {
				return err
			}
			req, err := http.NewRequest(http.MethodGet, "https://"+public+"/protected", nil)
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			resp.Body.Close()
			if resp.StatusCode == test.want {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("snapshot check returned %d, want %d", resp.StatusCode, test.want)
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	return nil
}
