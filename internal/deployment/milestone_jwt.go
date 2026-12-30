package deployment

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"time"

	"github.com/solodyagin/outgate-sdk/delegation"
	"github.com/solodyagin/outgate/internal/tlsfiles"
)

const protectedMilestoneProfile = "protected-http-milestone-v1"
const milestoneBrowserEvents = "/protected/events"
const milestoneBrowserSocket = "/protected/socket"

// MilestoneJWTFiles are public keys supplied by an operator-controlled issuer.
// The bounded profile owns no signing credentials or token issuance.
type MilestoneJWTFiles struct {
	Issuer, AccessKey, DelegationKey string
	PublisherArtifact                string
	JWKSURL, JWKSCA                  string
	BrowserSSE                       bool
	BrowserWebSocket                 bool
	WSS                              bool
	MixedUpload                      bool
	PrivateNetwork                   bool
}

type milestoneJWT struct {
	Issuer           string `json:"issuer"`
	DelegationKey    []byte `json:"delegation_key,omitempty"`
	JWKSURL          string `json:"jwks_url,omitempty"`
	PublisherGrantID string `json:"publisher_grant_id,omitempty"`
	BrowserSSE       bool   `json:"browser_sse,omitempty"`
	BrowserWebSocket bool   `json:"browser_websocket,omitempty"`
}

func (c milestoneJWT) issuerPlan(caFile string) IssuerPlan {
	return IssuerPlan{caFile: caFile, profile: delegation.IssuerConfig{
		Issuer: c.Issuer, Claims: delegation.ClaimMap{UserID: "sub", Roles: "roles", SessionID: "sid"},
		Interval: 30 * time.Second, JWKS: delegation.JWKSConfig{URL: c.JWKSURL, TTL: 90 * time.Second},
	}}
}

func milestoneIssuerRoots(ctx context.Context, c milestoneJWT, path string) ([]byte, error) {
	set, err := tlsfiles.LoadRootSet(ctx, path)
	if err != nil {
		return nil, err
	}
	profile := c.issuerPlan(path).profile
	profile.JWKS.Roots = set.Pool
	issuer, err := delegation.NewIssuer(profile)
	if err != nil {
		return nil, ErrMilestone
	}
	defer issuer.Shutdown(context.Background())
	var roots []byte
	for _, cert := range set.Certificates {
		roots = append(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	return roots, nil
}

func (c milestoneJWT) verifier(until time.Time) (*delegation.Verifier, error) {
	key, err := milestoneRSA(c.DelegationKey)
	if err != nil {
		return nil, err
	}
	return delegation.New(delegation.Config{
		Issuer: c.Issuer, Claims: delegation.ClaimMap{UserID: "sub", Roles: "roles", SessionID: "sid"},
		Keys: delegation.KeySnapshot{Keys: map[string]*rsa.PublicKey{"delegation-1": key}, LoadedAt: time.Now(), ValidUntil: until},
	})
}

func milestoneRSA(der []byte) (*rsa.PublicKey, error) {
	if len(der) == 0 || len(der) > 1024 {
		return nil, ErrMilestone
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	key, ok := parsed.(*rsa.PublicKey)
	if err != nil || !ok || key.N.BitLen() < 2048 || key.N.BitLen() > 4096 || key.E != 65537 {
		return nil, ErrMilestone
	}
	return key, nil
}

func readMilestoneJWTKey(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 2048 {
		return nil, ErrMilestone
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, ErrMilestone
	}
	defer file.Close()
	current, err := file.Stat()
	if err != nil || !os.SameFile(info, current) {
		return nil, ErrMilestone
	}
	data, err := io.ReadAll(io.LimitReader(file, 2049))
	if err != nil || len(data) > 2048 || !bytes.HasPrefix(data, []byte("-----BEGIN PUBLIC KEY-----")) {
		return nil, ErrMilestone
	}
	block, tail := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(tail)) != 0 {
		return nil, ErrMilestone
	}
	key, err := milestoneRSA(block.Bytes)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKIXPublicKey(key)
}
