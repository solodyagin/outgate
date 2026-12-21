package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const fixtureIssuer = "https://issuer.outgate.test"

func writeTestKeys(dir string) error {
	for _, profile := range []string{"access", "delegation"} {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return err
		}
		pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, profile+".pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), 0600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, profile+".test-key"), x509.MarshalPKCS1PrivateKey(key), 0600); err != nil {
			return err
		}
	}
	return nil
}

func signedFixture(dir, profile, aud, client, role string) (string, error) {
	return fixtureToken(dir, profile, aud, client, role, "demo-session")
}

func fixtureToken(dir, profile, aud, client, role, sid string) (string, error) {
	key, err := loadFixtureKey(dir, profile)
	if err != nil {
		return "", err
	}
	now := time.Now().Unix()
	claims := map[string]any{
		"iss": fixtureIssuer, "aud": aud, "sub": "demo-user", "sid": sid,
		"jti": profile + "-token", "iat": now, "exp": now + 60, "roles": []string{role},
	}
	typ := "at+jwt"
	kid := profile + "-1"
	if profile != "access" {
		typ = "outgate-delegation+jwt"
		claims["act"] = map[string]string{"sub": client}
		if profile == "delegation-next" {
			kid = "delegation-2"
		}
	} else {
		claims["client_id"] = client
	}
	h, err := json.Marshal(map[string]string{"alg": "RS256", "typ": typ, "kid": kid})
	if err != nil {
		return "", err
	}
	p, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func loadFixtureKey(dir, profile string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(filepath.Join(dir, profile+".test-key"))
	if err != nil {
		return nil, err
	}
	defer clear(data)
	return x509.ParsePKCS1PrivateKey(data)
}

func checkBrowser(authority string, roots *x509.CertPool, keys string) error {
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, test := range []struct {
		key, audience, role string
		status              int
	}{
		{"", "", "", http.StatusUnauthorized},
		{"access", "demo", "reader", http.StatusOK},
		{"access", "demo", "guest", http.StatusForbidden},
		{"access", "other", "reader", http.StatusUnauthorized},
		{"delegation", "demo", "reader", http.StatusUnauthorized},
	} {
		req, err := http.NewRequest(http.MethodGet, "https://"+authority+"/protected", nil)
		if err != nil {
			return err
		}
		req.Header.Set("X-User-ID", "unverified")
		req.Header.Set("X-User-Roles", "[\"reader\"]")
		if test.key != "" {
			token, err := signedFixture(keys, test.key, test.audience, "browser", test.role)
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if err != nil || resp.StatusCode != test.status || (test.status == http.StatusOK && string(body) != "protected route\n") {
			return fmt.Errorf("browser JWT case %q returned %d, want %d", test.key, resp.StatusCode, test.status)
		}
	}
	return nil
}
