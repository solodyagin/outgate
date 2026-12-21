package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func writeJWKSFixtures(dir string) error {
	if err := writeTestKeys(dir); err != nil {
		return err
	}
	next, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, "delegation-next.test-key"), x509.MarshalPKCS1PrivateKey(next), 0600); err != nil {
		return err
	}
	initial, err := loadFixtureKey(dir, "delegation")
	if err != nil {
		return err
	}
	for _, entry := range []struct {
		file, kid string
		key       *rsa.PublicKey
	}{{"jwks-initial.json", "delegation-1", &initial.PublicKey}, {"jwks-next.json", "delegation-2", &next.PublicKey}} {
		jwk := map[string]string{
			"kid": entry.kid, "kty": "RSA", "alg": "RS256", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(entry.key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(entry.key.E)).Bytes()),
		}
		body, err := json.Marshal(map[string]any{"keys": []map[string]string{jwk}})
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, entry.file), body, 0600); err != nil {
			return err
		}
	}
	rootPublic, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	leafPublic, leafKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(15 * time.Minute),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, rootPublic, rootKey)
	if err != nil {
		return err
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, leafPublic, rootKey)
	if err != nil {
		return err
	}
	leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return err
	}
	defer clear(leafKeyDER)
	for _, file := range []struct {
		name, kind string
		der        []byte
	}{{"jwks-ca.pem", "CERTIFICATE", caDER}, {"jwks-server.pem", "CERTIFICATE", leafDER}, {"jwks-server.key", "PRIVATE KEY", leafKeyDER}} {
		if err = os.WriteFile(filepath.Join(dir, file.name), pem.EncodeToMemory(&pem.Block{Type: file.kind, Bytes: file.der}), 0600); err != nil {
			return err
		}
	}
	return nil
}
