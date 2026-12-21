package deployment

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"
	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate-sdk/replay"
	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/registry"
)

// ProvisionMilestone explicitly creates a NEW private demo installation. It
// never overwrites a directory or repairs/restores existing state. Test CA keys
// live only during issuance. Grant secrets are written once, never printed.
func ProvisionMilestone(ctx context.Context, directory, https, quic, serviceHTTPS, artifactPath string) (failure error) {
	if ctx == nil || ctx.Err() != nil || directory == "" {
		return ErrMilestone
	}
	root, err := filepath.Abs(directory)
	if err != nil {
		return ErrMilestone
	}
	until := time.Now().UTC().Truncate(time.Second).Add(45 * time.Minute)
	c := MilestoneInstallation{Profile: MilestoneProfile, HTTPS: https, QUIC: quic, ServiceHTTPS: serviceHTTPS, ValidUntil: until, MinimumRevision: 4}
	if _, err = rand.Read(c.ControlEpoch[:]); err != nil {
		return ErrMilestone
	}
	if _, err = rand.Read(c.ReplayEpoch[:]); err != nil {
		return ErrMilestone
	}
	if c.validate() != nil {
		return ErrMilestone
	}
	artifact, err := os.Open(artifactPath)
	if err != nil {
		return ErrMilestone
	}
	info, err := artifact.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 1<<30 {
		artifact.Close()
		return ErrMilestone
	}
	hash := sha256.New()
	copied, err := io.Copy(hash, io.LimitReader(artifact, (1<<30)+1))
	after, statErr := artifact.Stat()
	artifact.Close()
	if err != nil || statErr != nil || copied != info.Size() || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		return ErrMilestone
	}
	artifactDigest := "sha256:" + hex.EncodeToString(hash.Sum(nil))
	if os.Mkdir(root, 0700) != nil {
		return ErrMilestone
	}
	defer func() {
		if failure != nil {
			failure = ErrMilestone
		}
	}()
	write := func(name string, b []byte) error {
		f, err := os.OpenFile(filepath.Join(root, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, err = f.Write(b)
		syncErr := f.Sync()
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if syncErr != nil {
			return syncErr
		}
		return closeErr
	}
	document := func(name string, v any) error {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		defer clear(b)
		return write(name, append(b, '\n'))
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Outgate isolated milestone CA"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: until.Add(5 * time.Minute), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		return err
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	if err = write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})); err != nil {
		return err
	}
	issue := func(serial int64, service, instance string, server bool) (*x509.Certificate, error) {
		public, private, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return nil, e
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Minute), NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature}
		prefix := "service"
		if server {
			prefix = "gateway"
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			for _, address := range []string{https, quic, serviceHTTPS} {
				host, _, _ := net.SplitHostPort(address)
				leaf.IPAddresses = append(leaf.IPAddresses, net.ParseIP(host))
			}
		} else {
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		leaf.URIs = []*url.URL{{Scheme: "spiffe", Host: "outgate.test", Path: "/service/" + service + "/instance/" + instance}}
		der, e := x509.CreateCertificate(rand.Reader, leaf, ca, public, key)
		if e != nil {
			return nil, e
		}
		encoded, e := x509.MarshalPKCS8PrivateKey(private)
		if e != nil {
			return nil, e
		}
		defer clear(encoded)
		chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
		if e = write(prefix+".pem", chain); e != nil {
			return nil, e
		}
		if e = write(prefix+"-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})); e != nil {
			return nil, e
		}
		return x509.ParseCertificate(der)
	}
	if _, err = issue(2, "gateway", "gateway-1", true); err != nil {
		return err
	}
	leaf, err := issue(3, "demo", "demo-1", false)
	if err != nil {
		return err
	}
	for _, name := range []string{"caller.key", "recipient.key"} {
		var secret [32]byte
		if _, err = rand.Read(secret[:]); err != nil {
			return err
		}
		if err = write(name, []byte(base64.StdEncoding.EncodeToString(secret[:]))); err != nil {
			return err
		}
		clear(secret[:])
	}
	control, routes, replayConfig := milestoneState(root, c)
	if err = controlstate.Initialize(ctx, control); err != nil {
		return err
	}
	store, err := controlstate.Open(ctx, control)
	if err != nil {
		return err
	}
	defer store.Close()
	change := func() (controlstate.Change, error) {
		revision, e := store.Revision(ctx)
		if e != nil {
			return controlstate.Change{}, e
		}
		id, e := uuid.NewV7()
		return controlstate.Change{OperationID: id.String(), Actor: "operator:milestone-provision", ExpectedRevision: revision, Reason: "explicit isolated demo installation"}, e
	}
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)

	ch, err := change()
	if err != nil {
		return err
	}
	grant, err := store.IssueGrant(ctx, ch, controlstate.GrantBinding{ServiceID: "demo", InstanceID: "demo-1", Version: "1.0.0", Paths: []string{"/hello"}, PathMode: "preserve", SPKI: hex.EncodeToString(spki[:]), ArtifactDigest: artifactDigest, ExpiresAt: until, CredentialGeneration: 1})
	if err != nil {
		return err
	}
	ch, err = change()
	if err != nil {
		return err
	}
	if _, err = store.ReplaceAccess(ctx, ch, controlstate.AccessSnapshot{}); err != nil {
		return err
	}
	reg, err := registry.New(routes)
	if err != nil {
		return err
	}
	snapshot, err := reg.MarshalSnapshot()
	if err != nil {
		return err
	}
	ch, err = change()
	if err != nil {
		return err
	}
	if _, err = store.CommitRegistry(ctx, ch, routes, snapshot, nil); err != nil {
		return err
	}
	if err = store.Close(); err != nil {
		return err
	}
	if err = replay.InitializeSQLite(ctx, replayConfig); err != nil {
		return err
	}
	// Recipient epoch is pinned from the trusted installation, never learned
	// from the HTTPS response. It must match the credential source epoch.
	serviceEpoch := c.ControlEpoch
	credentialConfig := revocation.CredentialSQLiteConfig{Path: filepath.Join(root, "service-revocations.db"), Epoch: serviceEpoch, ServiceID: "demo", Owners: []string{"demo", "gateway"}, Capacity: 1024, MaxBatch: 128}
	if err = revocation.InitializeCredentialSQLite(ctx, credentialConfig); err != nil {
		return err
	}
	if err = write("grant", []byte(grant.DeploymentGrant)); err != nil {
		return err
	}
	if err = document("credentials.json", map[string]string{"generation": "1", "certificate_file": "service.pem", "private_key_file": "service-key.pem", "deployment_grant_file": "grant"}); err != nil {
		return err
	}
	caps := v1.BaselineCapabilities()
	registration := v1.Register{Type: "register", ProtocolVersion: 1, ProtocolMinor: 1, Capabilities: caps, RequiredCapabilities: caps, ServiceID: "demo", InstanceID: "demo-1", Version: "1.0.0", Paths: []string{"/hello"}, PathMode: "preserve", MaxConcurrentRequests: 16, ReadinessCheckConfigured: true}
	serviceConfig := map[string]any{"profile": MilestoneProfile, "artifact_digest": artifactDigest, "address": quic, "revocation_endpoint": "https://" + serviceHTTPS + "/outgate/revocations", "server_name": hostMilestone(quic), "trust_domain": "outgate.test", "registration": registration, "grant_id": grant.Record.GrantID, "valid_until": until, "revocation_epoch": serviceEpoch}
	if err = document("service.json", serviceConfig); err != nil {
		return err
	}
	return document("gateway.json", c)
}

func hostMilestone(address string) string { host, _, _ := net.SplitHostPort(address); return host }
