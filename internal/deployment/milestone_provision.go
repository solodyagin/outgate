package deployment

import (
	"bytes"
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
	return provisionMilestone(ctx, directory, https, quic, serviceHTTPS, artifactPath, "", nil)
}

func ProvisionMixedMilestone(ctx context.Context, directory, https, quic, serviceHTTPS, artifactPath, callerArtifact string) error {
	if callerArtifact == "" {
		return ErrMilestone
	}
	return provisionMilestone(ctx, directory, https, quic, serviceHTTPS, artifactPath, callerArtifact, nil)
}

func ProvisionProtectedMilestone(ctx context.Context, directory, https, quic, serviceHTTPS, artifactPath, callerArtifact string, jwt MilestoneJWTFiles) error {
	managed := jwt.JWKSURL != "" && jwt.JWKSCA != ""
	if jwt.WSS && jwt.MixedUpload || callerArtifact == "" || jwt.Issuer == "" || jwt.AccessKey == "" ||
		(jwt.JWKSURL == "") != (jwt.JWKSCA == "") || (jwt.DelegationKey == "") != managed {
		return ErrMilestone
	}
	return provisionMilestone(ctx, directory, https, quic, serviceHTTPS, artifactPath, callerArtifact, &jwt)
}

func milestoneArtifact(path string) (string, error) {
	artifact, err := os.Open(path)
	if err != nil {
		return "", ErrMilestone
	}
	defer artifact.Close()
	info, err := artifact.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 1<<30 {
		return "", ErrMilestone
	}
	hash := sha256.New()
	copied, err := io.Copy(hash, io.LimitReader(artifact, (1<<30)+1))
	after, statErr := artifact.Stat()
	if err != nil || statErr != nil || copied != info.Size() || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		return "", ErrMilestone
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}

func provisionMilestone(ctx context.Context, directory, https, quic, serviceHTTPS, artifactPath, callerArtifact string, jwt *MilestoneJWTFiles) (failure error) {
	if ctx == nil || ctx.Err() != nil || directory == "" {
		return ErrMilestone
	}
	root, err := filepath.Abs(directory)
	if err != nil {
		return ErrMilestone
	}
	until := time.Now().UTC().Truncate(time.Second).Add(45 * time.Minute)
	c := MilestoneInstallation{Profile: MilestoneProfile, HTTPS: https, QUIC: quic, ServiceHTTPS: serviceHTTPS, ValidUntil: until, MinimumRevision: 4}
	if jwt != nil {
		c.MixedUpload, c.PrivateNetwork = jwt.MixedUpload, jwt.PrivateNetwork
		c.WSS = jwt.WSS || c.MixedUpload
		if c.MixedUpload {
			c.MinimumRevision++
		}
	}
	var callerDigest string
	if callerArtifact != "" {
		c.Profile = mixedMilestoneProfile
		c.MinimumRevision++
		callerDigest, err = milestoneArtifact(callerArtifact)
		if err != nil {
			return err
		}
	}
	var accessKey []byte
	var issuerRoots []byte
	var publisherDigest string
	if jwt != nil {
		c.Profile = protectedMilestoneProfile
		until = time.Now().UTC().Truncate(time.Second).Add(5 * time.Minute)
		c.ValidUntil = until
		accessKey, err = readMilestoneJWTKey(jwt.AccessKey)
		if err != nil {
			return err
		}
		c.JWT = &milestoneJWT{Issuer: jwt.Issuer, JWKSURL: jwt.JWKSURL, BrowserSSE: jwt.BrowserSSE, BrowserWebSocket: jwt.BrowserWebSocket}
		if jwt.JWKSURL != "" {
			issuerRoots, err = milestoneIssuerRoots(ctx, *c.JWT, jwt.JWKSCA)
			if err != nil {
				return ErrMilestone
			}
		} else {
			c.JWT.DelegationKey, err = readMilestoneJWTKey(jwt.DelegationKey)
			if err != nil || bytes.Equal(accessKey, c.JWT.DelegationKey) {
				return ErrMilestone
			}
		}
		if jwt.PublisherArtifact != "" {
			publisherDigest, err = milestoneArtifact(jwt.PublisherArtifact)
			if err != nil {
				return err
			}
			c.MinimumRevision++
		}
	}
	if _, err = rand.Read(c.ControlEpoch[:]); err != nil {
		return ErrMilestone
	}
	if _, err = rand.Read(c.ReplayEpoch[:]); err != nil {
		return ErrMilestone
	}
	if c.validate() != nil {
		return ErrMilestone
	}
	artifactDigest, err := milestoneArtifact(artifactPath)
	if err != nil {
		return err
	}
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
	issue := func(serial int64, service, instance, dir string, server bool) (*x509.Certificate, error) {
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
			switch service {
			case "caller", milestonePublisher:
				prefix = service
			}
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
		if e = write(filepath.Join(dir, prefix+".pem"), chain); e != nil {
			return nil, e
		}
		if e = write(filepath.Join(dir, prefix+"-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})); e != nil {
			return nil, e
		}
		return x509.ParseCertificate(der)
	}
	gatewayLeaf, err := issue(2, "gateway", "gateway-1", "", true)
	if err != nil {
		return err
	}
	leaf, err := issue(3, "demo", "demo-1", "", false)
	if err != nil {
		return err
	}
	const replicaDir = "wss-replica"
	var replicaLeaf *x509.Certificate
	if c.MixedUpload {
		if err = os.Mkdir(filepath.Join(root, replicaDir), 0700); err != nil {
			return err
		}
		if err = write(filepath.Join(replicaDir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})); err != nil {
			return err
		}
		replicaLeaf, err = issue(6, "demo", "demo-2", replicaDir, false)
		if err != nil {
			return err
		}
	}
	var callerLeaf *x509.Certificate
	if callerDigest != "" {
		callerLeaf, err = issue(4, "caller", "caller-1", "", false)
		if err != nil {
			return err
		}
	}
	for _, name := range []string{"caller.key", "recipient.key"} {
		var secret [32]byte
		if _, err = rand.Read(secret[:]); err != nil {
			return err
		}
		key := []byte(base64.StdEncoding.EncodeToString(secret[:]))
		clear(secret[:])
		err = write(name, key)
		if err == nil && replicaLeaf != nil && name == "recipient.key" {
			err = write(filepath.Join(replicaDir, name), key)
		}
		clear(key)
		if err != nil {
			return err
		}
	}
	control, routes, replayConfig := milestoneState(root, c)
	if publisherDigest != "" {
		addMilestonePublisherScopes(c.JWT.Issuer, control, routes)
	}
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
	issueServiceGrant := func(leaf *x509.Certificate, instance string) (controlstate.IssuedGrant, error) {
		ch, err := change()
		if err != nil {
			return controlstate.IssuedGrant{}, err
		}
		spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		return store.IssueGrant(ctx, ch, controlstate.GrantBinding{ServiceID: "demo", InstanceID: instance, Version: "1.0.0",
			Paths: c.paths(), PathMode: "preserve", SPKI: hex.EncodeToString(spki[:]), ArtifactDigest: artifactDigest, ExpiresAt: until, CredentialGeneration: 1})
	}
	grant, err := issueServiceGrant(leaf, "demo-1")
	if err != nil {
		return err
	}
	var replicaGrant controlstate.IssuedGrant
	if replicaLeaf != nil {
		replicaGrant, err = issueServiceGrant(replicaLeaf, "demo-2")
		if err != nil {
			return err
		}
	}
	var ch controlstate.Change
	var access controlstate.AccessSnapshot
	var callerGrantID string
	if callerLeaf != nil {
		ch, err = change()
		if err != nil {
			return err
		}
		spki := sha256.Sum256(callerLeaf.RawSubjectPublicKeyInfo)
		callerGrant, err := store.IssueGrant(ctx, ch, controlstate.GrantBinding{ServiceID: "caller", InstanceID: "caller-1", Version: "1.0.0", Paths: []string{"/caller"}, PathMode: "preserve", SPKI: hex.EncodeToString(spki[:]), ArtifactDigest: callerDigest, ExpiresAt: until, CredentialGeneration: 1})
		if err != nil {
			return err
		}
		callerGrantID = callerGrant.Record.GrantID
		if err = write("caller-grant-id", []byte(callerGrantID)); err != nil {
			return err
		}
		access.Policies = []controlstate.AccessPolicy{{Caller: "caller", Target: "demo", Paths: []string{"/hello"}, Methods: []string{"GET"}, AllowBackground: true}}
	}
	if c.JWT != nil {
		access.Policies = append(access.Policies, controlstate.AccessPolicy{Caller: "caller", Target: "demo", Paths: []string{"/protected"}, Methods: []string{"GET"}, AllowUserContext: true})
	}
	if publisherDigest != "" {
		publisherLeaf, err := issue(5, milestonePublisher, milestonePublisherInstance, "", false)
		if err != nil {
			return err
		}
		ch, err = change()
		if err != nil {
			return err
		}
		spki := sha256.Sum256(publisherLeaf.RawSubjectPublicKeyInfo)
		published, err := store.IssueGrant(ctx, ch, controlstate.GrantBinding{
			ServiceID: milestonePublisher, InstanceID: milestonePublisherInstance, Version: "1.0.0",
			Paths: []string{milestonePublisherPath}, PathMode: "preserve", SPKI: hex.EncodeToString(spki[:]),
			ArtifactDigest: publisherDigest, ExpiresAt: until, CredentialGeneration: 1,
		})
		if err != nil {
			return err
		}
		c.JWT.PublisherGrantID = published.Record.GrantID
		if err = document("issuer-publisher.json", milestonePublisherInstallation{
			Authority: serviceHTTPS, GrantID: c.JWT.PublisherGrantID, Issuer: c.JWT.Issuer,
			Epoch: c.ControlEpoch, ValidUntil: until,
		}); err != nil {
			return err
		}
	}
	ch, err = change()
	if err != nil {
		return err
	}
	if _, err = store.ReplaceAccess(ctx, ch, access); err != nil {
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
	writeService := func(dir, instance string, grant controlstate.IssuedGrant, useWSS bool) error {
		// Recipient epoch is pinned from the trusted installation, never learned
		// from the HTTPS response. It must match the credential source epoch.
		serviceEpoch := c.ControlEpoch
		credentialConfig := revocation.CredentialSQLiteConfig{Path: filepath.Join(root, dir, "service-revocations.db"), Epoch: serviceEpoch, ServiceID: "demo", Owners: control.CredentialRevocations.Recipients["demo"], Capacity: 1024, MaxBatch: 128}
		if err = revocation.InitializeCredentialSQLite(ctx, credentialConfig); err != nil {
			return err
		}
		if err = write(filepath.Join(dir, "grant"), []byte(grant.DeploymentGrant)); err != nil {
			return err
		}
		if err = document(filepath.Join(dir, "credentials.json"), map[string]string{"generation": "1", "certificate_file": "service.pem", "private_key_file": "service-key.pem", "deployment_grant_file": "grant"}); err != nil {
			return err
		}
		caps := v1.BaselineCapabilities()
		registration := v1.Register{Type: "register", ProtocolVersion: 1, ProtocolMinor: 1, Capabilities: caps, RequiredCapabilities: caps, ServiceID: "demo", InstanceID: instance, Version: "1.0.0", Paths: c.paths(), PathMode: "preserve", MaxConcurrentRequests: 16, ReadinessCheckConfigured: true}
		serviceConfig := map[string]any{"profile": c.Profile, "artifact_digest": artifactDigest, "address": quic, "revocation_endpoint": "https://" + serviceHTTPS + "/outgate/revocations", "server_name": hostMilestone(quic), "trust_domain": "outgate.test", "registration": registration, "grant_id": grant.Record.GrantID, "valid_until": until, "revocation_epoch": serviceEpoch}
		if callerLeaf != nil {
			recipientReplay := replay.SQLiteConfig{Path: filepath.Join(root, dir, "service-replay.db"), Namespace: "outgate:recipient:demo", Capacity: 2000, CallerCapacity: 1000, AdmittedRPS: 2, AdmittedBurst: 8}
			if _, err = rand.Read(recipientReplay.Epoch[:]); err != nil {
				return err
			}
			if err = replay.InitializeSQLite(ctx, recipientReplay); err != nil {
				return err
			}
			gatewaySPKI := sha256.Sum256(gatewayLeaf.RawSubjectPublicKeyInfo)
			serviceConfig["mixed"] = map[string]any{
				"gateway_spki": gatewaySPKI, "gateway_serial": gatewayLeaf.SerialNumber.Text(16),
				"caller_grant_id": callerGrantID, "replay_epoch": recipientReplay.Epoch,
			}
		}
		if c.JWT != nil {
			if err = revocation.InitializeSQLite(ctx, revocation.SQLiteConfig{
				Path: filepath.Join(root, dir, "service-users.db"), ServiceID: "demo", Epoch: serviceEpoch, Capacity: 128, MaxBatch: 128,
			}); err != nil {
				return err
			}
			jwtConfig := map[string]any{"issuer": c.JWT.Issuer, "access_key": accessKey}
			if c.JWT.BrowserSSE {
				jwtConfig["browser_sse"] = true
			}
			if c.JWT.BrowserWebSocket {
				jwtConfig["browser_websocket"] = true
			}
			if c.JWT.JWKSURL == "" {
				jwtConfig["delegation_key"] = c.JWT.DelegationKey
			} else {
				if err = write(filepath.Join(dir, "issuer-jwks-ca.pem"), issuerRoots); err != nil {
					return err
				}
				jwtConfig["jwks_url"] = c.JWT.JWKSURL
			}
			serviceConfig["jwt"] = jwtConfig
		}
		if useWSS {
			serviceConfig["wss"] = true
		}
		if c.MixedUpload {
			serviceConfig["mixed_upload"] = true
		}
		if c.PrivateNetwork {
			serviceConfig["private_network"] = true
		}
		return document(filepath.Join(dir, "service.json"), serviceConfig)
	}
	if err = writeService("", "demo-1", grant, c.WSS && !c.MixedUpload); err != nil {
		return err
	}
	if replicaLeaf != nil {
		if err = writeService(replicaDir, "demo-2", replicaGrant, true); err != nil {
			return err
		}
	}
	return document("gateway.json", c)
}

func hostMilestone(address string) string { host, _, _ := net.SplitHostPort(address); return host }
