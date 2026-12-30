package deployment

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/solodyagin/outgate/internal/controlstate"
)

func TestMilestoneProvisionIsExplicitAndBounded(t *testing.T) {
	root := filepath.Join(t.TempDir(), "installation")
	artifact := filepath.Join(t.TempDir(), "service")
	if err := os.WriteFile(artifact, []byte("test artifact"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ProvisionMilestone(t.Context(), root, "0.0.0.0:18443", "127.0.0.1:17171", "127.0.0.1:19443", artifact); err == nil {
		t.Fatal("non-loopback profile accepted")
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("invalid plan performed IO")
	}
	if err := ProvisionMilestone(t.Context(), root, "127.0.0.1:18443", "127.0.0.1:17171", "127.0.0.1:19443", artifact); err != nil {
		t.Fatal(err)
	}
	c, _, err := loadMilestone(filepath.Join(root, "gateway.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = ProvisionMilestone(t.Context(), root, c.HTTPS, c.QUIC, c.ServiceHTTPS, artifact); err == nil {
		t.Fatal("provisioning overwrote existing installation")
	}
	serviceBytes, err := os.ReadFile(filepath.Join(root, "service.json"))
	if err != nil {
		t.Fatal(err)
	}
	var service struct {
		Epoch    [32]byte `json:"revocation_epoch"`
		Artifact string   `json:"artifact_digest"`
	}
	if err = json.Unmarshal(serviceBytes, &service); err != nil {
		t.Fatal(err)
	}
	if service.Epoch != c.ControlEpoch || service.Artifact == "" {
		t.Fatal("service authority was not pinned to provisioned feed/artifact")
	}
	control, routes, _ := milestoneState(root, c)
	store, err := controlstate.Open(t.Context(), control)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	saved, err := store.LoadRegistry(t.Context(), routes, c.MinimumRevision)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Revision != 4 {
		t.Fatal("unexpected provisioning revision", saved.Revision)
	}
	access, _, err := store.Access(t.Context())
	if err != nil || len(access.Policies) != 0 {
		t.Fatal("demo enabled signed calls", err)
	}
}
func TestMilestoneRejectsUnsupportedOrMissingInput(t *testing.T) {
	root := t.TempDir()
	name := filepath.Join(root, "gateway.json")
	if RunMilestone(context.Background(), name) == nil {
		t.Fatal("started without installation")
	}
	if files, _ := filepath.Glob(filepath.Join(root, "*.db")); len(files) != 0 {
		t.Fatal("startup initialized storage")
	}
	c := MilestoneInstallation{Profile: MilestoneProfile, HTTPS: "127.0.0.1:18443", QUIC: "127.0.0.1:17171", ServiceHTTPS: "127.0.0.1:19443", ControlEpoch: [32]byte{1}, ReplayEpoch: [32]byte{2}, MinimumRevision: 4, ValidUntil: time.Now().Add(time.Hour)}
	b, _ := json.Marshal(c)
	for _, input := range [][]byte{append([]byte(`{"unknown":true,`), b[1:]...), append([]byte(`{"profile":"public-http-milestone-v1",`), b[1:]...)} {
		if err := os.WriteFile(name, input, 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadMilestone(name); err == nil {
			t.Fatal("unknown/duplicate installation field accepted")
		}
	}
}

func TestMilestonePrivateNetworkRequiresExplicitUniformPrivateIPv4(t *testing.T) {
	base := MilestoneInstallation{
		Profile: protectedMilestoneProfile, JWT: &milestoneJWT{JWKSURL: "https://issuer.example.test/jwks"},
		WSS: true, MixedUpload: true, PrivateNetwork: true,
		HTTPS: "10.203.0.1:18443", QUIC: "10.203.0.1:17171", ServiceHTTPS: "10.203.0.1:19443",
		ControlEpoch: [32]byte{1}, ReplayEpoch: [32]byte{2}, MinimumRevision: 6, ValidUntil: time.Now().Add(4 * time.Minute),
	}
	if err := base.validate(); err != nil {
		t.Fatalf("explicit mixed upload private network refused: %v", err)
	}

	for _, test := range []struct {
		name string
		edit func(*MilestoneInstallation)
	}{
		{"missing opt in", func(c *MilestoneInstallation) { c.PrivateNetwork = false }},
		{"ordinary profile", func(c *MilestoneInstallation) { c.MixedUpload = false }},
		{"unspecified bind", func(c *MilestoneInstallation) { c.HTTPS = "0.0.0.0:18443" }},
		{"public address", func(c *MilestoneInstallation) {
			c.HTTPS, c.QUIC, c.ServiceHTTPS = "192.0.2.1:18443", "192.0.2.1:17171", "192.0.2.1:19443"
		}},
		{"different interface", func(c *MilestoneInstallation) { c.QUIC = "10.203.0.2:17171" }},
		{"zero port", func(c *MilestoneInstallation) { c.QUIC = "10.203.0.1:0" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := base
			test.edit(&c)
			if c.validate() == nil {
				t.Fatal("unsafe private network configuration accepted")
			}
		})
	}
}
