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
