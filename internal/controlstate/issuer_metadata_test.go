package controlstate

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeMetadataFile(t *testing.T, path string, doc issuerMetadataDocument) {
	t.Helper()
	data, err := json.Marshal(doc)
	must(t, err)
	tmp, err := os.CreateTemp(filepath.Dir(path), "attestation-")
	must(t, err)
	_, err = tmp.Write(data)
	must(t, err)
	must(t, tmp.Sync())
	must(t, tmp.Close())
	must(t, os.Rename(tmp.Name(), path))
}

func TestIssuerMetadataCheckpointPreservesContinuityAfterRestart(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "issuer.json")
	p := IssuerPublicationProfile{Epoch: [32]byte{7}, MinimumRevision: 3, MaxRetiredKeys: 4}
	profiles := map[string]IssuerPublicationProfile{issuerA: p}
	cfg := IssuerMetadataConfig{Path: filepath.Join(root, "checkpoint.db"), Epoch: [32]byte{8}, Files: map[string]string{issuerA: path}}
	if _, err := OpenIssuerMetadataSource(t.Context(), cfg, profiles); !errors.Is(err, ErrUnavailable) {
		t.Fatal("startup silently created missing state", err)
	}
	must(t, InitializeIssuerMetadata(t.Context(), cfg, profiles))
	if err := InitializeIssuerMetadata(t.Context(), cfg, profiles); !errors.Is(err, ErrUnavailable) {
		t.Fatal("provision replaced the checkpoint", err)
	}
	s, err := OpenIssuerMetadataSource(t.Context(), cfg, profiles)
	must(t, err)
	t.Cleanup(func() { must(t, s.Close()) })
	if _, err := s.Observe(t.Context(), issuerA); !errors.Is(err, ErrUnavailable) {
		t.Fatal("missing source was considered current", err)
	}
	if _, err := OpenIssuerMetadataSource(t.Context(), cfg, profiles); !errors.Is(err, ErrUnavailable) {
		t.Fatal("opened a competing checkpoint owner", err)
	}
	now := time.Now().UTC()
	initial := issuerMetadataDocument{
		Issuer: issuerA, Epoch: hex.EncodeToString(p.Epoch[:]), Revision: 4,
		ObservedAt: now, ValidUntil: now.Add(3 * time.Second),
		SessionsNotAfter: now.Add(time.Hour), AssertionsNotAfter: now.Add(10 * time.Minute),
		RetiredKeys: []issuerMetadataRetirement{{KeyID: "previous", RetiredAt: now.Add(-time.Hour)}},
	}
	writeMetadataFile(t, path, initial)
	e, err := s.Observe(t.Context(), issuerA)
	must(t, err)
	if !e.ValidUntil.Equal(initial.ValidUntil) || !e.ObservedAt.Equal(initial.ObservedAt) {
		t.Fatal("reader rewrote source freshness", e)
	}
	must(t, s.Close())

	reopened, err := OpenIssuerMetadataSource(t.Context(), cfg, profiles)
	must(t, err)
	t.Cleanup(func() { must(t, reopened.Close()) })
	for _, test := range []struct {
		name string
		edit func(*issuerMetadataDocument)
	}{
		{"lower revision above installation floor", func(d *issuerMetadataDocument) { d.Revision-- }},
		{"same revision with changed bounds", func(d *issuerMetadataDocument) { d.SessionsNotAfter = d.SessionsNotAfter.Add(time.Hour) }},
		{"higher revision shrinking a live bound", func(d *issuerMetadataDocument) { d.Revision++; d.AssertionsNotAfter = d.ObservedAt.Add(time.Minute) }},
		{"higher revision losing retirement", func(d *issuerMetadataDocument) { d.Revision++; d.RetiredKeys = []issuerMetadataRetirement{} }},
		{"lease extension without a new observation", func(d *issuerMetadataDocument) { d.ValidUntil = d.ValidUntil.Add(time.Second) }},
		{"wrong issuer", func(d *issuerMetadataDocument) { d.Issuer = issuerB }},
		{"stale evidence", func(d *issuerMetadataDocument) {
			d.ObservedAt, d.ValidUntil = d.ObservedAt.Add(-time.Minute), d.ValidUntil.Add(-time.Minute)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			doc := initial
			test.edit(&doc)
			writeMetadataFile(t, path, doc)
			if _, err := reopened.Observe(t.Context(), issuerA); !errors.Is(err, ErrUnavailable) {
				t.Fatal("invalid observation accepted after restart", err)
			}
		})
	}
	refreshed := initial
	refreshed.ObservedAt = time.Now().UTC()
	refreshed.ValidUntil = refreshed.ObservedAt.Add(4 * time.Second)
	writeMetadataFile(t, path, refreshed)
	e, err = reopened.Observe(t.Context(), issuerA)
	must(t, err)
	if e.Revision != uint64(initial.Revision) || !e.ValidUntil.Equal(refreshed.ValidUntil) {
		t.Fatal("healthy re-attestation changed metadata or its lease")
	}
	refreshed.Revision++
	refreshed.RetiredKeys = append(refreshed.RetiredKeys, issuerMetadataRetirement{KeyID: "later", RetiredAt: refreshed.ObservedAt})
	writeMetadataFile(t, path, refreshed)
	e, err = reopened.Observe(t.Context(), issuerA)
	must(t, err)
	if len(e.RetiredKeys) != 2 {
		t.Fatal("higher revision lost retirement history")
	}
	must(t, os.Rename(path, path+".offline"))
	if _, err := reopened.Observe(t.Context(), issuerA); !errors.Is(err, ErrUnavailable) {
		t.Fatal("observer served the checkpoint as a source", err)
	}
	must(t, reopened.Close())

	cfg.Epoch[0]++
	if _, err := OpenIssuerMetadataSource(t.Context(), cfg, profiles); !errors.Is(err, ErrUnavailable) {
		t.Fatal("different checkpoint epoch accepted", err)
	}
}

func TestDecodeIssuerMetadataExactFields(t *testing.T) {
	now := time.Now().UTC()
	p := IssuerPublicationProfile{Epoch: [32]byte{7}, MinimumRevision: 1, MaxRetiredKeys: 1}
	doc := issuerMetadataDocument{
		Issuer: issuerA, Epoch: hex.EncodeToString(p.Epoch[:]), Revision: 1, ObservedAt: now,
		ValidUntil: now.Add(time.Second), SessionsNotAfter: now, AssertionsNotAfter: now,
		RetiredKeys: []issuerMetadataRetirement{},
	}
	raw, err := json.Marshal(doc)
	must(t, err)
	if _, ok := decodeIssuerMetadata(raw, issuerA, p, now); !ok {
		t.Fatal("valid test observation was refused")
	}
	for _, raw := range []string{
		string(raw)[:len(raw)-1] + ",\"revision\":\"1\"}",
		string(raw)[:len(raw)-1] + ",\"unknown\":true}",
		string(raw)[:len(raw)-1] + "} {}",
		string(raw)[:len(raw)-1] + ",\"retired_keys\":null}",
	} {
		if _, ok := decodeIssuerMetadata([]byte(raw), issuerA, p, now); ok {
			t.Fatal("accepted malformed handoff")
		}
	}
}
