package servicecall

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate/internal/controlstate"
)

func newCredentialFixture(t *testing.T, modify func(*controlstate.Config)) *revocationFixture {
	t.Helper()
	f := newRevocationFixture(t, func(c *controlstate.Config) {
		c.CredentialRevocations = &controlstate.CredentialRevocationConfig{Recipients: map[string][]string{callerID: {callerID, targetID}}, Capacity: 1024, MaxBatch: 1024}
		if modify != nil {
			modify(c)
		}
	})
	c := f.config.Revocations
	f.config.CredentialRevocations = &CredentialRevocationConfig{Store: c.Store, Authorize: c.Authorize, GlobalRate: c.GlobalRate, Callers: c.Callers, MaxActive: c.MaxActive, Timeout: c.Timeout}
	return f
}

func credentialRevoke(t *testing.T, f *revocationFixture, target controlstate.Target) {
	t.Helper()
	c := stateChange(t, f.store)
	_, err := f.store.Revoke(t.Context(), controlstate.Command{OperationID: c.OperationID, Actor: c.Actor, ExpectedRevision: c.ExpectedRevision, Reason: c.Reason, Target: target})
	must(t, err)
}

func decodeCredentials(t *testing.T, client *http.Client, req *http.Request, status int) (v1.CredentialRevocationsResponse, *http.Response) {
	t.Helper()
	response, err := client.Do(req)
	must(t, err)
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, v1.MaxRevocationBytes+1))
	must(t, err)
	if response.StatusCode != status || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("status/cache: %d %q", response.StatusCode, response.Header.Get("Cache-Control"))
	}
	if status != 200 {
		return v1.CredentialRevocationsResponse{}, response
	}
	if response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Content-Encoding") != "" {
		t.Fatal("wrong content metadata")
	}
	decoded, err := v1.DecodeCredentialRevocationsResponse(raw)
	must(t, err)
	if _, err := v1.DecodeUserRevocationsResponse(raw); err == nil {
		t.Fatal("credential response accepted as user authority")
	}
	return decoded, response
}

func TestCredentialEndpointMTLSFilteredFullDeltaGapAndScopeIsolation(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(strconv.FormatBool(h2), func(t *testing.T) {
			f := newCredentialFixture(t, nil)
			address, client, _ := f.server(t, h2)
			initial, response := decodeCredentials(t, client, f.request(t, address, "scope=credential"), 200)
			if response.ProtoMajor != map[bool]int{false: 1, true: 2}[h2] || !initial.Full || initial.Gap || initial.Cursor != 0 || initial.ServiceID != callerID || len(initial.Entries) != 0 {
				t.Fatal("wrong initial snapshot/transport")
			}
			// Unrelated user events do not advance the credential cursor.
			f.revoke(t, "sid", revocationIssuer, "session-1", "")
			heartbeat, _ := decodeCredentials(t, client, f.request(t, address, "scope=credential&cursor=0&epoch="+initial.Epoch), 200)
			if heartbeat.Cursor != 0 || len(heartbeat.Entries) != 0 {
				t.Fatal("user scope changed credential cursor")
			}
			targets := []controlstate.Target{
				{Kind: "service", ServiceID: targetID},
				{Kind: "spki_sha256", ServiceID: targetID, Value: strings.Repeat("a", 64)},
				{Kind: "certificate_serial", ServiceID: targetID, Value: "71ab"},
				{Kind: "grant_id", ServiceID: targetID, Value: f.grant.GrantID},
				{Kind: "hmac_key_id", ServiceID: targetID, Value: "signing-1"},
			}
			for _, target := range targets {
				credentialRevoke(t, f, target)
			}
			credentialRevoke(t, f, controlstate.Target{Kind: "hmac_key_id", ServiceID: "foreign", Value: "hidden"})
			req := f.request(t, address, "scope=credential&cursor=0&epoch="+initial.Epoch)
			req.Header.Set("X-Outgate-Caller-Service", "foreign")
			delta, _ := decodeCredentials(t, client, req, 200)
			if delta.Full || delta.Gap || delta.BaseCursor != 0 || delta.Cursor != 6 || len(delta.Entries) != 5 || delta.ServiceID != callerID {
				t.Fatal("incomplete/unfiltered delta", delta)
			}
			seen := map[string]bool{}
			for _, entry := range delta.Entries {
				if entry.ServiceID != targetID {
					t.Fatal("foreign credential leaked")
				}
				seen[entry.Kind] = true
				if entry.Kind == "service" && entry.Value != "" {
					t.Fatal("service tombstone value")
				}
			}
			if len(seen) != 5 {
				t.Fatal("missing kinds")
			}
			if delta.ValidUntil <= delta.ObservedAt || delta.ValidUntil-delta.ObservedAt > 5 {
				t.Fatal("invalid freshness")
			}
			full, _ := decodeCredentials(t, client, f.request(t, address, "scope=credential"), 200)
			if !full.Full || full.Cursor != delta.Cursor || len(full.Entries) != 5 {
				t.Fatal("incomplete Full")
			}
			heartbeat, _ = decodeCredentials(t, client, f.request(t, address, "scope=credential&cursor=6&epoch="+delta.Epoch), 200)
			if heartbeat.Cursor != 6 || heartbeat.BaseCursor != 6 || len(heartbeat.Entries) != 0 {
				t.Fatal("invalid heartbeat")
			}
			for _, query := range []string{"scope=credential&cursor=18446744073709551615&epoch=" + delta.Epoch, "scope=credential&cursor=6&epoch=" + strings.Repeat("02", 32)} {
				gap, _ := decodeCredentials(t, client, f.request(t, address, query), 200)
				if !gap.Gap || gap.Full || gap.ValidUntil != gap.ObservedAt || len(gap.Entries) != 0 {
					t.Fatal("gap extended authority")
				}
			}
			user, _ := decodeRevocations(t, client, f.request(t, address, "scope=user"), 200)
			if len(user.Entries) != 1 {
				t.Fatal("credential publication changed user scope")
			}
			credentialRevoke(t, f, controlstate.Target{Kind: "grant_id", ServiceID: callerID, Value: f.grant.GrantID})
			decodeCredentials(t, client, f.request(t, address, "scope=credential"), 403)
		})
	}
}

func TestCredentialEndpointStrictRequestsAndExplicitEnable(t *testing.T) {
	f := newCredentialFixture(t, nil)
	f.config.Revocations = nil // Credential-only server must also own native deadlines.
	address, client, _ := f.server(t, true)
	for _, query := range []string{"", "scope=user", "scope=credential&service_id=foreign", "scope=credential&scope=user", "scope=user&scope=credential", "scope=credential&%73cope=credential", "scope=credential&cursor=1", "scope=credential&epoch=" + strings.Repeat("01", 32), "scope=credential&cursor=01&epoch=" + strings.Repeat("01", 32), "scope=credential&cursor=1&epoch=" + strings.Repeat("0", 64), "scope=credential&cursor=1&epoch=" + strings.Repeat("AB", 32), "scope=credential&", "scope=credential;cursor=1", "scope=credential&cursor=%zz", "scope=credential&" + strings.Repeat("x", 513)} {
		decodeCredentials(t, client, f.request(t, address, query), 400)
	}
	req := f.request(t, address, "scope=credential")
	req.Method = http.MethodPost
	_, response := decodeCredentials(t, client, req, 405)
	if response.Header.Get("Allow") != "GET" {
		t.Fatal("missing Allow")
	}
	req = f.request(t, address, "scope=credential")
	req.Body = io.NopCloser(strings.NewReader("x"))
	req.ContentLength = 1
	decodeCredentials(t, client, req, 400)
	req = f.request(t, address, "scope=credential")
	req.Header.Set("X-Outgate-Deployment-Grant-ID", "bogus")
	decodeCredentials(t, client, req, 403)
	f.allowed.Store(false)
	decodeCredentials(t, client, f.request(t, address, "scope=credential"), 403)
	f.allowed.Store(true)
	decodeCredentials(t, client, f.request(t, address, "scope=credential"), 200)
	// Source provisioning alone must not enable an HTTP scope.
	f2 := newCredentialFixture(t, nil)
	f2.config.CredentialRevocations = nil
	address2, client2, _ := f2.server(t, false)
	decodeCredentials(t, client2, f2.request(t, address2, "scope=credential"), 400)
	f3 := newCredentialFixture(t, nil)
	f3.config.CredentialRevocations = nil
	f3.config.Revocations = nil
	address3, client3, _ := f3.server(t, false)
	response, err := client3.Do(f3.request(t, address3, "scope=credential"))
	must(t, err)
	defer response.Body.Close()
	if response.StatusCode != 404 {
		t.Fatal("disabled endpoint enabled implicitly")
	}
}

func TestCredentialEndpointRechecksCurrentAuthority(t *testing.T) {
	for _, fault := range []string{"service", "grant_id", "spki_sha256", "certificate_serial", "deny", "unavailable", "expired", "overlong"} {
		t.Run(fault, func(t *testing.T) {
			f := newCredentialFixture(t, nil)
			checks := 0
			f.config.CredentialRevocations.Authorize = func(ctx context.Context, peer Peer, _ controlstate.GrantRecord) (time.Time, error) {
				checks++
				if checks == 1 {
					target := controlstate.Target{Kind: fault, ServiceID: callerID}
					switch fault {
					case "service":
						credentialRevoke(t, f, target)
					case "grant_id":
						target.Value = f.grant.GrantID
						credentialRevoke(t, f, target)
					case "spki_sha256":
						identity, err := statePeer(peer)
						must(t, err)
						target.Value = identity.SPKI
						credentialRevoke(t, f, target)
					case "certificate_serial":
						target.Value = peer.Certificate.SerialNumber.Text(16)
						credentialRevoke(t, f, target)
					}
				}
				if checks == 2 {
					switch fault {
					case "deny":
						return time.Time{}, controlstate.ErrDenied
					case "unavailable":
						return time.Time{}, controlstate.ErrUnavailable
					case "expired":
						return time.Now().Add(-time.Second), nil
					case "overlong":
						return time.Now().Add(time.Minute), nil
					}
				}
				return time.Now().Add(time.Second), nil
			}
			address, client, _ := f.server(t, true)
			status := 503
			if fault == "service" || fault == "grant_id" || fault == "spki_sha256" || fault == "certificate_serial" || fault == "deny" {
				status = 403
			}
			decodeCredentials(t, client, f.request(t, address, "scope=credential"), status)
		})
	}
}

func TestCredentialEndpointCompleteBatchBytesAndSourceFailure(t *testing.T) {
	for _, fault := range []string{"batch", "bytes", "disabled", "closed-store", "recipient"} {
		t.Run(fault, func(t *testing.T) {
			f := newCredentialFixture(t, func(c *controlstate.Config) {
				switch fault {
				case "batch":
					c.CredentialRevocations.MaxBatch = 1
				case "disabled":
					c.CredentialRevocations = nil
				case "recipient":
					c.CredentialRevocations.Recipients = map[string][]string{targetID: {targetID}}
				}
			})
			if fault == "batch" || fault == "bytes" {
				count := 2
				if fault == "bytes" {
					count = 250
				}
				for n := range count {
					credentialRevoke(t, f, controlstate.Target{Kind: "certificate_serial", ServiceID: targetID, Value: "a" + fmt.Sprintf("%0255x", n)})
				}
			}
			if fault == "closed-store" {
				must(t, f.store.Close())
			}
			address, client, _ := f.server(t, false)
			status := 503
			if fault == "disabled" || fault == "recipient" {
				status = 403
			}
			decodeCredentials(t, client, f.request(t, address, "scope=credential"), status)
		})
	}
}

func FuzzParseCredentialRevocationQuery(f *testing.F) {
	f.Add("scope=credential")
	f.Add("scope=credential&cursor=18446744073709551615&epoch=" + strings.Repeat("01", 32))
	f.Add("scope=credential&%73cope=credential")
	f.Fuzz(func(t *testing.T, raw string) {
		after, epoch, err := parseScopedRevocationQuery(raw, "credential")
		if err != nil {
			return
		}
		if after == nil {
			if epoch != [32]byte{} {
				t.Fatal("Full selected epoch")
			}
			return
		}
		canonical := "scope=credential&cursor=" + strconv.FormatUint(*after, 10) + "&epoch=" + hex.EncodeToString(epoch[:])
		again, other, err := parseScopedRevocationQuery(canonical, "credential")
		if err != nil || *again != *after || other != epoch {
			t.Fatal("query round trip")
		}
	})
}

func TestCredentialEndpointRatesAndRetainedHTTP2Owner(t *testing.T) {
	for _, global := range []bool{false, true} {
		f := newCredentialFixture(t, nil)
		if global {
			f.config.CredentialRevocations.GlobalRate = GlobalRate{PerSecond: 1, Burst: 1}
		} else {
			f.config.CredentialRevocations.Callers = map[string]CallerLimit{callerID: {PerSecond: 1, Burst: 1}}
		}
		address, client, _ := f.server(t, false)
		decodeCredentials(t, client, f.request(t, address, "scope=credential"), 200)
		_, response := decodeCredentials(t, client, f.request(t, address, "scope=credential"), 429)
		if response.Header.Get("Retry-After") != "1" || f.checks.Load() != 2 {
			t.Fatal("quota spent authority work")
		}
	}
	f := newCredentialFixture(t, nil)
	f.config.Revocations = nil
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	f.config.CredentialRevocations.MaxActive = 1
	f.config.CredentialRevocations.Timeout = 300 * time.Millisecond
	f.config.CredentialRevocations.Authorize = func(context.Context, Peer, controlstate.GrantRecord) (time.Time, error) {
		close(entered)
		<-release
		return time.Now().Add(time.Second), nil
	}
	address, client, server := f.server(t, true)
	done := make(chan error, 1)
	go func() {
		response, err := client.Do(f.request(t, address, "scope=credential"))
		if response != nil {
			_ = response.Body.Close()
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("callback not entered")
	}
	decodeCredentials(t, client, f.request(t, address, "scope=credential"), 429)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("native stream deadline did not reset request")
		}
	case <-time.After(time.Second):
		t.Fatal("callback blocked native timeout")
	}
	endpoint := server.Handler.(*ingressHandler).next.(*handler).credentialRevocations
	if len(endpoint.slots) != 1 {
		t.Fatal("reset released live owner")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := ShutdownServer(ctx, server); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("shutdown ignored callback", err)
	}
	release <- struct{}{}
	retry, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	must(t, ShutdownServer(retry, server))
	if len(endpoint.slots) != 0 {
		t.Fatal("owner not cleaned up")
	}
}

func TestCredentialEndpointRejectsIncompleteConfiguration(t *testing.T) {
	for _, modify := range []func(*CredentialRevocationConfig){
		func(c *CredentialRevocationConfig) { c.Store = nil }, func(c *CredentialRevocationConfig) { c.Authorize = nil },
		func(c *CredentialRevocationConfig) { c.MaxActive = 0 }, func(c *CredentialRevocationConfig) { c.Timeout = 3 * time.Second },
		func(c *CredentialRevocationConfig) { c.GlobalRate = GlobalRate{} }, func(c *CredentialRevocationConfig) { c.Callers = nil },
	} {
		f := newCredentialFixture(t, nil)
		modify(f.config.CredentialRevocations)
		if _, err := NewServer(f.config); !errors.Is(err, ErrConfig) {
			t.Fatal("incomplete credential endpoint accepted", err)
		}
	}
}
