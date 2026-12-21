package deployment

import (
	"context"
	"maps"
	"time"

	"github.com/solodyagin/outgate-sdk/revocation"
	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/registry"
	"github.com/solodyagin/outgate/internal/servicecall"
)

const (
	milestonePublisher         = "issuer"
	milestonePublisherInstance = "issuer-1"
	milestonePublisherPath     = "/issuer"
)

type milestonePublisherInstallation struct {
	Authority  string    `json:"authority"`
	GrantID    string    `json:"grant_id"`
	Issuer     string    `json:"issuer"`
	Epoch      [32]byte  `json:"epoch"`
	ValidUntil time.Time `json:"valid_until"`
}

func validMilestonePublisherGrant(id string) bool {
	return (revocation.CredentialEntry{ServiceID: milestonePublisher, Kind: "grant_id", Value: id}).Validate() == nil
}

func addMilestonePublisherScopes(issuer string, control controlstate.Config, routes registry.Config) {
	control.Services[milestonePublisher] = []string{milestonePublisherPath}
	routes.Services[milestonePublisher] = registry.ServiceConfig{AllowedPaths: []string{milestonePublisherPath}, Rollout: registry.Rollout{Stable: "1.0.0"}}
	control.UserRevocations.Principals[milestonePublisher] = []string{issuer}
	control.UserRevocations.Recipients[milestonePublisher] = []string{issuer}
}

func bindMilestonePublisher(config *servicecall.Config, jwt milestoneJWT, installationUntil time.Time, health func(context.Context) (time.Time, error)) {
	isPublisher := func(peer servicecall.Peer, grant controlstate.GrantRecord) bool {
		return peer.ServiceID == milestonePublisher && peer.InstanceID == milestonePublisherInstance &&
			grant.GrantID == jwt.PublisherGrantID && grant.CredentialGeneration == 1
	}
	// Revision read permission is explicit and applies only to the publisher's
	// own filtered user feed. Credential snapshots keep their original ACL.
	read := config.Revocations
	read.Callers = maps.Clone(read.Callers)
	read.Callers[milestonePublisher] = servicecall.CallerLimit{PerSecond: 1, Burst: 2}
	recipientRead := read.Authorize
	read.Authorize = func(ctx context.Context, peer servicecall.Peer, grant controlstate.GrantRecord) (time.Time, error) {
		if isPublisher(peer, grant) {
			return health(ctx)
		}
		return recipientRead(ctx, peer, grant)
	}
	config.SessionRevocations = &servicecall.SessionRevocationConfig{
		GlobalRate: servicecall.GlobalRate{PerSecond: 1, Burst: 2},
		Callers:    map[string]servicecall.CallerLimit{milestonePublisher: {PerSecond: 1, Burst: 2}},
		MaxActive:  1,
		Authorize: func(ctx context.Context, peer servicecall.Peer, grant controlstate.GrantRecord, item controlstate.UserRevocation) (controlstate.PublisherPolicy, error) {
			if !isPublisher(peer, grant) || item.Issuer != jwt.Issuer ||
				item.Kind != "sid" && (item.Kind != "jti" || item.RecipientService != "demo") {
				return controlstate.PublisherPolicy{}, controlstate.ErrDenied
			}
			lease, err := health(ctx)
			if err != nil {
				return controlstate.PublisherPolicy{}, err
			}
			// This closed installation cannot accept claims beyond its own hard
			// expiry. The retention floor covers that deadline plus clock skew.
			retain := installationUntil.Add(30 * time.Second)
			if retain.Nanosecond() != 0 {
				retain = retain.Truncate(time.Second).Add(time.Second)
			}
			return controlstate.PublisherPolicy{ValidUntil: lease, SessionRevoke: true, RetainUntil: retain}, nil
		},
	}
}
