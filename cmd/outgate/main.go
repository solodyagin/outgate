package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/solodyagin/outgate/internal/deployment"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("outgate: select provision-demo or serve-milestone; full production launch is unavailable")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	flags := flag.NewFlagSet("outgate", flag.ContinueOnError)
	switch args[0] {
	case "provision-demo":
		artifact := flags.String("service-binary", "", "actual built service executable to bind into the grant")
		caller := flags.String("caller-binary", "", "built caller executable, enables the mixed loopback profile")
		issuer := flags.String("jwt-issuer", "", "exact issuer for the protected loopback profile")
		accessKey := flags.String("jwt-access-key", "", "PEM access-token public key")
		delegationKey := flags.String("jwt-delegation-key", "", "PEM delegation public key")
		jwksURL := flags.String("jwt-delegation-jwks", "", "fixed HTTPS delegation JWKS URL")
		jwksCA := flags.String("jwt-jwks-ca", "", "PEM CA bundle for the delegation JWKS server")
		publisher := flags.String("issuer-publisher-binary", "", "built issuer publisher, enables session revocation in the protected profile")
		browserSSE := flags.Bool("browser-sse", false, "enable protected browser SSE on /protected/events")
		mixedUpload := flags.Bool("mixed-upload", false, "provision QUIC and WSS replicas with a bounded upload route")
		privateNetwork := flags.Bool("private-network", false, "allow an explicit private IPv4 listener in the isolated mixed upload profile")
		wss := flags.Bool("wss", false, "use the WSS carrier for the protected milestone")
		browserWebSocket := flags.Bool("browser-websocket", false, "enable protected WebSocket on /protected/socket")
		directory := flags.String("dir", "", "new private installation directory")
		https := flags.String("https", "127.0.0.1:18443", "public HTTPS listener (defaults to loopback)")
		quic := flags.String("quic", "127.0.0.1:17171", "QUIC listener (defaults to loopback)")
		service := flags.String("service-https", "127.0.0.1:19443", "service mTLS listener (defaults to loopback)")
		if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *directory == "" || *artifact == "" {
			return deployment.ErrMilestone
		}
		provision := deployment.ProvisionMilestone
		if *issuer != "" || *accessKey != "" || *delegationKey != "" || *publisher != "" || *jwksURL != "" || *jwksCA != "" || *browserSSE || *browserWebSocket || *wss || *mixedUpload || *privateNetwork {
			provision = func(ctx context.Context, dir, public, quic, signed, service string) error {
				return deployment.ProvisionProtectedMilestone(ctx, dir, public, quic, signed, service, *caller,
					deployment.MilestoneJWTFiles{Issuer: *issuer, AccessKey: *accessKey, DelegationKey: *delegationKey,
						PublisherArtifact: *publisher, JWKSURL: *jwksURL, JWKSCA: *jwksCA, BrowserSSE: *browserSSE, BrowserWebSocket: *browserWebSocket, WSS: *wss, MixedUpload: *mixedUpload, PrivateNetwork: *privateNetwork})
			}
		} else if *caller != "" {
			provision = func(ctx context.Context, dir, public, quic, signed, service string) error {
				return deployment.ProvisionMixedMilestone(ctx, dir, public, quic, signed, service, *caller)
			}
		}
		if err := provision(ctx, *directory, *https, *quic, *service, *artifact); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "outgate: isolated milestone provisioned")
		return nil
	case "serve-milestone":
		config := flags.String("config", "", "gateway installation JSON")
		if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *config == "" {
			return deployment.ErrMilestone
		}
		fmt.Fprintln(os.Stderr, "outgate: starting isolated HTTP milestone; readiness requires 120s recovery")
		return deployment.RunMilestone(ctx, *config)
	default:
		return errors.New("outgate: unsupported command; full production launch is unavailable")
	}
}
