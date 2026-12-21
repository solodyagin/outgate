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
		directory := flags.String("dir", "", "new private installation directory")
		https := flags.String("https", "127.0.0.1:18443", "loopback public HTTPS")
		quic := flags.String("quic", "127.0.0.1:17171", "loopback QUIC")
		service := flags.String("service-https", "127.0.0.1:19443", "loopback service mTLS")
		if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *directory == "" || *artifact == "" {
			return deployment.ErrMilestone
		}
		if err := deployment.ProvisionMilestone(ctx, *directory, *https, *quic, *service, *artifact); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "outgate: isolated milestone provisioned; credentials expire after 45 minutes")
		return nil
	case "serve-milestone":
		config := flags.String("config", "", "gateway installation JSON")
		if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *config == "" {
			return deployment.ErrMilestone
		}
		fmt.Fprintln(os.Stderr, "outgate: starting isolated public HTTP milestone; readiness requires 120s recovery")
		return deployment.RunMilestone(ctx, *config)
	default:
		return errors.New("outgate: unsupported command; full production launch is unavailable")
	}
}
