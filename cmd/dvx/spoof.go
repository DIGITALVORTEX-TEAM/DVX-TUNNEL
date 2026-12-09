package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"dvx/pkg/cli"
)

// spoofCommand dispatches `dvx spoof <sub>` to the shared cli.Spoof* helpers.
func spoofCommand(args []string) {
	if len(args) == 0 {
		spoofUsage()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	sub, rest := strings.ToLower(args[0]), args[1:]
	switch sub {
	case "install":
		cli.SpoofInstall(ctx)
	case "install-wg", "install-wireguard":
		if !cli.SpoofInstallWireGuard(ctx) {
			os.Exit(1)
		}
	case "keygen":
		cli.SpoofKeygen()
	case "list":
		cli.SpoofList()
	case "reachability", "reach":
		if len(rest) != 1 {
			log.Fatal("usage: dvx spoof reachability <name>")
		}
		if !cli.SpoofReachability(ctx, rest[0]) {
			os.Exit(1)
		}
	case "find":
		spoofFind(ctx, rest)
	case "up", "down", "restart", "status":
		if len(rest) != 1 {
			log.Fatalf("usage: dvx spoof %s <name>", sub)
		}
		cli.SpoofLifecycle(ctx, sub, rest[0])
	case "bundle":
		if len(rest) != 1 {
			log.Fatal("usage: dvx spoof bundle <name>")
		}
		cli.SpoofBundle(rest[0])
	default:
		spoofUsage()
	}
}

func spoofFind(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("find", flag.ExitOnError)
	loss := fs.Float64("loss", 20, "maximum packet loss % to keep a spoof IP")
	top := fs.Int("top", 8, "how many IPs to auto-select per direction")
	_ = fs.Parse(args)
	if fs.NArg() < 2 {
		log.Fatal("usage: dvx spoof find [-loss N] [-top N] <name> <cidr|range|ip> ...")
	}
	cli.SpoofFind(ctx, fs.Arg(0), fs.Args()[1:], *loss, *top)
}

func spoofUsage() {
	fmt.Print(`Usage: dvx spoof <command>

  install                      download + sha256-verify + install the spoof core
  install-wg                   install wireguard-tools + load the kernel module (apt/dnf/yum/zypper/apk/pacman)
  keygen                       print a fresh WireGuard keypair
  list                         list configured spoof tunnels and their state
  reachability <name>          Phase 1: direction x transport go/no-go matrix
  find <name> <cidr|range|ip>  Phase 2: scan candidate spoof IPs, rank, select
  up|down|restart <name>       bring a spoof tunnel up/down (core + WireGuard)
  status <name>                show a tunnel's unit state and WireGuard handshake
  bundle <name>                print the spf1_ setup bundle for the other server
`)
}
