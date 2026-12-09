package main

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"dvx/pkg/cli"
)

func waterwallCommand(args []string) {
	if len(args) == 0 {
		waterwallUsage()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	sub, rest := strings.ToLower(args[0]), args[1:]
	one := func() string {
		if len(rest) != 1 {
			log.Fatalf("usage: dvx waterwall %s <name>", sub)
		}
		return rest[0]
	}
	switch sub {
	case "install":
		cli.WaterwallInstall(ctx)
	case "list":
		cli.WaterwallList()
	case "modes":
		cli.WaterwallModes()
	case "up", "down", "restart", "status", "logs":
		cli.WaterwallLifecycle(ctx, sub, one())
	case "bundle":
		cli.WaterwallBundle(one())
	case "import":
		cli.WaterwallImport(ctx, one())
	case "delete", "rm":
		cli.WaterwallDelete(ctx, one())
	default:
		waterwallUsage()
	}
}

func waterwallUsage() {
	fmt.Print(`Usage: dvx waterwall <command>

  install                        download + sha256-verify + install the WaterWall core
  list                           list WaterWall tunnels and their state
  modes                          list every mode DVX can build
  up|down|restart <name>         start, stop or restart a tunnel
  status|logs <name>             unit state, or the last core log lines
  bundle <name>                  print the wwt1_ bundle for the other server
  import <wwt1_…>                save a bundle from the other server and start it
  delete <name>                  stop a tunnel and remove its config

Create tunnels and run the mode speed test in the web panel's WaterWall tab.
`)
}
