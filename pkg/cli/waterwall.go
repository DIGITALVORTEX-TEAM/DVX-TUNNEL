package cli

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"text/tabwriter"

	"dvx/pkg/waterwall"
)

// WaterWall terminal commands and menu. The web panel's WaterWall tab holds the
// mode picker, speed test and create form; these cover install, status,
// lifecycle and bundles from the shell.

// WaterwallInstall downloads and verifies the pinned WaterWall core.
func WaterwallInstall(ctx context.Context) {
	if v, ok := waterwall.Installed(); ok && !waterwall.NeedsInstall() {
		Ok("WaterWall core " + v + " already installed")
		return
	}
	Info("downloading WaterWall core " + waterwall.PinnedVersion() + " (sha256-pinned)…")
	if err := waterwall.Install(ctx); err != nil {
		Err(fmt.Sprintf("install failed: %v", err))
		return
	}
	Ok("WaterWall core installed: " + waterwall.PinnedVersion())
}

// WaterwallList prints configured tunnels and their unit state.
func WaterwallList() {
	st, err := waterwall.LoadStore()
	if err != nil {
		log.Fatal(err)
	}
	tunnels := st.List()
	if len(tunnels) == 0 {
		Info("no WaterWall tunnels yet — create one in the web panel's WaterWall tab or import a wwt1_ bundle")
		return
	}
	ctx := context.Background()
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tSIDE\tMODE\tPORTS\tSTATE")
	for _, c := range tunnels {
		ports := make([]string, 0, len(c.Ports))
		for _, p := range c.Ports {
			ports = append(ports, fmt.Sprintf("%d/%s", p.Port, p.Proto))
		}
		s := waterwall.GetStatus(ctx, c.Name)
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", c.Name, c.Role, waterwall.VariantKey(c.Mode, c.Reverse, c.Mux), strings.Join(ports, ","), s.State)
	}
	_ = w.Flush()
}

// WaterwallModes prints the mode catalog.
func WaterwallModes() {
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tFAMILY\tNAME")
	for _, m := range waterwall.Modes() {
		fmt.Fprintf(w, "%s\t%s\t%s\n", m.ID, m.Family, m.Name)
	}
	_ = w.Flush()
	fmt.Printf("\n%d modes, %d variants with direction and Mux\n", len(waterwall.Modes()), len(waterwall.Variants()))
}

func waterwallFind(name string) (waterwall.Config, bool) {
	st, err := waterwall.LoadStore()
	if err != nil {
		log.Fatal(err)
	}
	return st.Get(name)
}

// WaterwallLifecycle runs up/down/restart/status/logs on one tunnel.
func WaterwallLifecycle(ctx context.Context, cmd, name string) {
	if _, ok := waterwallFind(name); !ok {
		Err(fmt.Sprintf("WaterWall tunnel %q not found", name))
		return
	}
	var err error
	switch cmd {
	case "up":
		err = waterwall.Up(ctx, name)
	case "down":
		err = waterwall.Down(ctx, name)
	case "restart":
		err = waterwall.Restart(ctx, name)
	case "status":
		s := waterwall.GetStatus(ctx, name)
		fmt.Printf("state: %s  enabled: %v  restarts: %d\n", s.State, s.Enabled, s.Restarts)
		return
	case "logs":
		fmt.Println(waterwall.Logs(ctx, name, 200))
		return
	}
	if err != nil {
		Err(err.Error())
		return
	}
	Ok("WaterWall " + cmd + " " + name)
}

// WaterwallBundle prints the wwt1_ bundle for the other server.
func WaterwallBundle(name string) {
	c, ok := waterwallFind(name)
	if !ok {
		Err(fmt.Sprintf("WaterWall tunnel %q not found", name))
		return
	}
	b, err := c.EncodeBundle()
	if err != nil {
		Err(err.Error())
		return
	}
	fmt.Println(b)
}

// WaterwallImport saves a wwt1_ bundle from the other server and starts it.
func WaterwallImport(ctx context.Context, bundle string) {
	c, err := waterwall.DecodeBundle(strings.TrimSpace(bundle))
	if err != nil {
		Err(err.Error())
		return
	}
	st, err := waterwall.LoadStore()
	if err != nil {
		Err(err.Error())
		return
	}
	if _, exists := st.Get(c.Name); exists {
		Err("a WaterWall tunnel named " + c.Name + " already exists; delete it first")
		return
	}
	if c.ModeInfo().Root && c.Net == 0 {
		c.Net = st.FreeNet(c.Name)
	}
	if err := c.Validate(); err != nil {
		Err(err.Error())
		return
	}
	if err := st.Conflicts(&c); err != nil {
		Err(err.Error())
		return
	}
	if err := waterwall.WriteConfigFiles(&c); err != nil {
		Err(err.Error())
		return
	}
	if err := st.Put(c); err != nil {
		_ = waterwall.RemoveConfigFiles(c.Name)
		Err(err.Error())
		return
	}
	Ok(fmt.Sprintf("imported %s (%s side, %s)", c.Name, c.Role, waterwall.VariantKey(c.Mode, c.Reverse, c.Mux)))
	if _, ok := waterwall.Installed(); !ok {
		Info("install the core (dvx waterwall install), then: dvx waterwall up " + c.Name)
		return
	}
	WaterwallLifecycle(ctx, "up", c.Name)
}

// WaterwallDelete stops a tunnel and removes its config.
func WaterwallDelete(ctx context.Context, name string) {
	_ = waterwall.Down(ctx, name)
	st, err := waterwall.LoadStore()
	if err != nil {
		Err(err.Error())
		return
	}
	if err := st.Delete(name); err != nil {
		Err(err.Error())
		return
	}
	_ = waterwall.RemoveConfigFiles(name)
	Ok("deleted " + name)
}

// WaterwallMenu is the interactive WaterWall screen.
func WaterwallMenu() {
	for {
		Header()
		Title("WaterWall")
		if v, ok := waterwall.Installed(); ok {
			Subtle("core installed: " + v)
		} else {
			Subtle("core not installed · " + waterwall.PinnedVersion() + " pinned")
		}
		Subtle("create tunnels and run the mode speed test in the web panel's WaterWall tab")
		fmt.Println()
		Opt("1", "Install / Update Core", "download + sha256 verify the WaterWall core")
		Opt("2", "List Tunnels", "configured WaterWall tunnels and their state")
		Opt("3", "Import Bundle", "paste the wwt1_ bundle from the other server")
		Opt("4", "Bring Up / Down", "start or stop a tunnel")
		Opt("5", "Setup Bundle", "print the wwt1_ bundle for the other server")
		Opt("6", "Logs", "last lines of a tunnel's core log")
		Opt("7", "Modes", "every mode DVX can build")
		Opt("0", "Back", "")
		fmt.Println()
		Rule()
		ctx := context.Background()
		switch Ask("Enter your choice", "0") {
		case "1":
			WaterwallInstall(ctx)
		case "2":
			WaterwallList()
		case "3":
			if b := Ask("Bundle (wwt1_…)", ""); b != "" {
				WaterwallImport(ctx, b)
			}
		case "4":
			if name := Ask("Tunnel name", ""); name != "" {
				if Confirm("Bring it up? (no = bring down)", true) {
					WaterwallLifecycle(ctx, "up", name)
				} else {
					WaterwallLifecycle(ctx, "down", name)
				}
			}
		case "5":
			if name := Ask("Tunnel name", ""); name != "" {
				WaterwallBundle(name)
			}
		case "6":
			if name := Ask("Tunnel name", ""); name != "" {
				WaterwallLifecycle(ctx, "logs", name)
			}
		case "7":
			WaterwallModes()
		case "0", "":
			return
		default:
			continue
		}
		Pause()
	}
}
