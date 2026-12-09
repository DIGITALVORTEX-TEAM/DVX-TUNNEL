package cli

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"dvx/pkg/spoof"
)

// Spoof engine terminal commands and menu. The web panel's Spoof tab is the
// full wizard; these cover install, status and lifecycle from the shell.

// SpoofInstall downloads and verifies the pinned spoof core.
func SpoofInstall(ctx context.Context) {
	if v, ok := spoof.Installed(); ok && !spoof.NeedsInstall() {
		Ok(fmt.Sprintf("spoof core %s already installed", v))
		return
	}
	Info("downloading spoof core " + spoof.PinnedVersion() + " (sha256-pinned)…")
	if err := spoof.Install(ctx); err != nil {
		Err(fmt.Sprintf("install failed: %v", err))
		return
	}
	Ok("spoof core installed: " + spoof.PinnedVersion())
}

// SpoofInstallWireGuard installs wireguard-tools and loads the kernel module.
func SpoofInstallWireGuard(ctx context.Context) bool {
	if spoof.WireGuardStatus().Ready() {
		Ok("WireGuard is already installed")
		return true
	}
	Info("installing wireguard-tools with the system package manager…")
	if _, err := spoof.InstallWireGuard(ctx); err != nil {
		Err(err.Error())
		return false
	}
	Ok("WireGuard installed")
	return true
}

// SpoofKeygen prints a fresh WireGuard keypair.
func SpoofKeygen() {
	kp, err := spoof.GenerateKeypair()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("PrivateKey =", kp.PrivateKey)
	fmt.Println("PublicKey  =", kp.PublicKey)
}

// SpoofList prints configured spoof tunnels and their live state.
func SpoofList() {
	st, err := spoof.LoadStore()
	if err != nil {
		log.Fatal(err)
	}
	tunnels := st.List()
	if len(tunnels) == 0 {
		Info("no spoof tunnels configured — set one up in the web panel's Spoof tab")
		return
	}
	ctx := context.Background()
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tROLE\tPEER\tSTATE\tHANDSHAKE")
	for _, c := range tunnels {
		s := spoof.GetStatus(ctx, c.Name)
		state := "down"
		if s.Up {
			state = "up"
		} else if s.CoreActive {
			state = "core-only"
		}
		hs := "never"
		if s.LastHandshake > 0 {
			hs = time.Unix(s.LastHandshake, 0).Format("2006-01-02 15:04:05")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", c.Name, c.Role, c.PeerIP, state, hs)
	}
	_ = w.Flush()
}

func spoofLoad(name string) (spoof.Config, bool) {
	st, err := spoof.LoadStore()
	if err != nil {
		log.Fatal(err)
	}
	return st.Get(name)
}

// SpoofReachability runs and prints the Phase 1 matrix for a tunnel.
func SpoofReachability(ctx context.Context, name string) bool {
	c, ok := spoofLoad(name)
	if !ok {
		Err(fmt.Sprintf("spoof tunnel %q not found", name))
		return false
	}
	rep, err := spoof.Reachability(ctx, spoof.CoreProber{}, c.PeerIP, c.ServerPort)
	if err != nil {
		log.Fatal(err)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "DIRECTION\tTRANSPORT\tRESULT\tDETAIL")
	for _, d := range rep.Directions {
		for _, t := range d.Transports {
			result := "fail"
			switch {
			case t.OK:
				result = "pass"
			case !t.Supported:
				result = "n/a"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", d.Direction, t.Transport, result, t.Detail)
		}
	}
	_ = w.Flush()
	if rep.OK {
		Ok("reachability passed in both directions")
	} else {
		Warn(rep.Reason)
	}
	return rep.OK
}

// SpoofFind runs and prints the Phase 2 finder for a tunnel.
func SpoofFind(ctx context.Context, name string, candidates []string, maxLoss float64, topN int) {
	c, ok := spoofLoad(name)
	if !ok {
		Err(fmt.Sprintf("spoof tunnel %q not found", name))
		return
	}
	rep, err := spoof.Find(ctx, spoof.CoreProber{}, spoof.FinderOptions{
		PeerIP: c.PeerIP, Port: c.ServerPort, Candidates: candidates, MaxLossPct: maxLoss, TopN: topN,
	})
	if err != nil {
		log.Fatal(err)
	}
	for _, d := range rep.Directions {
		fmt.Printf("\n%s  (best transport: %s)\n", strings.ToUpper(string(d.Direction)), d.BestTransport)
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "  IP\tLOSS%\tRTTms\tMbps")
		for _, r := range d.Ranked {
			fmt.Fprintf(w, "  %s\t%.1f\t%.1f\t%.1f\n", r.IP, r.LossPct, r.RTTms, r.ThroughputMbps)
		}
		_ = w.Flush()
	}
	if !rep.OK {
		Warn(rep.Reason)
		return
	}
	Ok(fmt.Sprintf("selected %d send + %d recv IPs; send=%s recv=%s",
		len(rep.SpoofIPs), len(rep.PeerSpoofIPs), rep.SendTransport, rep.RecvTransport))
	Info("apply these from the panel's Spoof tab, or edit the config and restart")
}

// SpoofLifecycle runs up/down/restart/status for a tunnel.
func SpoofLifecycle(ctx context.Context, cmd, name string) {
	if _, ok := spoofLoad(name); !ok {
		Err(fmt.Sprintf("spoof tunnel %q not found", name))
		return
	}
	var err error
	switch cmd {
	case "up":
		err = spoof.Up(ctx, name)
	case "down":
		err = spoof.Down(ctx, name)
	case "restart":
		err = spoof.Restart(ctx, name)
	case "status":
		s := spoof.GetStatus(ctx, name)
		fmt.Printf("core: %v  wireguard: %v  up: %v\n", s.CoreActive, s.WGActive, s.Up)
		if s.LastHandshake > 0 {
			fmt.Printf("last handshake: %s\n", time.Unix(s.LastHandshake, 0).Format("2006-01-02 15:04:05"))
		}
		fmt.Printf("rx: %d B  tx: %d B\n", s.RxBytes, s.TxBytes)
		return
	}
	if err != nil {
		Err(err.Error())
		return
	}
	Ok("spoof " + cmd + " " + name)
}

// SpoofBundle prints the spf1_ setup bundle for the other server.
func SpoofBundle(name string) {
	c, ok := spoofLoad(name)
	if !ok {
		Err(fmt.Sprintf("spoof tunnel %q not found", name))
		return
	}
	b, err := c.EncodeBundle()
	if err != nil {
		Err(err.Error())
		return
	}
	fmt.Println(b)
}

// SpoofMenu is the interactive Spoof screen.
func SpoofMenu() {
	for {
		Header()
		Title("Spoof Engine")
		v, ok := spoof.Installed()
		if ok {
			Subtle("core installed: " + v)
		} else {
			Subtle("core not installed")
		}
		wgReady := spoof.WireGuardStatus().Ready()
		if !wgReady {
			Subtle("WireGuard not installed — spoof tunnels need it (option 6)")
		}
		fmt.Println()
		Opt("1", "Install / Update Core", "download + sha256 verify the spoof core")
		Opt("2", "List Tunnels", "configured spoof tunnels and their state")
		Opt("3", "Reachability Test", "Phase 1: can the two servers spoof each other")
		Opt("4", "Bring Up / Down", "start or stop a spoof tunnel")
		Opt("5", "Setup Bundle", "print the spf1_ bundle for the other server")
		Opt("6", "Install WireGuard", "wireguard-tools + kernel module, via the package manager")
		Opt("0", "Back", "")
		fmt.Println()
		Rule()
		ctx := context.Background()
		switch Ask("Enter your choice", "0") {
		case "1":
			SpoofInstall(ctx)
			Pause()
		case "2":
			SpoofList()
			Pause()
		case "3":
			name := Ask("Tunnel name", "")
			if name != "" {
				SpoofReachability(ctx, name)
			}
			Pause()
		case "4":
			name := Ask("Tunnel name", "")
			if name != "" {
				if Confirm("Bring it up? (no = bring down)", true) {
					SpoofLifecycle(ctx, "up", name)
				} else {
					SpoofLifecycle(ctx, "down", name)
				}
			}
			Pause()
		case "5":
			name := Ask("Tunnel name", "")
			if name != "" {
				SpoofBundle(name)
			}
			Pause()
		case "6":
			if wgReady {
				Ok("WireGuard is already installed")
			} else if Confirm("Install wireguard-tools with the system package manager?", true) {
				SpoofInstallWireGuard(ctx)
			}
			Pause()
		case "0", "":
			return
		}
	}
}
