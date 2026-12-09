package spoof

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// systemctl runs one systemctl command through the mockable Run.
func systemctl(ctx context.Context, args ...string) error {
	out, err := Run(ctx, "systemctl", args...)
	if err != nil {
		return fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), strings.TrimSpace(out))
	}
	return nil
}

// Up brings a spoof tunnel online: the core pipe first, then WireGuard over it.
// Both units are enabled so they survive a reboot.
func Up(ctx context.Context, name string) error {
	if err := systemctl(ctx, "enable", "--now", CoreUnit(name)); err != nil {
		return err
	}
	if err := systemctl(ctx, "enable", "--now", WGUnit(name)); err != nil {
		// Leave the core running; the caller reports the WG failure.
		if !WireGuardStatus().Ready() {
			return fmt.Errorf("wireguard did not come up: WireGuard is not installed on this server — use Install WireGuard in the Spoof tab or run: dvx spoof install-wg")
		}
		return fmt.Errorf("wireguard did not come up: %w", err)
	}
	return nil
}

// Down stops WireGuard then the core, and disables both.
func Down(ctx context.Context, name string) error {
	werr := systemctl(ctx, "disable", "--now", WGUnit(name))
	cerr := systemctl(ctx, "disable", "--now", CoreUnit(name))
	if cerr != nil {
		return cerr
	}
	return werr
}

// Restart cycles both units.
func Restart(ctx context.Context, name string) error {
	if err := systemctl(ctx, "restart", CoreUnit(name)); err != nil {
		return err
	}
	return systemctl(ctx, "restart", WGUnit(name))
}

// Status is a spoof tunnel's live state.
type Status struct {
	Name          string `json:"name"`
	CoreActive    bool   `json:"core_active"`
	WGActive      bool   `json:"wg_active"`
	Up            bool   `json:"up"`
	LastHandshake int64  `json:"last_handshake"` // unix seconds, 0 = never
	RxBytes       int64  `json:"rx_bytes"`
	TxBytes       int64  `json:"tx_bytes"`
}

// GetStatus reports a tunnel's unit states and, if WireGuard is up, its last
// handshake and byte counters from wg(8).
func GetStatus(ctx context.Context, name string) Status {
	st := Status{Name: name}
	st.CoreActive = unitActive(ctx, CoreUnit(name))
	st.WGActive = unitActive(ctx, WGUnit(name))
	st.Up = st.CoreActive && st.WGActive
	if st.WGActive {
		st.LastHandshake, st.RxBytes, st.TxBytes = wgStats(ctx, WGConfName(name))
	}
	return st
}

func unitActive(ctx context.Context, unit string) bool {
	out, _ := Run(ctx, "systemctl", "is-active", unit)
	return strings.TrimSpace(out) == "active"
}

// Logs returns the last n journal lines for a tunnel's core unit.
func Logs(ctx context.Context, name string, n int) string {
	if n <= 0 {
		n = 200
	}
	out, _ := Run(ctx, "journalctl", "-u", CoreUnit(name), "-n", strconv.Itoa(n), "--no-pager", "-o", "cat")
	return out
}

// wgStats parses `wg show <iface> dump` for the peer's last handshake and
// transfer counters. The dump's peer lines carry handshake and rx/tx fields.
func wgStats(ctx context.Context, iface string) (handshake, rx, tx int64) {
	out, err := Run(ctx, "wg", "show", iface, "dump")
	if err != nil {
		return 0, 0, 0
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	// The first line is the interface; peer lines follow with tab-separated fields:
	// pubkey, psk, endpoint, allowed-ips, latest-handshake, rx, tx, keepalive.
	for _, ln := range lines[1:] {
		f := strings.Split(ln, "\t")
		if len(f) < 7 {
			continue
		}
		if v, err := strconv.ParseInt(f[4], 10, 64); err == nil && v > handshake {
			handshake = v
		}
		if v, err := strconv.ParseInt(f[5], 10, 64); err == nil {
			rx += v
		}
		if v, err := strconv.ParseInt(f[6], 10, 64); err == nil {
			tx += v
		}
	}
	return handshake, rx, tx
}
