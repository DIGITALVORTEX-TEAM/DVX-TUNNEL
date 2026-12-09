package spoof

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
)

// WireGuard for the spoof tunnel runs as a standard wg-quick@ unit, so the host
// needs wireguard-tools and the kernel module. InstallWireGuard adds them with
// the distribution's own package manager, only when the user asks.

// WireGuardState reports which WireGuard pieces the host has.
type WireGuardState struct {
	Tools  bool `json:"tools"`  // wg and wg-quick are on PATH
	Module bool `json:"module"` // the wireguard kernel module is loaded or built in
}

// Ready reports whether a spoof tunnel's WireGuard unit can start.
func (s WireGuardState) Ready() bool { return s.Tools && s.Module }

// Hooks replaced by tests.
var (
	wgLookPath = exec.LookPath
	wgStat     = os.Stat
	wgEuid     = os.Geteuid
)

// WireGuardStatus inspects the host.
func WireGuardStatus() WireGuardState {
	_, wgErr := wgLookPath("wg")
	_, quickErr := wgLookPath("wg-quick")
	_, modErr := wgStat("/sys/module/wireguard")
	return WireGuardState{Tools: wgErr == nil && quickErr == nil, Module: modErr == nil}
}

type wgPackageManager struct {
	bin   string
	steps [][]string
	// optional steps may fail without stopping the install (a stale mirror
	// should not block a package that is already in the local index).
	optional int
}

var wgPackageManagers = []wgPackageManager{
	{bin: "apt-get", optional: 1, steps: [][]string{
		{"env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "update", "-qq"},
		{"env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "-qq", "--no-install-recommends", "wireguard-tools"},
	}},
	{bin: "dnf", steps: [][]string{{"dnf", "install", "-y", "wireguard-tools"}}},
	{bin: "yum", steps: [][]string{{"yum", "install", "-y", "wireguard-tools"}}},
	{bin: "zypper", steps: [][]string{{"zypper", "--non-interactive", "install", "wireguard-tools"}}},
	{bin: "apk", steps: [][]string{{"apk", "add", "--no-cache", "wireguard-tools"}}},
	{bin: "pacman", steps: [][]string{{"pacman", "-S", "--noconfirm", "--needed", "wireguard-tools"}}},
}

var wgInstallMu sync.Mutex

// ErrWireGuardBusy is returned while another install is running.
var ErrWireGuardBusy = errors.New("a WireGuard install is already running")

// InstallWireGuard installs wireguard-tools if missing and loads the kernel
// module. It changes nothing when both are already present.
func InstallWireGuard(ctx context.Context) (WireGuardState, error) {
	if !wgInstallMu.TryLock() {
		return WireGuardStatus(), ErrWireGuardBusy
	}
	defer wgInstallMu.Unlock()
	st := WireGuardStatus()
	if st.Ready() {
		return st, nil
	}
	if wgEuid() != 0 {
		return st, errors.New("installing WireGuard needs root")
	}
	if !st.Tools {
		pm, ok := findPackageManager()
		if !ok {
			return st, errors.New("no supported package manager found (apt, dnf, yum, zypper, apk, pacman); install wireguard-tools yourself")
		}
		for i, step := range pm.steps {
			out, err := Run(ctx, step[0], step[1:]...)
			if err != nil && i >= pm.optional {
				return WireGuardStatus(), fmt.Errorf("%s failed: %s", pm.bin, lastLine(out, err))
			}
		}
		if st = WireGuardStatus(); !st.Tools {
			return st, fmt.Errorf("%s finished but wg/wg-quick are still missing", pm.bin)
		}
	}
	if !st.Module {
		out, err := Run(ctx, "modprobe", "wireguard")
		if st = WireGuardStatus(); !st.Module {
			return st, fmt.Errorf("WireGuard tools are installed, but this kernel has no WireGuard module (%s). It needs Linux 5.6 or newer, or the wireguard-dkms package", lastLine(out, err))
		}
	}
	return st, nil
}

func findPackageManager() (wgPackageManager, bool) {
	for _, pm := range wgPackageManagers {
		if _, err := wgLookPath(pm.bin); err == nil {
			return pm, true
		}
	}
	return wgPackageManager{}, false
}

func lastLine(out string, err error) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if l := strings.TrimSpace(lines[len(lines)-1]); l != "" {
		return l
	}
	if err != nil {
		return err.Error()
	}
	return "no output"
}
