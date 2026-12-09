package waterwall

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Run executes a command and returns combined output; tests replace it.
var Run = func(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

func systemctl(ctx context.Context, args ...string) error {
	out, err := Run(ctx, "systemctl", args...)
	if err != nil {
		return fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), strings.TrimSpace(out))
	}
	return nil
}

// UnitTemplate is systemd/dvx-waterwall@.service (a test keeps them equal). It
// is written by EnsureUnit so a panel updated without re-running install.sh
// can still start tunnels.
const UnitTemplate = `[Unit]
Description=DVX WaterWall tunnel %i
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
WorkingDirectory=/etc/dvx/waterwall/%i
ExecStart=/opt/dvx/bin/waterwall --config:core.json
Restart=always
RestartSec=3
TimeoutStartSec=30

# WaterWall needs TUN devices and routes (NET_ADMIN), raw sockets for the
# ICMP/FakeTCP/protocol-swap modes (NET_RAW) and low listen ports
# (NET_BIND_SERVICE). Nothing else is kept. The release binary is a packed
# executable that unpacks itself through memfd, so MemoryDenyWriteExecute is
# left off, and it tunes rp_filter/BBR through /proc/sys, so kernel tunables
# stay writable.
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/etc/dvx/waterwall
PrivateTmp=yes
ProtectControlGroups=yes
ProtectKernelModules=yes
ProtectKernelTunables=no
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`

// UnitDir is where EnsureUnit writes the template; tests override it.
var UnitDir = "/etc/systemd/system"

// EnsureUnit installs or refreshes the tunnel unit template.
func EnsureUnit(ctx context.Context) error {
	path := filepath.Join(UnitDir, "dvx-waterwall@.service")
	if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, []byte(UnitTemplate)) {
		return nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(UnitTemplate), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return systemctl(ctx, "daemon-reload")
}

// Up enables and starts a tunnel side so it survives reboots.
func Up(ctx context.Context, name string) error {
	if err := EnsureUnit(ctx); err != nil {
		return fmt.Errorf("install unit: %w", err)
	}
	return systemctl(ctx, "enable", "--now", Unit(name))
}

// Down stops and disables a tunnel side.
func Down(ctx context.Context, name string) error {
	return systemctl(ctx, "disable", "--now", Unit(name))
}

// Restart restarts a tunnel side after a config change.
func Restart(ctx context.Context, name string) error { return systemctl(ctx, "restart", Unit(name)) }

// Status is a tunnel side's live state.
type Status struct {
	Active   bool   `json:"active"`
	Enabled  bool   `json:"enabled"`
	State    string `json:"state"`
	Restarts int    `json:"restarts"`
}

// GetStatus reads the unit's state.
func GetStatus(ctx context.Context, name string) Status {
	out, _ := Run(ctx, "systemctl", "show", Unit(name), "--property=ActiveState,UnitFileState,NRestarts")
	st := Status{State: "inactive"}
	for _, ln := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(ln), "=")
		if !ok {
			continue
		}
		switch k {
		case "ActiveState":
			st.State = v
			st.Active = v == "active"
		case "UnitFileState":
			st.Enabled = v == "enabled"
		case "NRestarts":
			st.Restarts, _ = strconv.Atoi(v)
		}
	}
	return st
}

// Logs returns the last n journal lines of a tunnel side.
func Logs(ctx context.Context, name string, n int) string {
	if n <= 0 || n > 2000 {
		n = 200
	}
	out, _ := Run(ctx, "journalctl", "-u", Unit(name), "-n", strconv.Itoa(n), "--no-pager", "-o", "cat")
	return out
}
