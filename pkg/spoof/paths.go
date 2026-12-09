package spoof

import (
	"path/filepath"
	"regexp"
)

// Filesystem layout. These are variables, not constants, so tests can redirect
// them to a temp directory.
var (
	// BinDir holds the pinned core binary and its .prev rollback copy.
	BinDir = "/opt/dvx/bin"
	// Dir holds per-tunnel config directories and the state file.
	Dir = "/etc/dvx/spoof"
)

// CorePath is the installed spoof core binary.
func CorePath() string { return filepath.Join(BinDir, "spoof") }

// corePrevPath is the previous binary kept for auto-rollback.
func corePrevPath() string { return filepath.Join(BinDir, "spoof.prev") }

// StatePath is the JSON store of configured spoof tunnels.
func StatePath() string { return filepath.Join(Dir, "state.json") }

// TunnelDir is the per-tunnel config directory (core.json, wg.conf, keys).
func TunnelDir(name string) string { return filepath.Join(Dir, name) }

// CoreConfigPath is the core's JSON config for one tunnel.
func CoreConfigPath(name string) string { return filepath.Join(TunnelDir(name), "core.json") }

// SpoofIPFilePath is the round-robin spoof-IP pool file for one tunnel.
func SpoofIPFilePath(name string) string { return filepath.Join(TunnelDir(name), "spoof-ips.txt") }

// WGConfName is the WireGuard interface/unit name for a tunnel: dvxsp-<name>,
// kept within the 15-char Linux interface limit by validName's length cap.
func WGConfName(name string) string { return "dvxsp-" + name }

// WGConfPath is the wg-quick config consumed by wg-quick@dvxsp-<name>.
func WGConfPath(name string) string { return filepath.Join("/etc/wireguard", WGConfName(name)+".conf") }

// CoreUnit is the systemd unit that runs the spoof core for a tunnel.
func CoreUnit(name string) string { return "dvx-spoof@" + name + ".service" }

// WGUnit is the standard wg-quick unit for a tunnel's WireGuard interface.
func WGUnit(name string) string { return "wg-quick@" + WGConfName(name) + ".service" }

// nameRE limits tunnel names to a short, shell- and interface-safe token. The
// 12-char cap keeps WGConfName ("dvxsp-" + name) within the 15-char ifname limit.
var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,11}$`)

// ValidName reports whether name is a safe spoof tunnel identifier.
func ValidName(name string) bool { return nameRE.MatchString(name) }
