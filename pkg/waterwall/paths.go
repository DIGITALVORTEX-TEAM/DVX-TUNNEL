// Package waterwall manages WaterWall (radkesvat/WaterWall, MPL-2.0) tunnels
// for DVX: a sha256-pinned core install, chain generators for every documented
// Iran↔Kharej tunnel mode, per-tunnel systemd units, setup bundles for the peer
// server, and a benchmark that measures each mode and picks the best one.
//
// DVX does not vendor WaterWall source; it downloads the upstream release
// binary and generates its JSON configuration. See NOTICE.
package waterwall

import (
	"path/filepath"
	"regexp"
)

// Filesystem layout. Variables, not constants, so tests can redirect them.
var (
	// BinDir holds the pinned core binary and its .prev rollback copy.
	BinDir = "/opt/dvx/bin"
	// Dir holds per-tunnel config directories and the state file.
	Dir = "/etc/dvx/waterwall"
)

// CorePath is the installed WaterWall executable.
func CorePath() string { return filepath.Join(BinDir, "waterwall") }

func corePrevPath() string { return filepath.Join(BinDir, "waterwall.prev") }

// StatePath is the JSON store of configured WaterWall tunnels (0600: secrets).
func StatePath() string { return filepath.Join(Dir, "state.json") }

// TunnelDir is one tunnel's working directory (core.json, config.json, certs).
func TunnelDir(name string) string { return filepath.Join(Dir, name) }

// BenchDir is the working directory of the running benchmark side.
func BenchDir() string { return filepath.Join(Dir, ".bench") }

// Unit is the systemd unit that runs one tunnel side.
func Unit(name string) string { return "dvx-waterwall@" + name + ".service" }

// BenchUnit is the transient unit the benchmark runs in.
const BenchUnit = "dvx-waterwall-bench.service"

// nameRE keeps names short and shell/interface safe. 12 chars keeps the TUN
// names ("ww"/"wx" + name) inside Linux's 15-char interface limit.
var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,11}$`)

// ValidName reports whether name is a safe tunnel identifier.
func ValidName(name string) bool { return nameRE.MatchString(name) }
