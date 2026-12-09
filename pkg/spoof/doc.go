// Package spoof is the DVX Spoof engine: a spoofed-source UDP pipe between two
// servers the operator controls, with WireGuard layered on top for encryption.
//
// It is a self-contained subsystem, deliberately separate from the native-Go
// tunnel catalog in pkg/catalog and pkg/tunnel. The spoofing pipe itself is the
// external, Apache-2.0 licensed ParsaKSH/spoof-tunnel core binary; DVX downloads
// a sha256-pinned release of it, verifies it, and drives it through its own
// systemd unit. WireGuard runs as a second, standard wg-quick@ unit.
//
// The operator-facing flow has four phases, enforced in order by the panel:
//
//	Phase 0  Preflight     — root/CAP_NET_RAW, wireguard module + wg(8), core installed+verified.
//	Phase 1  Reachability  — prove each direction can spoof the other, per transport (go/no-go).
//	Phase 2  Finder        — scan candidate spoof IPs, rank by throughput then latency, select.
//	Phase 3  Bring up      — write configs, start core then WireGuard, confirm handshake.
//
// Everything that touches the external binary or raw sockets is isolated behind
// the Prober interface and the core adapter (core.go), so the exact core CLI can
// be corrected in one place. The pure logic — config schema, the spf1_ setup
// bundle, WireGuard key generation, install verification, and finder ranking —
// is platform independent and unit tested.
package spoof
