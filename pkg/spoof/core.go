package spoof

import (
	"context"
	"os/exec"
	"strings"
)

// Run executes a command and returns its combined output. It is a package
// variable so tests can replace it; the real implementation shells out.
var Run = func(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

// ---------------------------------------------------------------------------
// Core binary adapter.
//
// Every invocation of the external spoof core lives here, so the exact CLI can
// be corrected in one file if it differs from the documented v3 interface. The
// documented interface is:
//
//	spoof run -c <config.json>                 # run a configured side
//	spoof remote --forward 127.0.0.1:51820 ... # direct flags (alt. to -c)
//	spoof --version
//	the built-in tester (receiver then sender), TCP and ICMP transports.
// ---------------------------------------------------------------------------

// coreRunArgs builds the argv to run a configured tunnel side from its core.json.
func coreRunArgs(name string) []string {
	return []string{"run", "-c", CoreConfigPath(name)}
}

// CoreVersion returns the installed core's reported version string.
func CoreVersion(ctx context.Context) (string, error) {
	out, err := Run(ctx, CorePath(), "--version")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

// Direction is which way a probe measures.
type Direction string

const (
	// DirSend is local → peer (this server forges sources, the peer receives).
	DirSend Direction = "send"
	// DirRecv is peer → local (the peer forges sources, this server receives).
	DirRecv Direction = "recv"
)

// ProbeSpec asks for one transport to be measured against candidate spoof IPs.
type ProbeSpec struct {
	Direction Direction
	Transport Transport
	PeerIP    string
	Port      int
	// IPs are the candidate forged source IPs to try. Empty means a single
	// liveness probe (reachability go/no-go) rather than a per-IP scan.
	IPs       []string
	Attempts  int
	TimeoutMS int
}

// IPResult is one candidate spoof IP's measured delivery over a transport.
type IPResult struct {
	IP             string  `json:"ip"`
	OK             bool    `json:"ok"`
	LossPct        float64 `json:"loss_pct"`
	RTTms          float64 `json:"rtt_ms"`
	ThroughputMbps float64 `json:"throughput_mbps"`
}

// ProbeResult is the outcome of probing one transport in one direction.
type ProbeResult struct {
	Direction Direction  `json:"direction"`
	Transport Transport  `json:"transport"`
	Supported bool       `json:"supported"` // false if the tester can't do this transport
	Results   []IPResult `json:"results"`
	Err       string     `json:"err,omitempty"`
}

// Delivered reports whether any candidate came through (a transport go).
func (p ProbeResult) Delivered() bool {
	for _, r := range p.Results {
		if r.OK {
			return true
		}
	}
	return false
}

// Prober measures spoofed-packet delivery. The real implementation drives the
// core's built-in tester; reachability and finder depend only on this interface,
// so their logic is tested with a fake.
type Prober interface {
	Probe(ctx context.Context, spec ProbeSpec) (ProbeResult, error)
}

// testerSupports reports whether the core's built-in tester handles a transport.
// Per upstream, the tester is limited to TCP and ICMP.
func testerSupports(t Transport) bool {
	return t == TransportTCP || t == TransportICMP
}
