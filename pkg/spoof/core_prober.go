package spoof

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The core's built-in spoof-IP tester is what reachability and the finder drive.
// Its exact subcommand and flags are not pinned in upstream docs, so every token
// lives in these variables: confirm them once against `spoof --help` on a server
// and, if they differ, change them here only — the orchestration above is stable.
var (
	testerSubcommand = "test"
	flagTransport    = "--transport"
	flagTarget       = "--target"
	flagPort         = "--port"
	flagIPFile       = "--spoof-ip-file"
	flagAttempts     = "--attempts"
	flagTimeout      = "--timeout"
	flagRole         = "--role" // sender | receiver, for the direction under test
)

// CoreProber drives the installed core binary's tester. The peer must be running
// the complementary tester side (the panel wizard coordinates this across the two
// servers); this prober runs the local side and parses its per-IP output.
type CoreProber struct{}

// Probe implements Prober by invoking the core tester for one transport.
func (CoreProber) Probe(ctx context.Context, spec ProbeSpec) (ProbeResult, error) {
	res := ProbeResult{Direction: spec.Direction, Transport: spec.Transport, Supported: testerSupports(spec.Transport)}
	if !res.Supported {
		res.Err = "transport not supported by the core tester (TCP/ICMP only)"
		return res, nil
	}
	ipFile, cleanup, err := writeCandidateFile(spec.IPs)
	if err != nil {
		return res, err
	}
	defer cleanup()

	args := []string{testerSubcommand, flagTransport, string(spec.Transport), flagTarget, spec.PeerIP}
	if spec.Port > 0 {
		args = append(args, flagPort, strconv.Itoa(spec.Port))
	}
	if ipFile != "" {
		args = append(args, flagIPFile, ipFile)
	}
	if spec.Attempts > 0 {
		args = append(args, flagAttempts, strconv.Itoa(spec.Attempts))
	}
	if spec.TimeoutMS > 0 {
		args = append(args, flagTimeout, strconv.Itoa(spec.TimeoutMS))
	}
	// Direction maps to the tester role: send = we are the sender, recv = receiver.
	role := "sender"
	if spec.Direction == DirRecv {
		role = "receiver"
	}
	args = append(args, flagRole, role)

	out, runErr := Run(ctx, CorePath(), args...)
	parsed := parseTesterOutput(out)
	if len(parsed) == 0 {
		if runErr != nil {
			res.Err = strings.TrimSpace(out)
			if res.Err == "" {
				res.Err = runErr.Error()
			}
		} else {
			res.Err = "tester produced no parseable results"
		}
		return res, nil
	}
	res.Results = parsed
	return res, nil
}

// writeCandidateFile writes the candidate IPs to a temp file for the tester, or
// returns "" when there are none (a bare liveness probe).
func writeCandidateFile(ips []string) (string, func(), error) {
	if len(ips) == 0 {
		return "", func() {}, nil
	}
	f, err := os.CreateTemp("", "dvx-spoof-cand-*.txt")
	if err != nil {
		return "", func() {}, err
	}
	name := f.Name()
	_, werr := f.WriteString(strings.Join(ips, "\n") + "\n")
	cerr := f.Close()
	if werr != nil || cerr != nil {
		os.Remove(name)
		return "", func() {}, fmt.Errorf("write candidate file: %v / %v", werr, cerr)
	}
	return name, func() { os.Remove(filepath.Clean(name)) }, nil
}

// parseTesterOutput reads the tester's per-IP lines. It accepts a tolerant,
// whitespace- or comma-separated format of:
//
//	<ip> <loss%> <rtt_ms> <throughput_mbps>
//
// Lines it cannot parse are ignored. A line with an IP and a loss value is
// enough; missing RTT/throughput default to 0.
func parseTesterOutput(out string) []IPResult {
	var results []IPResult
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		fields := strings.FieldsFunc(ln, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == '%' })
		if len(fields) < 2 {
			continue
		}
		if parsedIP := parseIPField(fields[0]); parsedIP == "" {
			continue
		}
		r := IPResult{IP: parseIPField(fields[0])}
		if v, err := strconv.ParseFloat(fields[1], 64); err == nil {
			r.LossPct = v
		} else {
			continue
		}
		if len(fields) >= 3 {
			if v, err := strconv.ParseFloat(fields[2], 64); err == nil {
				r.RTTms = v
			}
		}
		if len(fields) >= 4 {
			if v, err := strconv.ParseFloat(fields[3], 64); err == nil {
				r.ThroughputMbps = v
			}
		}
		r.OK = r.LossPct < 100
		results = append(results, r)
	}
	return results
}

func parseIPField(s string) string {
	s = strings.TrimSpace(s)
	for _, r := range s {
		if (r < '0' || r > '9') && r != '.' && r != ':' && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return ""
		}
	}
	if strings.Contains(s, ".") || strings.Contains(s, ":") {
		return s
	}
	return ""
}
