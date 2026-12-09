package spoof

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
)

// FinderOptions configures a Phase 2 spoof-IP scan.
type FinderOptions struct {
	PeerIP string
	Port   int
	// Candidates are IPs, CIDRs (10.0.0.0/24) or ranges (10.0.0.1-10.0.0.9).
	Candidates []string
	MaxLossPct float64 // survivors must be at or below this loss
	TopN       int     // auto-select this many per direction (0 = all survivors)
	Attempts   int
	TimeoutMS  int
	// MaxCandidates caps expansion so a wide CIDR cannot blow up the scan.
	MaxCandidates int
}

// DirectionFinding is the finder's result for one direction.
type DirectionFinding struct {
	Direction     Direction  `json:"direction"`
	BestTransport Transport  `json:"best_transport"`
	Ranked        []IPResult `json:"ranked"`   // survivors, best first
	Selected      []string   `json:"selected"` // the chosen pool (top N)
	OK            bool       `json:"ok"`
}

// FinderReport is the full Phase 2 outcome plus the config to apply.
type FinderReport struct {
	Directions    []DirectionFinding `json:"directions"`
	SendTransport Transport          `json:"send_transport"`
	RecvTransport Transport          `json:"recv_transport"`
	// SpoofIPs is our own forging pool (send direction survivors); PeerSpoofIPs is
	// the pool the peer should forge back (recv direction survivors).
	SpoofIPs     []string `json:"spoof_ips"`
	PeerSpoofIPs []string `json:"peer_spoof_ips"`
	OK           bool     `json:"ok"`
	Reason       string   `json:"reason,omitempty"`
}

// Find runs the Phase 2 scan: for each direction it probes every candidate over
// each supported transport, keeps survivors under the loss threshold, ranks them
// by throughput then latency, picks the best transport, and selects the top N.
func Find(ctx context.Context, p Prober, opt FinderOptions) (FinderReport, error) {
	cands, err := ExpandCandidates(opt.Candidates, opt.MaxCandidates)
	if err != nil {
		return FinderReport{}, err
	}
	if len(cands) == 0 {
		return FinderReport{}, fmt.Errorf("no candidate spoof IPs given")
	}
	rep := FinderReport{OK: true}
	for _, dir := range []Direction{DirSend, DirRecv} {
		best := bestTransportFinding(ctx, p, dir, cands, opt)
		if !best.OK {
			rep.OK = false
		}
		rep.Directions = append(rep.Directions, best)
		switch dir {
		case DirSend:
			rep.SendTransport = best.BestTransport
			rep.SpoofIPs = best.Selected
		case DirRecv:
			rep.RecvTransport = best.BestTransport
			rep.PeerSpoofIPs = best.Selected
		}
	}
	if !rep.OK {
		rep.Reason = "at least one direction had no spoof IP under the loss threshold; " +
			"widen the candidate range, raise the loss threshold, or re-run reachability"
	}
	return rep, nil
}

// bestTransportFinding probes each supported transport for a direction and keeps
// the one whose survivor pool is strongest (most survivors, then best throughput).
func bestTransportFinding(ctx context.Context, p Prober, dir Direction, cands []string, opt FinderOptions) DirectionFinding {
	out := DirectionFinding{Direction: dir}
	bestScore := -1.0
	for _, t := range Transports {
		if !testerSupports(t) {
			continue
		}
		res, err := p.Probe(ctx, ProbeSpec{
			Direction: dir, Transport: t, PeerIP: opt.PeerIP, Port: opt.Port,
			IPs: cands, Attempts: opt.Attempts, TimeoutMS: opt.TimeoutMS,
		})
		if err != nil || res.Err != "" {
			continue
		}
		ranked := rankSurvivors(res.Results, opt.MaxLossPct)
		score := transportScore(ranked)
		if score > bestScore {
			bestScore = score
			out.BestTransport = t
			out.Ranked = ranked
		}
	}
	out.Selected = selectTopN(out.Ranked, opt.TopN)
	out.OK = len(out.Selected) > 0
	return out
}

// rankSurvivors keeps results at or below maxLoss and sorts them best first:
// higher throughput wins, then lower latency, then lower loss, then IP for a
// stable order.
func rankSurvivors(results []IPResult, maxLoss float64) []IPResult {
	var keep []IPResult
	for _, r := range results {
		if r.OK && r.LossPct <= maxLoss {
			keep = append(keep, r)
		}
	}
	sort.SliceStable(keep, func(i, j int) bool {
		a, b := keep[i], keep[j]
		if a.ThroughputMbps != b.ThroughputMbps {
			return a.ThroughputMbps > b.ThroughputMbps
		}
		if a.RTTms != b.RTTms {
			return a.RTTms < b.RTTms
		}
		if a.LossPct != b.LossPct {
			return a.LossPct < b.LossPct
		}
		return a.IP < b.IP
	})
	return keep
}

// transportScore summarises a ranked pool for comparing transports: pool size
// weighted, plus the best member's throughput as a tiebreaker.
func transportScore(ranked []IPResult) float64 {
	if len(ranked) == 0 {
		return 0
	}
	var sum float64
	for _, r := range ranked {
		sum += r.ThroughputMbps
	}
	return float64(len(ranked))*1e6 + sum
}

// selectTopN returns up to n IPs from a ranked pool (all if n <= 0).
func selectTopN(ranked []IPResult, n int) []string {
	if n <= 0 || n > len(ranked) {
		n = len(ranked)
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, ranked[i].IP)
	}
	return out
}

// ExpandCandidates turns a mix of single IPs, CIDRs and A-B ranges into a flat,
// de-duplicated IP list, capped at max entries (0 means a 4096 default).
func ExpandCandidates(inputs []string, max int) ([]string, error) {
	if max <= 0 {
		max = 4096
	}
	seen := map[string]bool{}
	var out []string
	add := func(ip net.IP) bool {
		s := ip.String()
		if seen[s] {
			return true
		}
		seen[s] = true
		out = append(out, s)
		return len(out) < max
	}
	for _, raw := range inputs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		switch {
		case strings.Contains(raw, "/"):
			ips, err := expandCIDR(raw)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if !add(ip) {
					return out, nil
				}
			}
		case strings.Contains(raw, "-"):
			ips, err := expandRange(raw)
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if !add(ip) {
					return out, nil
				}
			}
		default:
			ip := net.ParseIP(raw)
			if ip == nil {
				return nil, fmt.Errorf("invalid candidate %q", raw)
			}
			if !add(ip) {
				return out, nil
			}
		}
	}
	return out, nil
}

func expandCIDR(s string) ([]net.IP, error) {
	_, ipnet, err := net.ParseCIDR(s)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q: %w", s, err)
	}
	ones, bits := ipnet.Mask.Size()
	if bits-ones > 20 {
		return nil, fmt.Errorf("CIDR %q is too large to scan (more than 2^20 hosts)", s)
	}
	var out []net.IP
	ip := ipnet.IP.Mask(ipnet.Mask)
	for cur := make(net.IP, len(ip)); ; {
		copy(cur, ip)
		if !ipnet.Contains(cur) {
			break
		}
		out = append(out, append(net.IP(nil), cur...))
		incIP(ip)
		if len(out) > 1<<20 {
			break
		}
	}
	return out, nil
}

func expandRange(s string) ([]net.IP, error) {
	parts := strings.SplitN(s, "-", 2)
	start := net.ParseIP(strings.TrimSpace(parts[0]))
	end := net.ParseIP(strings.TrimSpace(parts[1]))
	if start == nil || end == nil {
		return nil, fmt.Errorf("invalid range %q", s)
	}
	s4, e4 := start.To4(), end.To4()
	if s4 == nil || e4 == nil {
		return nil, fmt.Errorf("range %q must be IPv4", s)
	}
	si, ei := ipToU32(s4), ipToU32(e4)
	if si > ei {
		return nil, fmt.Errorf("range %q start is after end", s)
	}
	if ei-si > 1<<20 {
		return nil, fmt.Errorf("range %q is too large to scan", s)
	}
	var out []net.IP
	for i := si; i <= ei; i++ {
		out = append(out, u32ToIP(i))
		if i == ^uint32(0) {
			break
		}
	}
	return out, nil
}

func incIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
}

func ipToU32(ip net.IP) uint32 {
	ip = ip.To4()
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

func u32ToIP(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).To4()
}
