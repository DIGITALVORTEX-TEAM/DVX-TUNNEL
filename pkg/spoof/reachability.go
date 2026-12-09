package spoof

import (
	"context"
	"fmt"
)

// TransportStatus is one transport's reachability in one direction.
type TransportStatus struct {
	Transport Transport `json:"transport"`
	Supported bool      `json:"supported"` // the core tester can probe it
	OK        bool      `json:"ok"`        // spoofed packets got through
	Detail    string    `json:"detail,omitempty"`
}

// DirectionStatus is a direction's per-transport reachability.
type DirectionStatus struct {
	Direction  Direction         `json:"direction"`
	Transports []TransportStatus `json:"transports"`
	OK         bool              `json:"ok"` // at least one transport works
}

// ReachabilityReport is the Phase 1 go/no-go matrix for both directions.
type ReachabilityReport struct {
	Directions []DirectionStatus `json:"directions"`
	OK         bool              `json:"ok"`     // every direction has a working transport
	Reason     string            `json:"reason"` // plain-language explanation when not OK
}

// Reachability runs the Phase 1 matrix: for each direction and transport, probe
// whether spoofed packets reach the peer at all. A direction with no working
// transport is a no-go, and the report explains why. This gates tunnel creation.
func Reachability(ctx context.Context, p Prober, peerIP string, port int) (ReachabilityReport, error) {
	rep := ReachabilityReport{OK: true}
	for _, dir := range []Direction{DirSend, DirRecv} {
		ds := DirectionStatus{Direction: dir}
		for _, t := range Transports {
			ts := TransportStatus{Transport: t, Supported: testerSupports(t)}
			if !ts.Supported {
				ts.Detail = "the core tester cannot probe this transport (TCP/ICMP only)"
				ds.Transports = append(ds.Transports, ts)
				continue
			}
			res, err := p.Probe(ctx, ProbeSpec{Direction: dir, Transport: t, PeerIP: peerIP, Port: port})
			if err != nil {
				ts.Detail = err.Error()
			} else if res.Err != "" {
				ts.Detail = res.Err
			} else if res.Delivered() {
				ts.OK = true
			} else {
				ts.Detail = "no spoofed packets delivered"
			}
			if ts.OK {
				ds.OK = true
			}
			ds.Transports = append(ds.Transports, ts)
		}
		if !ds.OK {
			rep.OK = false
		}
		rep.Directions = append(rep.Directions, ds)
	}
	if !rep.OK {
		var bad []string
		for _, ds := range rep.Directions {
			if !ds.OK {
				bad = append(bad, string(ds.Direction))
			}
		}
		rep.Reason = fmt.Sprintf("no transport could deliver spoofed packets in the %v direction(s). "+
			"The network path likely drops spoofed source addresses (upstream egress/ingress filtering), "+
			"so a spoof tunnel cannot be established here.", bad)
	}
	return rep, nil
}
