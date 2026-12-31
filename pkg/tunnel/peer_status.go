package tunnel

import (
	"crypto/tls"
	"dvx/pkg/gretls"
	"dvx/pkg/speedtest"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"sync"
	"time"

	"dvx/pkg/catalog"
)

// VerifiedPeer checks connectivity for an operator-facing status snapshot.
func VerifiedPeer(tc catalog.TunnelConfig, local Status) bool {
	if !local.Up() {
		return false
	}
	tc = Effective(tc)
	if tc.InterfaceLess() {
		sock := filepath.Join(L4Dir, Dev(tc.Name), "probe.sock")
		c, err := net.DialTimeout("unix", sock, time.Second)
		if err != nil {
			return false
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		var reply struct {
			Verified bool `json:"peer_verified"`
		}
		return json.NewDecoder(c).Decode(&reply) == nil && reply.Verified
	}
	ip := net.ParseIP(tc.TunRemote4)
	if ip == nil || ip.To4() == nil || ip.IsUnspecified() || ip.IsLoopback() {
		return false
	}
	if tc.Method == catalog.MethodGRETLS {
		cfg, err := gretls.Config(tc.Token, tc.Role)
		src := net.ParseIP(tc.TunLocal4).To4()
		if err != nil || src == nil || src.IsUnspecified() {
			return false
		}
		// Confirm an application reply: a TCP accept or GRE ping alone cannot
		// verify the remote TLS engine or its client certificate policy.
		for range 2 {
			d := net.Dialer{LocalAddr: &net.TCPAddr{IP: src}, Timeout: 1200 * time.Millisecond}
			c, e := tls.DialWithDialer(&d, "tcp4", net.JoinHostPort(ip.String(), gretls.BenchPort), cfg)
			if e != nil {
				continue
			}
			c.SetDeadline(time.Now().Add(time.Second))
			_, e = io.WriteString(c, speedtest.EchoMagic+"dvx")
			var reply [3]byte
			if e == nil {
				_, e = io.ReadFull(c, reply[:])
			}
			c.Close()
			if e == nil && string(reply[:]) == "dvx" {
				return true
			}
		}
		return false
	}
	// Pin the probe to the device so a route on another tunnel cannot confirm this one.
	_, err := Run("ping", "-4", "-n", "-I", Dev(tc.Name), "-c", "1", "-w", "1", ip.String())
	return err == nil
}

// DisplayStatuses verifies peers concurrently after the batched local status read.
func DisplayStatuses(tcs []catalog.TunnelConfig) []Status {
	states := GetStatuses(tcs)
	VerifyPeers(tcs, states, func(i int, verified bool) { states[i].LinkUp = verified })
	return states
}

// VerifyPeers checks a snapshot with bounded concurrency, delivering each
// result as it arrives so large installations can publish incrementally.
func VerifyPeers(tcs []catalog.TunnelConfig, states []Status, record func(int, bool)) {
	var wg sync.WaitGroup
	limit := make(chan struct{}, 12)
	for i, tc := range tcs {
		local := states[i]
		if !local.Up() {
			continue
		}
		limit <- struct{}{}
		wg.Go(func() { defer func() { <-limit }(); record(i, VerifiedPeer(tc, local)) })
	}
	wg.Wait()
}
