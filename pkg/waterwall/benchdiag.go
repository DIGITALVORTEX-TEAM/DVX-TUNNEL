package waterwall

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"dvx/pkg/hostip"
	"dvx/pkg/speedtest"
)

// Diagnostics for the mode benchmark. Every candidate shares the same path
// between the servers (the Kharej core, its firewall, the Iran-IP whitelist and
// DVX's responder), so when that path is broken every mode fails identically.
// These checks name the broken piece before the per-mode run starts.

// Hooks replaced by tests.
var (
	benchPublicIP = hostip.Public4
	benchJournal  = func(ctx context.Context) string {
		out, _ := Run(ctx, "journalctl", "-u", BenchUnit, "-n", "15", "--no-pager", "-o", "cat")
		return strings.TrimSpace(out)
	}
	benchCoreReady = waitBenchCore
	benchCoreWait  = 12 * time.Second
)

// echoRTTs measures n echo round trips through addr. Unlike a single long
// session it never falls out of step: a timed-out or mismatched echo closes
// the connection and the next probe dials afresh. The first probe on each
// connection gets longer, since the carrier is set up on demand (TLS,
// Reality, QUIC and Mux handshakes, reverse pools).
func echoRTTs(ctx context.Context, addr string, n int) ([]float64, error) {
	var (
		c       net.Conn
		fresh   bool
		out     []float64
		lastErr error
	)
	defer func() {
		if c != nil {
			c.Close()
		}
	}()
	var msg, reply [32]byte
	for i := 0; i < n && ctx.Err() == nil; i++ {
		if c == nil {
			d := net.Dialer{Timeout: 3 * time.Second}
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				lastErr = err
				continue
			}
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.WriteString(conn, speedtest.EchoMagic); err != nil {
				conn.Close()
				lastErr = err
				continue
			}
			c, fresh = conn, true
		}
		wait := 2 * time.Second
		if fresh {
			wait = 6 * time.Second
		}
		_, _ = rand.Read(msg[:])
		t0 := time.Now()
		_ = c.SetDeadline(t0.Add(wait))
		_, wErr := c.Write(msg[:])
		_, rErr := io.ReadFull(c, reply[:])
		if wErr == nil && rErr == nil && bytes.Equal(msg[:], reply[:]) {
			out = append(out, float64(time.Since(t0).Microseconds())/1000.0)
			fresh = false
			continue
		}
		lastErr = errors.Join(wErr, rErr)
		if lastErr == nil {
			lastErr = errors.New("the echo came back altered")
		}
		c.Close()
		c = nil
	}
	if len(out) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return out, nil
}

// waitBenchCore waits until the Kharej core listens on a TCP test port. A dial
// from loopback is enough: the whitelist closes it, but only after accepting.
func waitBenchCore(ctx context.Context, port int) error {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(benchCoreWait)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", addr, 400*time.Millisecond); err == nil {
			c.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(400 * time.Millisecond):
		}
	}
	msg := "the WaterWall test core did not start on this server"
	if logs := benchJournal(ctx); logs != "" {
		msg += ". Core log:\n" + logs
	}
	return errors.New(msg)
}

// firstTCPCandidate is the plain-TCP candidate: a raw passthrough from the
// Kharej listener to the responder, so Iran can probe it without its own core.
func firstTCPCandidate(cands []Candidate) (Candidate, bool) {
	for _, c := range cands {
		if c.Mode == "tcp" && !c.Mux {
			return c, true
		}
	}
	return Candidate{}, false
}

// benchPreflight checks the path every candidate shares, from the Iran side.
func benchPreflight(ctx context.Context, l *benchLink) error {
	if ip := benchPublicIP(); ip != "" && ip != l.IranIP {
		return fmt.Errorf("this server connects from %s, but the Kharej responder only accepts %s. Stop it on Kharej and start it again with Iran server IP %s", ip, l.IranIP, ip)
	}
	c, ok := firstTCPCandidate(l.Candidates)
	if !ok {
		return nil
	}
	lo, hi := benchSpan(l.Base, len(l.Candidates))
	addr := net.JoinHostPort(l.Host, strconv.Itoa(c.TPort))
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return fmt.Errorf("can't reach the Kharej server at %s: the connection timed out. A firewall is dropping the test ports: on Kharej allow inbound TCP and UDP %d-%d from %s (for ufw: ufw allow from %s to any port %d:%d proto tcp, then the same with proto udp), and check the provider's cloud firewall", addr, lo, hi, l.IranIP, l.IranIP, lo, hi)
		}
		if strings.Contains(strings.ToLower(err.Error()), "refused") {
			return fmt.Errorf("the Kharej server refused %s: nothing is listening there. The test responder has stopped or its core crashed; start it again on Kharej", addr)
		}
		return fmt.Errorf("can't reach the Kharej server at %s: %v", addr, err)
	}
	conn.Close()
	if rtts, _ := echoRTTs(ctx, addr, 3); len(rtts) > 0 {
		return nil
	}
	return fmt.Errorf("the Kharej server accepted %s but answered nothing. Its core is dropping this server: the Iran IP set on Kharej (%s) must be the address this server connects from, and the responder must still be running there. Start the responder on Kharej again", addr, l.IranIP)
}

// allFailedNote adds the Iran core's log when no candidate passed.
func allFailedNote(ctx context.Context) string {
	note := "every mode failed after the connection check passed, so the problem is in this server's WaterWall core"
	if logs := benchJournal(ctx); logs != "" {
		note += ". Core log:\n" + logs
	}
	return note
}
