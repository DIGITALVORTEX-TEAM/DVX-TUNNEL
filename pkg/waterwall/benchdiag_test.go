package waterwall

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dvx/pkg/speedtest"
)

func stubPublicIP(t *testing.T, ip string) {
	old := benchPublicIP
	benchPublicIP = func() string { return ip }
	t.Cleanup(func() { benchPublicIP = old })
}

// linkTo builds a benchmark link whose plain-TCP candidate points at port.
func linkTo(port int) *benchLink {
	cands := BenchCandidates(24000)
	for i := range cands {
		if cands[i].Mode == "tcp" && !cands[i].Mux {
			cands[i].TPort = port
		}
	}
	return &benchLink{Host: "127.0.0.1", IranIP: "192.0.2.10", Base: 24000, Candidates: cands}
}

func listen(t *testing.T, serve func(net.Conn)) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestPreflightWrongIranIP(t *testing.T) {
	stubPublicIP(t, "203.0.113.7")
	err := benchPreflight(context.Background(), linkTo(1))
	if err == nil || !strings.Contains(err.Error(), "connects from 203.0.113.7") || !strings.Contains(err.Error(), "only accepts 192.0.2.10") {
		t.Fatalf("err = %v", err)
	}
}

func TestPreflightNothingListening(t *testing.T) {
	stubPublicIP(t, "")
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	err := benchPreflight(context.Background(), linkTo(port))
	if err == nil || !strings.Contains(err.Error(), "nothing is listening") {
		t.Fatalf("err = %v", err)
	}
}

func TestPreflightWhitelistDrop(t *testing.T) {
	stubPublicIP(t, "192.0.2.10")
	port := listen(t, func(c net.Conn) { c.Close() }) // accepted, then dropped like a whitelist miss
	err := benchPreflight(context.Background(), linkTo(port))
	if err == nil || !strings.Contains(err.Error(), "answered nothing") || !strings.Contains(err.Error(), "192.0.2.10") {
		t.Fatalf("err = %v", err)
	}
}

func TestPreflightPassesThroughResponder(t *testing.T) {
	stubPublicIP(t, "")
	addr, stop, err := speedtest.StartServer("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	_, p, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(p)
	if err := benchPreflight(context.Background(), linkTo(port)); err != nil {
		t.Fatal(err)
	}
}

// A carrier that needs a slow handshake must not fail the whole measurement:
// the first echo on a connection gets a longer wait.
func TestEchoSurvivesSlowFirstReply(t *testing.T) {
	port := listen(t, func(c net.Conn) {
		defer c.Close()
		magic := make([]byte, len(speedtest.EchoMagic))
		if _, err := io.ReadFull(c, magic); err != nil {
			return
		}
		buf := make([]byte, 32)
		for first := true; ; first = false {
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			if first {
				time.Sleep(2500 * time.Millisecond)
			}
			if _, err := c.Write(buf); err != nil {
				return
			}
		}
	})
	rtts, err := echoRTTs(context.Background(), "127.0.0.1:"+strconv.Itoa(port), 4)
	if err != nil || len(rtts) != 4 {
		t.Fatalf("rtts=%v err=%v", rtts, err)
	}
}

// After a lost echo the next probe redials instead of reading a stale reply.
func TestEchoRedialsAfterLoss(t *testing.T) {
	var conns atomic.Int32
	port := listen(t, func(c net.Conn) {
		n := conns.Add(1)
		defer c.Close()
		magic := make([]byte, len(speedtest.EchoMagic))
		if _, err := io.ReadFull(c, magic); err != nil {
			return
		}
		buf := make([]byte, 32)
		if n == 1 {
			_, _ = io.ReadFull(c, buf) // swallow the first echo and hang up
			return
		}
		for {
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			if _, err := c.Write(buf); err != nil {
				return
			}
		}
	})
	rtts, err := echoRTTs(context.Background(), "127.0.0.1:"+strconv.Itoa(port), 5)
	if err != nil || len(rtts) != 4 {
		t.Fatalf("rtts=%v err=%v (want 4 of 5 after one loss)", rtts, err)
	}
}

func TestWaitBenchCoreReportsLog(t *testing.T) {
	old := benchJournal
	benchJournal = func(context.Context) string { return "FATAL: node c3_srv: unknown type" }
	oldWait := benchCoreWait
	benchCoreWait = 600 * time.Millisecond
	defer func() { benchJournal, benchCoreWait = old, oldWait }()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	err := waitBenchCore(context.Background(), port)
	if err == nil || !strings.Contains(err.Error(), "did not start") || !strings.Contains(err.Error(), "unknown type") {
		t.Fatalf("err = %v", err)
	}
	live := listen(t, func(c net.Conn) { c.Close() })
	if err := waitBenchCore(context.Background(), live); err != nil {
		t.Fatalf("listening core reported as down: %v", err)
	}
}
