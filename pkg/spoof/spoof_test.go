package spoof

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func sampleLocal(t *testing.T) Config {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	peer, _ := GenerateKeypair()
	c := Config{
		Name: "t1", Role: RoleLocal,
		PeerIP: "203.0.113.9", SelfIP: "198.51.100.4",
		ServerPort: 4000, ClientPort: 4001, LocalPort: DefaultLocalPort,
		SpoofIPs: []string{"192.0.2.10", "192.0.2.11"}, SpoofPort: 443,
		SendTransport: TransportTCP, RecvTransport: TransportICMP,
		WG: WG{
			PrivateKey: kp.PrivateKey, PublicKey: kp.PublicKey, PeerPublicKey: peer.PublicKey,
			Address: "10.77.0.2/30", AllowedIPs: "0.0.0.0/0", MTU: DefaultWGMTU,
		},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("sample should validate: %v", err)
	}
	return c
}

func TestGenerateKeypair(t *testing.T) {
	a, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := GenerateKeypair()
	if a.PrivateKey == b.PrivateKey {
		t.Fatal("two keypairs should differ")
	}
	for _, k := range []string{a.PrivateKey, a.PublicKey} {
		raw, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(raw) != 32 {
			t.Fatalf("key %q is not 32 base64 bytes", k)
		}
	}
}

func TestValidateRejects(t *testing.T) {
	good := sampleLocal(t)
	cases := map[string]func(*Config){
		"bad name":        func(c *Config) { c.Name = "Bad Name!" },
		"bad role":        func(c *Config) { c.Role = "sideways" },
		"bad peer ip":     func(c *Config) { c.PeerIP = "not-an-ip" },
		"no spoof ips":    func(c *Config) { c.SpoofIPs = nil },
		"dup spoof ip":    func(c *Config) { c.SpoofIPs = []string{"192.0.2.1", "192.0.2.1"} },
		"bad transport":   func(c *Config) { c.SendTransport = "smoke" },
		"port range":      func(c *Config) { c.ServerPort = 70000 },
		"missing wg addr": func(c *Config) { c.WG.Address = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := good
			c.SpoofIPs = append([]string(nil), good.SpoofIPs...)
			mutate(&c)
			if err := c.Validate(); err == nil {
				t.Fatalf("expected %s to be rejected", name)
			}
		})
	}
}

func TestCoreConfigKeys(t *testing.T) {
	c := sampleLocal(t)
	raw, err := c.CoreConfig()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m["mode"] != "local" || m["listen"] != "127.0.0.1:51821" || m["remote"] != "203.0.113.9" {
		t.Fatalf("local core config wrong: %v", m)
	}
	if m["remote_port"].(float64) != 4000 || m["recv_port"].(float64) != 4001 {
		t.Fatalf("local ports wrong: %v", m)
	}

	c.Role = RoleRemote
	c.ForwardPort = DefaultForwardPort
	raw, _ = c.CoreConfig()
	_ = json.Unmarshal(raw, &m)
	if m["mode"] != "remote" || m["forward"] != "127.0.0.1:51820" || m["client_ip"] != "203.0.113.9" {
		t.Fatalf("remote core config wrong: %v", m)
	}
	if m["listen_port"].(float64) != 4000 {
		t.Fatalf("remote listen_port wrong: %v", m)
	}
}

func TestBundleRoundTrip(t *testing.T) {
	local := sampleLocal(t)
	local.PeerSpoofIPs = []string{"192.0.2.200"} // pool the peer should forge
	bundle, err := local.EncodeBundle()
	if err != nil {
		t.Fatal(err)
	}
	if !ValidBundle(bundle) {
		t.Fatal("encoded bundle should be valid")
	}
	peer, err := DecodeBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if peer.Role != RoleRemote {
		t.Fatalf("pasting side should be remote, got %s", peer.Role)
	}
	if peer.PeerIP != local.SelfIP {
		t.Fatalf("peer's peer IP should be our self IP %q, got %q", local.SelfIP, peer.PeerIP)
	}
	// Transports mirror across the link.
	if peer.SendTransport != local.RecvTransport || peer.RecvTransport != local.SendTransport {
		t.Fatalf("transports not mirrored: %+v", peer)
	}
	// The peer forges the pool we picked for it.
	if len(peer.SpoofIPs) != 1 || peer.SpoofIPs[0] != "192.0.2.200" {
		t.Fatalf("peer pool wrong: %v", peer.SpoofIPs)
	}
	if peer.WG.PeerPublicKey != local.WG.PublicKey {
		t.Fatal("peer should trust our public key")
	}
	if peer.ForwardPort != DefaultForwardPort {
		t.Fatalf("remote paste should default forward port, got %d", peer.ForwardPort)
	}
}

func TestBundleCorruption(t *testing.T) {
	bundle, _ := sampleLocal(t).EncodeBundle()
	b := []byte(bundle)
	b[len(b)-3] ^= 0x1 // flip a payload bit
	if _, err := DecodeBundle(string(b)); err == nil {
		t.Fatal("corrupted bundle should fail the checksum")
	}
	if _, err := DecodeBundle("spf1_not-base64!!"); err == nil {
		t.Fatal("garbage should not decode")
	}
	if _, err := DecodeBundle("hsh1_abc"); err == nil {
		t.Fatal("wrong prefix should fail")
	}
}

func TestExpandCandidates(t *testing.T) {
	ips, err := ExpandCandidates([]string{"192.0.2.0/30", "192.0.2.10-192.0.2.12", "192.0.2.10"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	// /30 = .0..3 (4), range .10..12 (3), single .10 dup → 7 unique.
	if len(ips) != 7 {
		t.Fatalf("want 7 unique candidates, got %d: %v", len(ips), ips)
	}
	if _, err := ExpandCandidates([]string{"10.0.0.0/8"}, 0); err == nil {
		t.Fatal("a /8 should be rejected as too large")
	}
	capped, _ := ExpandCandidates([]string{"192.0.2.0/24"}, 10)
	if len(capped) != 10 {
		t.Fatalf("cap not honored: got %d", len(capped))
	}
}

// fakeProber returns canned per-IP results keyed by direction+transport.
type fakeProber struct {
	byKey map[string][]IPResult
	errAt map[string]bool
}

func (f fakeProber) Probe(_ context.Context, spec ProbeSpec) (ProbeResult, error) {
	key := string(spec.Direction) + "/" + string(spec.Transport)
	res := ProbeResult{Direction: spec.Direction, Transport: spec.Transport, Supported: testerSupports(spec.Transport)}
	if f.errAt[key] {
		res.Err = "path drops spoofed packets"
		return res, nil
	}
	res.Results = f.byKey[key]
	return res, nil
}

func TestFindRanksAndSelects(t *testing.T) {
	fp := fakeProber{byKey: map[string][]IPResult{
		"send/tcp": {
			{IP: "192.0.2.1", OK: true, LossPct: 0, RTTms: 40, ThroughputMbps: 100},
			{IP: "192.0.2.2", OK: true, LossPct: 2, RTTms: 20, ThroughputMbps: 300},
			{IP: "192.0.2.3", OK: true, LossPct: 60, RTTms: 10, ThroughputMbps: 500}, // too lossy
		},
		"send/icmp": {{IP: "192.0.2.9", OK: true, LossPct: 0, RTTms: 90, ThroughputMbps: 50}},
		"recv/tcp":  {{IP: "198.51.100.5", OK: true, LossPct: 1, RTTms: 15, ThroughputMbps: 220}},
		"recv/icmp": {{IP: "198.51.100.6", OK: true, LossPct: 0, RTTms: 30, ThroughputMbps: 80}},
	}}
	rep, err := Find(context.Background(), fp, FinderOptions{
		PeerIP: "203.0.113.9", Candidates: []string{"192.0.2.0/24"}, MaxLossPct: 10, TopN: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK {
		t.Fatalf("finder should succeed: %+v", rep)
	}
	// send: TCP wins (2 survivors beats ICMP's 1); top survivor is the 300Mbps one.
	if rep.SendTransport != TransportTCP {
		t.Fatalf("send transport should be tcp, got %s", rep.SendTransport)
	}
	if len(rep.SpoofIPs) != 1 || rep.SpoofIPs[0] != "192.0.2.2" {
		t.Fatalf("send pool should be the fastest survivor, got %v", rep.SpoofIPs)
	}
	if rep.RecvTransport != TransportTCP || len(rep.PeerSpoofIPs) != 1 {
		t.Fatalf("recv side wrong: %s %v", rep.RecvTransport, rep.PeerSpoofIPs)
	}
}

func TestFindNoSurvivors(t *testing.T) {
	fp := fakeProber{errAt: map[string]bool{
		"send/tcp": true, "send/icmp": true, "recv/tcp": true, "recv/icmp": true,
	}}
	rep, _ := Find(context.Background(), fp, FinderOptions{PeerIP: "203.0.113.9", Candidates: []string{"192.0.2.1"}, MaxLossPct: 5})
	if rep.OK || rep.Reason == "" {
		t.Fatal("finder should report no-go with a reason")
	}
}

func TestReachabilityGate(t *testing.T) {
	// send works over TCP; recv has nothing → overall no-go.
	fp := fakeProber{
		byKey: map[string][]IPResult{"send/tcp": {{IP: "192.0.2.1", OK: true}}},
		errAt: map[string]bool{"recv/tcp": true, "recv/icmp": true},
	}
	rep, err := Reachability(context.Background(), fp, "203.0.113.9", 4000)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK {
		t.Fatal("recv direction has no transport; should be no-go")
	}
	if rep.Reason == "" {
		t.Fatal("a no-go should explain why")
	}
	// UDP/ICMPv6 are correctly marked unsupported by the tester.
	for _, ds := range rep.Directions {
		for _, ts := range ds.Transports {
			if ts.Transport == TransportUDP && ts.Supported {
				t.Fatal("UDP should be unsupported by the tester")
			}
		}
	}
}

func TestInstallVerifiesAndRollsBack(t *testing.T) {
	payload := []byte("#!/bin/sh\necho spoof-core\n")
	sum := sha256.Sum256(payload)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	bin := t.TempDir()
	oldBin, oldRel := BinDir, pinnedRelease
	BinDir = bin
	pinnedRelease = Release{
		Version: "v-test",
		BaseURL: srv.URL,
		Assets: map[string]asset{
			"amd64": {File: "spoof", SHA256: hex.EncodeToString(sum[:])},
			"arm64": {File: "spoof", SHA256: hex.EncodeToString(sum[:])},
		},
	}
	t.Cleanup(func() { BinDir, pinnedRelease = oldBin, oldRel })

	if err := Install(context.Background()); err != nil {
		t.Fatalf("install should succeed: %v", err)
	}
	if v, ok := Installed(); !ok || v != "v-test" {
		t.Fatalf("installed version wrong: %q %v", v, ok)
	}
	got, _ := os.ReadFile(CorePath())
	if string(got) != string(payload) {
		t.Fatal("installed bytes differ from payload")
	}

	// A bad checksum must fail closed and not replace the good binary.
	pinnedRelease.Version = "v-bad"
	for k, a := range pinnedRelease.Assets {
		a.SHA256 = hex.EncodeToString(make([]byte, 32))
		pinnedRelease.Assets[k] = a
	}
	if err := Install(context.Background()); err == nil {
		t.Fatal("install should reject a checksum mismatch")
	}
	// The previous good binary is still in place.
	if got, _ := os.ReadFile(CorePath()); string(got) != string(payload) {
		t.Fatal("a failed install must not corrupt the installed binary")
	}

	// Simulate a bad upgrade then roll back to the kept .prev.
	_ = os.WriteFile(corePrevPath(), payload, 0o755)
	_ = os.WriteFile(CorePath(), []byte("broken"), 0o755)
	if err := Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if got, _ := os.ReadFile(CorePath()); string(got) != string(payload) {
		t.Fatal("rollback should restore the previous binary")
	}
	_ = filepath.Clean(bin)
}
