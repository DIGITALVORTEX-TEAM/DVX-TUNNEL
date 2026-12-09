package waterwall

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testConfig(t *testing.T, v Variant, role Role) *Config {
	t.Helper()
	sec, err := NewSecrets(v.Mode)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := LookupMode(v.Mode)
	ports := []Port{{Port: 443, Proto: "tcp"}, {Port: 2053, Target: 2083, Proto: "both"}}
	if m.SinglePort {
		ports = []Port{{Port: 443, Proto: "tcp"}}
	}
	c := &Config{
		Name: "t1", Mode: v.Mode, Role: role, Reverse: v.Reverse, Mux: v.Mux,
		IranIP: "192.0.2.10", KharejIP: "198.51.100.20", Ports: ports,
		TransportPort: 8443, Net: 7, Secrets: sec,
	}
	c.Normalize()
	return c
}

// checkGraph verifies names are unique and every reference names a node.
func checkGraph(t *testing.T, label string, nodes []Node) {
	t.Helper()
	names := map[string]bool{}
	for _, n := range nodes {
		if n.Name == "" || n.Type == "" {
			t.Fatalf("%s: node with empty name/type: %+v", label, n)
		}
		if names[n.Name] {
			t.Fatalf("%s: duplicate node name %q", label, n.Name)
		}
		names[n.Name] = true
	}
	referenced := map[string]bool{}
	for _, n := range nodes {
		refs := []string{n.Next}
		if st, ok := n.Settings.(obj); ok {
			for _, k := range []string{"pair", "destination", "upload", "download", "up", "down"} {
				if s, ok := st[k].(string); ok {
					refs = append(refs, s)
				}
			}
		}
		for _, r := range refs {
			if r == "" {
				continue
			}
			if !names[r] {
				t.Fatalf("%s: node %q references missing %q", label, n.Name, r)
			}
			referenced[r] = true
		}
	}
	// Every node must be reachable: a chain head (listener/TUN/raw/bridge
	// partner) or referenced by another node.
	heads := map[string]bool{"TcpListener": true, "UdpListener": true, "TunDevice": true, "RawSocket": true, "Bridge": true, "HalfDuplexServer": true}
	for _, n := range nodes {
		if !referenced[n.Name] && !heads[n.Type] {
			t.Fatalf("%s: node %q (%s) is unreachable", label, n.Name, n.Type)
		}
	}
}

func TestEveryVariantBuildsBothSides(t *testing.T) {
	vs := Variants()
	if len(vs) < 80 {
		t.Fatalf("expected the full catalog, got %d variants", len(vs))
	}
	for _, v := range vs {
		for _, role := range []Role{RoleIran, RoleKharej} {
			c := testConfig(t, v, role)
			files, err := Files(c, "/etc/dvx/waterwall/t1")
			if err != nil {
				t.Fatalf("%s/%s: %v", v.Key, role, err)
			}
			var nf NodeFile
			if err := json.Unmarshal(files["config.json"], &nf); err != nil {
				t.Fatalf("%s/%s: config.json: %v", v.Key, role, err)
			}
			var core map[string]any
			if err := json.Unmarshal(files["core.json"], &core); err != nil {
				t.Fatalf("%s/%s: core.json: %v", v.Key, role, err)
			}
			nodes, _ := BuildNodes(c, "/x")
			checkGraph(t, v.Key+"/"+string(role), nodes.Nodes)
		}
	}
}

func TestDirectTLSMuxMatchesDocumentedChain(t *testing.T) {
	c := testConfig(t, Variant{Mode: "tls", Mux: true}, RoleIran)
	c.Ports = []Port{{Port: 443, Proto: "tcp"}}
	nf, err := BuildNodes(c, "/d")
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, n := range nf.Nodes {
		types = append(types, n.Type)
	}
	got := strings.Join(types, ",")
	if got != "TlsClient,TcpConnector,MuxClient,TcpListener" {
		t.Fatalf("unexpected Iran chain: %s", got)
	}
	k := testConfig(t, Variant{Mode: "tls", Mux: true}, RoleKharej)
	k.Ports = c.Ports
	nf, _ = BuildNodes(k, "/d")
	for _, n := range nf.Nodes {
		if n.Type == "TcpListener" {
			st := n.Settings.(obj)
			if wl, _ := st["whitelist"].([]string); len(wl) != 1 || wl[0] != "192.0.2.10/32" {
				t.Fatalf("Kharej transport listener must whitelist Iran: %v", st["whitelist"])
			}
		}
	}
}

func TestReverseUsesBridgesAndSecret(t *testing.T) {
	for _, role := range []Role{RoleIran, RoleKharej} {
		c := testConfig(t, Variant{Mode: "reality", Reverse: true, Mux: true}, role)
		nf, err := BuildNodes(c, "/d")
		if err != nil {
			t.Fatal(err)
		}
		var bridges, reverse int
		for _, n := range nf.Nodes {
			switch n.Type {
			case "Bridge":
				bridges++
			case "ReverseClient", "ReverseServer":
				reverse++
				if n.Settings.(obj)["reverse-secret"] != c.Secrets.ReverseKey {
					t.Fatalf("%s reverse node without shared secret", role)
				}
			}
		}
		if bridges != 2*len(slots(c)) || reverse != len(slots(c)) {
			t.Fatalf("%s: bridges=%d reverse=%d slots=%d", role, bridges, reverse, len(slots(c)))
		}
	}
}

func TestValidation(t *testing.T) {
	base := func() *Config { return testConfig(t, Variant{Mode: "tcp"}, RoleIran) }
	cases := map[string]func(c *Config){
		"bad name":        func(c *Config) { c.Name = "Bad Name" },
		"same ips":        func(c *Config) { c.KharejIP = c.IranIP },
		"no ports":        func(c *Config) { c.Ports = nil },
		"dup port":        func(c *Config) { c.Ports = []Port{{Port: 1, Proto: "tcp"}, {Port: 1, Proto: "both"}} },
		"bad proto":       func(c *Config) { c.Ports[0].Proto = "sctp" },
		"short password":  func(c *Config) { c.Secrets.Password = "x" },
		"tcp-only udp":    func(c *Config) { c.Mode = "ping-bridge"; c.Net = 1; c.Ports = []Port{{Port: 1, Proto: "udp"}} },
		"single port":     func(c *Config) { c.Mode = "faketcp-bridge"; c.Net = 1 },
		"packet no net":   func(c *Config) { c.Mode = "wireguard"; c.Net = 0 },
		"transport range": func(c *Config) { c.TransportPort = 65534 },
	}
	for name, mut := range cases {
		c := base()
		mut(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: expected a validation error", name)
		}
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("base config invalid: %v", err)
	}
}

func TestBundleRoundTripFlipsRole(t *testing.T) {
	c := testConfig(t, Variant{Mode: "wireguard"}, RoleIran)
	b, err := c.EncodeBundle()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b, BundlePrefix) {
		t.Fatal("missing prefix")
	}
	got, err := DecodeBundle(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Role != RoleKharej || got.Secrets.WGKharejPriv != c.Secrets.WGKharejPriv || got.Net != c.Net {
		t.Fatalf("bundle did not round-trip: %+v", got)
	}
	if _, err := DecodeBundle(b[:len(b)-4] + "AAAA"); err == nil {
		t.Fatal("tampered bundle accepted")
	}
}

func TestStorePermsConflictsAndFreeNet(t *testing.T) {
	Dir = t.TempDir()
	st, err := LoadStore()
	if err != nil {
		t.Fatal(err)
	}
	a := testConfig(t, Variant{Mode: "tls"}, RoleIran)
	if err := st.Put(*a); err != nil {
		t.Fatal(err)
	}
	if err := WriteConfigFiles(a); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{StatePath(), filepath.Join(TunnelDir("t1"), "server.key"), filepath.Join(TunnelDir("t1"), "config.json")} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
			t.Fatalf("%s is %v, want 0600", p, fi.Mode().Perm())
		}
	}
	b := testConfig(t, Variant{Mode: "kcp"}, RoleIran)
	b.Name = "t2"
	if err := st.Conflicts(b); err == nil {
		t.Fatal("expected a user-port conflict on 443")
	}
	if n := st.FreeNet("t2"); n != 1 && n != 8 {
		// a uses Net 7, so 1 is free
		t.Fatalf("FreeNet = %d", n)
	}
}

func TestBenchCandidatesAndNodesMerge(t *testing.T) {
	cands := BenchCandidates(24000)
	if cands[len(cands)-1].Mode != "wireguard" {
		t.Fatal("wireguard must be last")
	}
	sec, err := benchSecrets()
	if err != nil {
		t.Fatal(err)
	}
	l := &benchLink{Host: "198.51.100.20", IranIP: "192.0.2.10", Base: 24000, Secrets: sec, Candidates: cands}
	ports := make([]int, len(cands))
	for i := range ports {
		ports[i] = 30000 + i
	}
	for _, role := range []Role{RoleIran, RoleKharej} {
		nf, err := benchNodes(l, cands, role, "/b", ports, 7711)
		if err != nil {
			t.Fatal(err)
		}
		checkGraph(t, "bench/"+string(role), nf.Nodes)
		for _, n := range nf.Nodes {
			if n.Type == "RawSocket" {
				t.Fatal("benchmark must not use raw sockets")
			}
			if role == RoleIran && (n.Type == "TcpListener" || n.Type == "UdpListener") {
				if n.Settings.(obj)["address"] != "127.0.0.1" {
					t.Fatalf("Iran bench listener %s not on loopback", n.Name)
				}
			}
		}
	}
	// Transport ports never collide with the WireGuard inner forward port.
	used := map[int]bool{}
	for _, c := range cands[:len(cands)-1] {
		for p := c.TPort; p < c.TPort+benchStride; p++ {
			used[p] = true
		}
	}
	if used[cands[len(cands)-1].TPort+innerOffset] {
		t.Fatal("wireguard inner port overlaps a transport port")
	}
}

func TestPickBest(t *testing.T) {
	rows := []BenchRow{
		{Key: "fast", State: "done", RTTMs: 80, DownMbps: 200, UpMbps: 100},
		{Key: "lowping", State: "done", RTTMs: 40, DownMbps: 80, UpMbps: 40},
		{Key: "tooslow", State: "done", RTTMs: 30, DownMbps: 5, UpMbps: 5},
		{Key: "broken", State: "failed"},
	}
	for i := range rows {
		rows[i].GameScore = gameScore(rows[i])
	}
	g, s, b := pickBest(rows)
	if g != "tooslow" || s != "fast" || b != "lowping" {
		t.Fatalf("got game=%s speed=%s best=%s", g, s, b)
	}
}

func TestInstallVerifiesAndExtracts(t *testing.T) {
	BinDir = t.TempDir()
	var buf strings.Builder
	zw := zip.NewWriter(&nopWriter{&buf})
	w, _ := zw.Create("Waterwall")
	w.Write([]byte("#!/bin/sh\necho ok\n"))
	zw.Close()
	payload := []byte(buf.String())
	sum := sha256.Sum256(payload)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(payload) }))
	defer srv.Close()
	old, oldCheck := pinnedRelease, checkCoreStarts
	defer func() { pinnedRelease, checkCoreStarts = old, oldCheck }()
	checkCoreStarts = func(context.Context) error { return nil }
	pinnedRelease = Release{Version: "vT", BaseURL: srv.URL, Assets: map[string]asset{
		"amd64": {File: "a.zip", SHA256: hex.EncodeToString(sum[:])}, "amd64-old": {File: "a.zip", SHA256: hex.EncodeToString(sum[:])},
		"arm64": {File: "a.zip", SHA256: hex.EncodeToString(sum[:])},
	}}
	if err := Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if v, ok := Installed(); !ok || v != "vT" {
		t.Fatalf("installed = %q %v", v, ok)
	}
	// A wrong digest is refused and leaves the installed core in place.
	pinnedRelease.Version = "vU"
	for k, a := range pinnedRelease.Assets {
		a.SHA256 = strings.Repeat("0", 64)
		pinnedRelease.Assets[k] = a
	}
	if err := Install(context.Background()); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("expected checksum refusal, got %v", err)
	}
	if v, _ := Installed(); v != "vT" {
		t.Fatalf("core changed after refused install: %s", v)
	}
}

type nopWriter struct{ b *strings.Builder }

func (n *nopWriter) Write(p []byte) (int, error) { return n.b.Write(p) }

func TestVariantKeyRoundTrip(t *testing.T) {
	for _, v := range Variants() {
		m, r, x, ok := ParseVariantKey(v.Key)
		if !ok || m != v.Mode || r != v.Reverse || x != v.Mux {
			t.Fatalf("round trip failed for %s", v.Key)
		}
	}
	if _, _, _, ok := ParseVariantKey("nope/direct/mux"); ok {
		t.Fatal("unknown mode accepted")
	}
}

func TestUnitTemplateMatchesShippedUnit(t *testing.T) {
	b, err := os.ReadFile("../../systemd/dvx-waterwall@.service")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(string(b), "\r\n", "\n") != UnitTemplate {
		t.Fatal("UnitTemplate differs from systemd/dvx-waterwall@.service")
	}
}

func TestEnsureUnitWritesOnceAndReloads(t *testing.T) {
	UnitDir = t.TempDir()
	defer func() { UnitDir = "/etc/systemd/system" }()
	var calls []string
	old := Run
	Run = func(ctx context.Context, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return "", nil
	}
	defer func() { Run = old }()
	for i := 0; i < 2; i++ {
		if err := Up(context.Background(), "g1"); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"systemctl daemon-reload", "systemctl enable --now dvx-waterwall@g1.service", "systemctl enable --now dvx-waterwall@g1.service"}
	if strings.Join(calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %q", calls)
	}
}
