package waterwall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"dvx/pkg/speedtest"
)

// The benchmark runs every candidate mode at once between the two servers:
// Kharej starts each mode's server chain in one WaterWall process, all ending
// at DVX's echo/speed responder; Iran starts the matching client chains on
// loopback ports and measures echo RTT, jitter, loss and 4-stream throughput
// through each one in turn. Raw-socket modes are excluded: they capture every
// TCP/ICMP packet between the two servers and would break the other candidates.

// BenchPrefix tags a benchmark link printed by Kharej and pasted into Iran.
const BenchPrefix = "wwb1_"

const (
	benchTTL        = 15 * time.Minute
	benchStride     = 4 // transport ports reserved per candidate
	benchEchoes     = 25
	benchEchoWarmup = 5
	benchWarmup     = 500 * time.Millisecond
	benchDuration   = 2500 * time.Millisecond
	benchStreams    = 4
)

// Candidate is one benchmarked variant.
type Candidate struct {
	Key   string `json:"key"`
	Mode  string `json:"mode"`
	Mux   bool   `json:"mux"`
	TPort int    `json:"tport"`
	Quick bool   `json:"quick"`
}

// BenchCandidates lists every benchmarked variant, WireGuard last so its inner
// forward port lies above every other candidate's transport ports.
func BenchCandidates(base int) []Candidate {
	var out []Candidate
	add := func(mode string, mux, quick bool) {
		out = append(out, Candidate{Key: VariantKey(mode, false, mux), Mode: mode, Mux: mux, Quick: quick})
	}
	for _, m := range modes {
		if !m.Bench || m.carrier == "wireguard" {
			continue
		}
		switch m.Family {
		case FamilyStream:
			add(m.ID, false, true)
			if m.Mux {
				add(m.ID, true, false)
			}
		case FamilySpecial:
			add(m.ID, m.MuxDefault, false)
		case FamilyGame:
			add(m.ID, false, true)
		}
	}
	add("wireguard", false, true)
	for i := range out {
		out[i].TPort = base + i*benchStride
	}
	return out
}

// benchSpan is the port range the Kharej side must allow inbound.
func benchSpan(base int, n int) (lo, hi int) { return base, base + n*benchStride + innerOffset + 1 }

type benchLink struct {
	Compact    bool        `json:"compact,omitempty"`
	V          int         `json:"v"`
	Host       string      `json:"host"`    // Kharej public IP
	IranIP     string      `json:"iran_ip"` // Iran public IP (whitelisted on Kharej)
	Base       int         `json:"base"`
	Secrets    Secrets     `json:"secrets"`
	Candidates []Candidate `json:"candidates"`
	Expires    int64       `json:"expires"`
}

func benchSecrets() (Secrets, error) {
	s, err := NewSecrets("tls")
	if err != nil {
		return s, err
	}
	if s.WGIranPriv, s.WGIranPub, err = wgKeypair(); err != nil {
		return s, err
	}
	if s.WGKharejPriv, s.WGKharejPub, err = wgKeypair(); err != nil {
		return s, err
	}
	return s, nil
}

// candidateConfig is the single-port tunnel a candidate runs during the test.
func candidateConfig(l *benchLink, c Candidate, role Role, userPort, target int) *Config {
	return &Config{
		Name: "bench", Mode: c.Mode, Role: role, Mux: c.Mux, MuxConns: 2,
		IranIP: l.IranIP, KharejIP: l.Host,
		Ports:         []Port{{Port: userPort, Target: target, Proto: "tcp"}},
		TransportPort: c.TPort, Net: 250, VisitorSNI: DefaultVisitorSNI, Secrets: l.Secrets,
	}
}

// benchNodes builds the merged node file of one side.
func benchNodes(l *benchLink, cands []Candidate, role Role, dir string, userPorts []int, target int) (NodeFile, error) {
	nf := NodeFile{Name: "dvx-bench-" + string(role)}
	for i, c := range cands {
		cfg := candidateConfig(l, c, role, userPorts[i], target)
		if err := cfg.Validate(); err != nil {
			return nf, fmt.Errorf("%s: %w", c.Key, err)
		}
		b := &builder{c: cfg, m: cfg.ModeInfo(), dir: dir, entryAddr: "0.0.0.0"}
		if role == RoleIran {
			b.entryAddr = "127.0.0.1"
		}
		if err := b.build(); err != nil {
			return nf, err
		}
		nf.Nodes = append(nf.Nodes, renameNodes(b.nodes, fmt.Sprintf("c%d_", i))...)
	}
	return nf, nil
}

// renameNodes prefixes every node name and every setting that refers to a
// node, so several candidates can share one configuration file.
func renameNodes(nodes []Node, prefix string) []Node {
	refs := []string{"pair", "destination", "upload", "download", "up", "down"}
	out := make([]Node, len(nodes))
	for i, n := range nodes {
		n.Name = prefix + n.Name
		if n.Next != "" {
			n.Next = prefix + n.Next
		}
		if st, ok := n.Settings.(obj); ok {
			cp := obj{}
			for k, v := range st {
				cp[k] = v
			}
			for _, k := range refs {
				if s, ok := cp[k].(string); ok {
					cp[k] = prefix + s
				}
			}
			n.Settings = cp
		}
		out[i] = n
	}
	return out
}

func writeBenchDir(dir string, nf NodeFile, sec Secrets) error {
	_ = os.RemoveAll(dir)
	cfg, err := json.MarshalIndent(nf, "", "  ")
	if err != nil {
		return err
	}
	core, err := CoreFile(&Config{Mode: "tls", Workers: 2})
	if err != nil {
		return err
	}
	return writeDir(dir, map[string][]byte{
		"core.json": core, "config.json": cfg,
		"ca.pem": []byte(sec.CAPEM), "server.pem": []byte(sec.CertPEM), "server.key": []byte(sec.KeyPEM),
	})
}

// startBenchUnit runs the core in a transient unit scoped like the tunnel
// units: TUN/bind capabilities only, no raw sockets, auto-stops after the TTL.
var startBenchUnit = func(ctx context.Context, dir string) error {
	stopBenchUnit(ctx)
	_, err := Run(ctx, "systemd-run", "--unit="+BenchUnit, "--collect", "--quiet",
		"-p", "WorkingDirectory="+dir,
		"-p", fmt.Sprintf("RuntimeMaxSec=%d", int(benchTTL.Seconds())),
		"-p", "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE",
		"-p", "NoNewPrivileges=yes", "-p", "PrivateTmp=yes", "-p", "ProtectHome=yes",
		"-p", "LimitNOFILE=1048576",
		CorePath(), "--config:core.json")
	if err != nil {
		return fmt.Errorf("start benchmark core: %w", err)
	}
	return nil
}

var stopBenchUnit = func(ctx context.Context) {
	_, _ = Run(ctx, "systemctl", "stop", BenchUnit)
	_, _ = Run(ctx, "systemctl", "reset-failed", BenchUnit)
}

// ---- Kharej side: responder -----------------------------------------------------

// BenchServerView is what the panel shows on Kharej.
type BenchServerView struct {
	Active     bool   `json:"active"`
	Link       string `json:"link,omitempty"`
	Host       string `json:"host,omitempty"`
	IranIP     string `json:"iran_ip,omitempty"`
	PortsLo    int    `json:"ports_lo,omitempty"`
	PortsHi    int    `json:"ports_hi,omitempty"`
	Candidates int    `json:"candidates,omitempty"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
}

type benchServer struct {
	view    BenchServerView
	stopTCP func()
	timer   *time.Timer
}

var (
	benchMu  sync.Mutex
	benchSrv *benchServer
	benchJob *BenchJob
)

// StartBenchServer starts the Kharej side and returns the link for Iran.
func StartBenchServer(ctx context.Context, host, iranIP string, base int) (BenchServerView, error) {
	if !validIPv4(host) || !validIPv4(iranIP) || host == iranIP {
		return BenchServerView{}, errors.New("enter this server's public IPv4 and the Iran server's public IPv4")
	}
	if _, ok := Installed(); !ok {
		return BenchServerView{}, errors.New("install the WaterWall core first")
	}
	benchMu.Lock()
	defer benchMu.Unlock()
	stopBenchServerLocked(ctx) // frees the previous run's ports before checking
	sec, err := benchSecrets()
	if err != nil {
		return BenchServerView{}, err
	}
	speedAddr, stopTCP, err := speedtest.StartServer("127.0.0.1:0")
	if err != nil {
		return BenchServerView{}, err
	}
	_, sp, _ := net.SplitHostPort(speedAddr)
	var speedPort int
	fmt.Sscanf(sp, "%d", &speedPort)
	dir := BenchDir()
	l, cands, nf, err := pickBenchPorts(host, iranIP, base, sec, dir, speedPort)
	if err != nil {
		stopTCP()
		return BenchServerView{}, err
	}
	lo, hi := benchSpan(l.Base, len(cands))
	err = writeBenchDir(dir, nf, sec)
	if err == nil {
		err = startBenchUnit(ctx, dir)
	}
	if err == nil {
		if c, ok := firstTCPCandidate(cands); ok {
			if err = benchCoreReady(ctx, c.TPort); err != nil {
				stopBenchUnit(ctx)
			}
		}
	}
	if err != nil {
		stopTCP()
		return BenchServerView{}, err
	}
	link, err := encodeFramed(BenchPrefix, l)
	if err != nil {
		stopTCP()
		stopBenchUnit(ctx)
		return BenchServerView{}, err
	}
	srv := &benchServer{stopTCP: stopTCP, view: BenchServerView{
		Active: true, Link: link, Host: host, IranIP: iranIP, PortsLo: lo, PortsHi: hi,
		Candidates: len(cands), ExpiresAt: l.Expires,
	}}
	srv.timer = time.AfterFunc(benchTTL, func() {
		benchMu.Lock()
		defer benchMu.Unlock()
		if benchSrv == srv {
			stopBenchServerLocked(context.Background())
		}
	})
	benchSrv = srv
	return srv.view, nil
}

// BenchServerStatus reports the Kharej responder.
func BenchServerStatus() BenchServerView {
	benchMu.Lock()
	defer benchMu.Unlock()
	if benchSrv == nil {
		return BenchServerView{}
	}
	return benchSrv.view
}

// StopBenchServer stops the Kharej responder.
func StopBenchServer(ctx context.Context) {
	benchMu.Lock()
	defer benchMu.Unlock()
	stopBenchServerLocked(ctx)
}

func stopBenchServerLocked(ctx context.Context) {
	if benchSrv == nil {
		return
	}
	if benchSrv.timer != nil {
		benchSrv.timer.Stop()
	}
	benchSrv.stopTCP()
	benchSrv = nil
	stopBenchUnit(ctx)
	_ = os.RemoveAll(BenchDir())
}

// ---- Iran side: measurement ------------------------------------------------------

// BenchRow is one candidate's measurement.
type BenchRow struct {
	Key       string  `json:"key"`
	Mode      string  `json:"mode"`
	Name      string  `json:"name"`
	Mux       bool    `json:"mux"`
	State     string  `json:"state"` // pending | running | done | failed
	RTTMs     float64 `json:"rtt_ms"`
	MinMs     float64 `json:"min_ms"`
	JitterMs  float64 `json:"jitter_ms"`
	LossPct   float64 `json:"loss_pct"`
	DownMbps  float64 `json:"down_mbps"`
	UpMbps    float64 `json:"up_mbps"`
	GameScore float64 `json:"game_score"`
	Error     string  `json:"error,omitempty"`
}

// BenchView is a snapshot of a running or finished Iran-side benchmark.
type BenchView struct {
	Status    string     `json:"status"` // running | done | failed | stopped
	Error     string     `json:"error,omitempty"`
	Rows      []BenchRow `json:"rows"`
	Current   int        `json:"current"`
	BestGame  string     `json:"best_game,omitempty"`
	BestSpeed string     `json:"best_speed,omitempty"`
	Best      string     `json:"best,omitempty"` // lowest-latency mode that keeps >=30% of the top speed
	StartedAt int64      `json:"started_at"`
}

// BenchJob is the mutable job behind a BenchView.
type BenchJob struct {
	mu sync.Mutex
	BenchView
	cancel context.CancelFunc
}

func (j *BenchJob) snapshot() BenchView {
	j.mu.Lock()
	defer j.mu.Unlock()
	v := j.BenchView
	v.Rows = append([]BenchRow(nil), j.Rows...)
	return v
}

// measure is the per-candidate measurement; a variable so tests can stub it.
var measure = func(ctx context.Context, addr string, compact bool) (BenchRow, error) {
	var r BenchRow
	rtts, err := echoRTTs(ctx, addr, benchEchoes+benchEchoWarmup)
	if err != nil {
		return r, fmt.Errorf("no echo came back through the tunnel: %w", err)
	}
	if len(rtts) == 0 {
		return r, errors.New("no echo came back through the tunnel")
	}
	samples := rtts
	if len(samples) > benchEchoWarmup {
		samples = samples[benchEchoWarmup:]
	}
	r.LossPct = math.Max(0, float64(benchEchoes+benchEchoWarmup-len(rtts))/float64(benchEchoes+benchEchoWarmup)*100)
	r.RTTMs, r.MinMs, r.JitterMs = rttStats(samples)
	return measureBoth(ctx, r, func(dir byte) (float64, error) {
		if compact {
			return speedtest.MeasureCompactDirection(ctx, addr, dir, benchStreams, benchWarmup, benchDuration)
		}
		return speedtest.MeasureDirectionNLive(ctx, addr, dir, benchStreams, benchWarmup, benchDuration, nil)
	})
}

func measureBoth(ctx context.Context, r BenchRow, run func(byte) (float64, error)) (BenchRow, error) {
	var up, down error
	r.UpMbps, up = run('U')
	if up != nil {
		up = fmt.Errorf("upload: %w", up)
	}
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	r.DownMbps, down = run('D')
	if down != nil {
		down = fmt.Errorf("download: %w", down)
	}
	return r, errors.Join(up, down)
}

func rttStats(s []float64) (avg, minV, jitter float64) {
	minV = s[0]
	for i, v := range s {
		avg += v
		minV = math.Min(minV, v)
		if i > 0 {
			jitter += math.Abs(v - s[i-1])
		}
	}
	avg /= float64(len(s))
	if len(s) > 1 {
		jitter /= float64(len(s) - 1)
	}
	return
}

// gameScore ranks latency for real-time play: average RTT, jitter weighted
// double (it causes rubber-banding), and every lost echo as a 20 ms penalty.
func gameScore(r BenchRow) float64 { return r.RTTMs + 2*r.JitterMs + 20*r.LossPct }

// StartBench decodes a link and benchmarks its candidates in the background.
func StartBench(link string, quick bool) error {
	var l benchLink
	if err := decodeFramed(BenchPrefix, link, &l); err != nil {
		return err
	}
	if time.Now().Unix() > l.Expires {
		return errors.New("this benchmark link has expired; start a new one on the Kharej server")
	}
	if _, ok := Installed(); !ok {
		return errors.New("install the WaterWall core first")
	}
	var cands []Candidate
	for _, c := range l.Candidates {
		if _, ok := LookupMode(c.Mode); ok && (!quick || c.Quick) {
			cands = append(cands, c)
		}
	}
	if len(cands) == 0 {
		return errors.New("the link has no candidates this DVX version knows")
	}
	benchMu.Lock()
	defer benchMu.Unlock()
	if benchJob != nil && benchJob.snapshot().Status == "running" {
		return errors.New("a WaterWall benchmark is already running")
	}
	ctx, cancel := context.WithTimeout(context.Background(), benchTTL)
	job := &BenchJob{BenchView: BenchView{Status: "running", StartedAt: time.Now().Unix()}, cancel: cancel}
	for _, c := range cands {
		m, _ := LookupMode(c.Mode)
		job.Rows = append(job.Rows, BenchRow{Key: c.Key, Mode: c.Mode, Name: variantLabel(m, false, c.Mux), Mux: c.Mux, State: "pending"})
	}
	benchJob = job
	go runBench(ctx, job, &l, cands)
	return nil
}

func freeLoopbackPorts(n int) ([]int, error) {
	var ls []net.Listener
	defer func() {
		for _, l := range ls {
			l.Close()
		}
	}()
	out := make([]int, 0, n)
	for i := 0; i < n; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		ls = append(ls, l)
		out = append(out, l.Addr().(*net.TCPAddr).Port)
	}
	return out, nil
}

func waitListening(ctx context.Context, addr string, d time.Duration) error {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
		if err == nil {
			c.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
	return errors.New("the WaterWall core did not open its test ports (see journalctl -u " + BenchUnit + ")")
}

func runBench(ctx context.Context, job *BenchJob, l *benchLink, cands []Candidate) {
	defer job.cancel()
	fail := func(err error) {
		job.mu.Lock()
		job.Status, job.Error = "failed", err.Error()
		job.mu.Unlock()
	}
	if err := benchPreflight(ctx, l); err != nil {
		fail(err)
		return
	}
	ports, err := freeLoopbackPorts(len(cands))
	if err != nil {
		fail(err)
		return
	}
	dir := BenchDir()
	nf, err := benchNodes(l, cands, RoleIran, dir, ports, 0)
	if err == nil {
		err = writeBenchDir(dir, nf, l.Secrets)
	}
	if err == nil {
		err = startBenchUnit(ctx, dir)
	}
	if err != nil {
		fail(err)
		return
	}
	defer func() {
		stopBenchUnit(context.Background())
		_ = os.RemoveAll(dir)
	}()
	if err := waitListening(ctx, fmt.Sprintf("127.0.0.1:%d", ports[0]), 20*time.Second); err != nil {
		fail(err)
		return
	}
	time.Sleep(2 * time.Second) // let reverse pools, Mux parents and WireGuard handshakes settle
	for i := range cands {
		if ctx.Err() != nil {
			break
		}
		job.mu.Lock()
		job.Current = i
		job.Rows[i].State = "running"
		job.mu.Unlock()
		r, err := measure(ctx, fmt.Sprintf("127.0.0.1:%d", ports[i]), l.Compact)
		job.mu.Lock()
		row := &job.Rows[i]
		row.RTTMs, row.MinMs, row.JitterMs, row.LossPct = r.RTTMs, r.MinMs, r.JitterMs, r.LossPct
		row.DownMbps, row.UpMbps = r.DownMbps, r.UpMbps
		if err != nil {
			row.State, row.Error = "failed", err.Error()
		} else {
			row.State = "done"
			row.GameScore = gameScore(*row)
		}
		job.mu.Unlock()
	}
	job.mu.Lock()
	defer job.mu.Unlock()
	if ctx.Err() != nil && job.Status == "running" {
		job.Status = "stopped"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			job.Error = "benchmark timed out"
		}
	} else if job.Status == "running" {
		job.Status = "done"
	}
	job.BestGame, job.BestSpeed, job.Best = pickBest(job.Rows)
	if job.Status == "done" && job.BestSpeed == "" {
		job.Error = allFailedNote(context.Background())
	}
}

// pickBest returns the lowest game score, the highest throughput, and the
// recommendation: lowest game score among rows with ≥30% of the top speed.
func pickBest(rows []BenchRow) (game, speed, best string) {
	var ok []BenchRow
	for _, r := range rows {
		if r.State == "done" {
			ok = append(ok, r)
		}
	}
	if len(ok) == 0 {
		return "", "", ""
	}
	tput := func(r BenchRow) float64 { return (r.DownMbps + r.UpMbps) / 2 }
	sort.SliceStable(ok, func(i, j int) bool { return tput(ok[i]) > tput(ok[j]) })
	speed = ok[0].Key
	top := tput(ok[0])
	sort.SliceStable(ok, func(i, j int) bool {
		if ok[i].GameScore != ok[j].GameScore {
			return ok[i].GameScore < ok[j].GameScore
		}
		return tput(ok[i]) > tput(ok[j])
	})
	game = ok[0].Key
	for _, r := range ok {
		if tput(r) >= 0.3*top {
			best = r.Key
			break
		}
	}
	return game, speed, best
}

// BenchStatus returns the current or last benchmark job.
func BenchStatus() (BenchView, bool) {
	benchMu.Lock()
	j := benchJob
	benchMu.Unlock()
	if j == nil {
		return BenchView{}, false
	}
	return j.snapshot(), true
}

// StopBench cancels a running benchmark.
func StopBench() {
	benchMu.Lock()
	j := benchJob
	benchMu.Unlock()
	if j != nil {
		j.cancel()
	}
}

// ParseVariantKey splits "mode/direct|reverse/mux|plain".
func ParseVariantKey(k string) (mode string, reverse, mux bool, ok bool) {
	parts := strings.Split(k, "/")
	if len(parts) != 3 {
		return "", false, false, false
	}
	if _, found := LookupMode(parts[0]); !found {
		return "", false, false, false
	}
	return parts[0], parts[1] == "reverse", parts[2] == "mux", true
}
