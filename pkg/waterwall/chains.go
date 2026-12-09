package waterwall

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Node is one WaterWall chain node.
type Node struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Settings any    `json:"settings,omitempty"`
	Next     string `json:"next,omitempty"`
}

type obj = map[string]any

// NodeFile is a WaterWall node configuration file (config.json).
type NodeFile struct {
	Name  string `json:"name"`
	Nodes []Node `json:"nodes"`
}

// slot is one user-facing listener (a port in one protocol) and the transport
// port(s) the servers use for it.
type slot struct {
	idx   int
	port  Port
	proto string // tcp | udp
	tport int    // first transport port of this slot
}

// slotWidth is how many transport ports one slot consumes.
func slotWidth(carrier string) int {
	if strings.HasPrefix(carrier, "hd-") {
		return 2
	}
	return 1
}

func slots(c *Config) []slot {
	m := c.ModeInfo()
	w := slotWidth(m.carrier)
	var out []slot
	k := 0
	for _, p := range c.Ports {
		for _, proto := range []string{"tcp", "udp"} {
			if (proto == "tcp" && !p.tcp()) || (proto == "udp" && !p.udp()) {
				continue
			}
			out = append(out, slot{idx: len(out), port: p, proto: proto, tport: c.TransportPort + k*w})
			k++
		}
	}
	return out
}

// transportSpan is the highest transport-port offset a config uses.
func transportSpan(c *Config) int {
	m := c.ModeInfo()
	switch m.carrier {
	case "faketcp-tun", "faketcp-bridge":
		return 16
	case "bitswap-cwr", "bitswap-rst", "bitswap-syn", "protoswap", "ping-tun", "ping-bridge":
		return innerOffset + 2*len(c.Ports)
	case "wireguard":
		return innerOffset + 2*len(c.Ports)
	}
	n := 0
	for _, p := range c.Ports {
		if p.tcp() {
			n++
		}
		if p.udp() {
			n++
		}
	}
	return n * slotWidth(m.carrier)
}

// innerOffset separates packet-mode inner forward ports from TransportPort so
// they never collide with a real service on the Kharej host.
const innerOffset = 20

// builder accumulates one side's nodes.
type builder struct {
	c     *Config
	m     Mode
	dir   string // tunnel directory holding certificate files
	nodes []Node
	// bench overrides: listeners bind loopback and dial a fixed local target
	entryAddr string
}

func (b *builder) add(n Node) { b.nodes = append(b.nodes, n) }

func (b *builder) certFile(name string) string { return filepath.Join(b.dir, name) }

func (b *builder) peerIP() string {
	if b.c.Role == RoleIran {
		return b.c.KharejIP
	}
	return b.c.IranIP
}

// BuildNodes returns this side's chain for c. dir is the directory the
// certificate files are written to (see Files).
func BuildNodes(c *Config, dir string) (NodeFile, error) {
	if err := c.Validate(); err != nil {
		return NodeFile{}, err
	}
	b := &builder{c: c, m: c.ModeInfo(), dir: dir, entryAddr: "0.0.0.0"}
	if err := b.build(); err != nil {
		return NodeFile{}, err
	}
	return NodeFile{Name: "dvx-" + c.Name + "-" + string(c.Role), Nodes: b.nodes}, nil
}

func (b *builder) build() error {
	switch b.m.carrier {
	case "relay":
		b.relay()
	case "stripe-tls":
		b.forEachSlot(b.stripe)
	case "hd-tls-kcp", "hd-kcp-tls", "hd-tls-quic":
		b.forEachSlot(b.halfDuplex)
	case "bitswap-cwr", "bitswap-rst", "bitswap-syn":
		b.bitswap()
	case "protoswap":
		b.protoswap()
	case "ping-tun", "ping-bridge", "faketcp-tun", "faketcp-bridge":
		b.icmpOrFake()
	case "wireguard":
		b.wireguard()
	default:
		if b.c.Reverse {
			b.forEachSlot(b.reverseSlot)
		} else {
			b.forEachSlot(b.directSlot)
		}
	}
	return nil
}

func (b *builder) forEachSlot(f func(s slot)) {
	for _, s := range slots(b.c) {
		f(s)
	}
}

func pfx(s slot) string { return fmt.Sprintf("p%d%s_", s.port.Port, s.proto[:1]) }

// ---- edges -----------------------------------------------------------------

func (b *builder) userListener(name string, s slot, next string) {
	if s.proto == "udp" {
		b.add(Node{Name: name, Type: "UdpListener", Settings: obj{"address": b.entryAddr, "port": s.port.Port}, Next: next})
		return
	}
	b.add(Node{Name: name, Type: "TcpListener", Settings: obj{"address": b.entryAddr, "port": s.port.Port, "nodelay": true}, Next: next})
}

func (b *builder) targetConnector(name string, s slot) {
	if s.proto == "udp" {
		b.add(Node{Name: name, Type: "UdpConnector", Settings: obj{"address": b.c.targetHost(), "port": s.port.target()}})
		return
	}
	b.add(Node{Name: name, Type: "TcpConnector", Settings: obj{"address": b.c.targetHost(), "port": s.port.target(), "nodelay": true}})
}

func (b *builder) tcpListener(name string, port int, allow string, next string) {
	st := obj{"address": "0.0.0.0", "port": port, "nodelay": true}
	if allow != "" {
		st["whitelist"] = []string{allow + "/32"}
	}
	b.add(Node{Name: name, Type: "TcpListener", Settings: st, Next: next})
}

func (b *builder) udpListener(name string, port int, allow string, next string) {
	st := obj{"address": "0.0.0.0", "port": port}
	if allow != "" {
		st["whitelist"] = []string{allow + "/32"}
	}
	b.add(Node{Name: name, Type: "UdpListener", Settings: st, Next: next})
}

func tcpConnector(name, addr string, port int) Node {
	return Node{Name: name, Type: "TcpConnector", Settings: obj{"address": addr, "port": port, "nodelay": true}}
}

func udpConnector(name, addr string, port int) Node {
	return Node{Name: name, Type: "UdpConnector", Settings: obj{"address": addr, "port": port}}
}

// ---- carrier settings ------------------------------------------------------

func (b *builder) game() bool { return b.m.tuning == "game" }

func (b *builder) kcpSettings(fec bool) obj {
	st := obj{"send-mtu": 1400, "fec": fec, "kcp-no-congestion-control": false}
	if b.game() {
		st = obj{
			"send-mtu":                  1350,
			"fec":                       fec,
			"kcp-nodelay":               true,
			"kcp-interval-ms":           10,
			"kcp-resend":                2,
			"kcp-no-congestion-control": true,
			"kcp-rx-minrto-ms":          10,
			"kcp-send-window":           1024,
			"kcp-recv-window":           1024,
			"ping-interval-ms":          2000,
			"no-recv-timeout-ms":        15000,
		}
	}
	if fec {
		st["fec-data-shards"] = 10
		st["fec-parity-shards"] = 3
	}
	return st
}

func (b *builder) tlsClient(name, next string, alpns []string) Node {
	// TlsClient has no custom trust store, so the private DVX certificate
	// cannot be chain-verified here; the link stays TLS-encrypted.
	return Node{Name: name, Type: "TlsClient", Settings: obj{"sni": tlsName, "verify": false, "alpns": alpns}, Next: next}
}

func (b *builder) tlsServer(name, next string, alpns []string) Node {
	return Node{Name: name, Type: "TlsServer", Settings: obj{
		"cert-file": b.certFile("server.pem"), "key-file": b.certFile("server.key"),
		"select-alpns": alpns, "min-version": "TLSv1.2", "max-version": "TLSv1.3",
		"session-tickets": true,
	}, Next: next}
}

func (b *builder) quicClient(name, next string) Node {
	return Node{Name: name, Type: "QuicClient", Settings: obj{
		"sni": tlsName, "verify": true, "ca-file": b.certFile("ca.pem"), "protocol": "h3", "max-packet-size": 1350,
	}, Next: next}
}

func (b *builder) quicServer(name, next string) Node {
	return Node{Name: name, Type: "QuicServer", Settings: obj{
		"cert-file": b.certFile("server.pem"), "key-file": b.certFile("server.key"), "protocol": "h3", "max-packet-size": 1350,
	}, Next: next}
}

// carrierClient appends the dialing half of a stream carrier and returns its
// entry node name.
func (b *builder) carrierClient(p, host string, port int) string {
	sec := b.c.Secrets
	switch b.m.carrier {
	case "tcp":
		b.add(tcpConnector(p+"out", host, port))
		return p + "out"
	case "encrypt":
		b.add(Node{Name: p + "enc", Type: "EncryptionClient", Settings: obj{"password": sec.Password}, Next: p + "out"})
		b.add(tcpConnector(p+"out", host, port))
		return p + "enc"
	case "tls":
		b.add(b.tlsClient(p+"tls", p+"out", []string{"http/1.1"}))
		b.add(tcpConnector(p+"out", host, port))
		return p + "tls"
	case "ws-tls", "h2-tls":
		ver := 1
		alpn := "http/1.1"
		st := obj{"host": tlsName, "path": sec.WSPath, "http-version": ver, "websocket": true}
		if b.m.carrier == "h2-tls" {
			alpn = "h2"
			st = obj{"host": tlsName, "path": sec.WSPath, "http-version": 2}
		}
		b.add(Node{Name: p + "http", Type: "HttpClient", Settings: st, Next: p + "tls"})
		b.add(b.tlsClient(p+"tls", p+"out", []string{alpn}))
		b.add(tcpConnector(p+"out", host, port))
		return p + "http"
	case "reality":
		b.add(Node{Name: p + "reality", Type: "RealityClient", Settings: obj{
			"sni": b.c.VisitorSNI, "verify": true, "password": sec.Password,
			"algorithm": "chacha20-poly1305", "kdf-iterations": 12000,
		}, Next: p + "out"})
		b.add(tcpConnector(p+"out", host, port))
		return p + "reality"
	case "quic":
		b.add(b.quicClient(p+"quic", p+"out"))
		b.add(udpConnector(p+"out", host, port))
		return p + "quic"
	case "kcp", "kcp-fec":
		b.add(Node{Name: p + "kcp", Type: "KcpClient", Settings: b.kcpSettings(b.m.carrier == "kcp-fec"), Next: p + "out"})
		b.add(udpConnector(p+"out", host, port))
		return p + "kcp"
	case "kcp-tls":
		b.add(b.tlsClient(p+"tls", p+"kcp", []string{"http/1.1"}))
		b.add(Node{Name: p + "kcp", Type: "KcpClient", Settings: b.kcpSettings(false), Next: p + "out"})
		b.add(udpConnector(p+"out", host, port))
		return p + "tls"
	case "enet":
		st := obj{}
		if b.game() {
			st = obj{"ping-interval-ms": 1000, "no-recv-timeout-ms": 10000}
		}
		b.add(Node{Name: p + "enet", Type: "EnetClient", Settings: st, Next: p + "out"})
		b.add(udpConnector(p+"out", host, port))
		return p + "enet"
	case "gns":
		b.add(Node{Name: p + "gns", Type: "GnsClient", Settings: obj{"send-rate": 104857600}, Next: p + "out"})
		b.add(udpConnector(p+"out", host, port))
		return p + "gns"
	case "bgp4":
		b.add(Node{Name: p + "bgp", Type: "Bgp4Client", Settings: obj{}, Next: p + "out"})
		b.add(tcpConnector(p+"out", host, port))
		return p + "bgp"
	case "rtmp":
		b.add(Node{Name: p + "rtmp", Type: "RtmpClient", Settings: obj{
			"tc-url": fmt.Sprintf("rtmp://%s:%d/live", host, port), "app": "live", "stream": "s" + strings.TrimPrefix(sec.WSPath, "/"),
		}, Next: p + "out"})
		b.add(tcpConnector(p+"out", host, port))
		return p + "rtmp"
	case "rtmps":
		b.add(Node{Name: p + "rtmp", Type: "RtmpClient", Settings: obj{
			"tc-url": fmt.Sprintf("rtmps://%s:%d/live", tlsName, port), "app": "live", "stream": "s" + strings.TrimPrefix(sec.WSPath, "/"),
		}, Next: p + "tls"})
		b.add(b.tlsClient(p+"tls", p+"out", []string{}))
		b.add(tcpConnector(p+"out", host, port))
		return p + "rtmp"
	}
	panic("waterwall: no client for carrier " + b.m.carrier)
}

// carrierServer appends the listening half of a stream carrier ending in next.
func (b *builder) carrierServer(p string, port int, allow, next string) {
	sec := b.c.Secrets
	switch b.m.carrier {
	case "tcp":
		b.tcpListener(p+"in", port, allow, next)
	case "encrypt":
		b.tcpListener(p+"in", port, allow, p+"enc")
		b.add(Node{Name: p + "enc", Type: "EncryptionServer", Settings: obj{"password": sec.Password}, Next: next})
	case "tls":
		b.tcpListener(p+"in", port, allow, p+"tls")
		b.add(b.tlsServer(p+"tls", next, []string{"http/1.1"}))
	case "ws-tls":
		b.tcpListener(p+"in", port, allow, p+"tls")
		b.add(b.tlsServer(p+"tls", p+"http", []string{"http/1.1"}))
		b.add(Node{Name: p + "http", Type: "HttpServer", Settings: obj{"http-version": 1, "websocket": true, "host": tlsName, "path": sec.WSPath}, Next: next})
	case "h2-tls":
		b.tcpListener(p+"in", port, allow, p+"tls")
		b.add(b.tlsServer(p+"tls", p+"http", []string{"h2"}))
		b.add(Node{Name: p + "http", Type: "HttpServer", Settings: obj{"http-version": 2, "host": tlsName, "path": sec.WSPath}, Next: next})
	case "reality":
		b.tcpListener(p+"in", port, allow, p+"reality")
		b.add(Node{Name: p + "reality", Type: "RealityServer", Settings: obj{
			"destination": p + "visitor", "password": sec.Password,
			"algorithm": "chacha20-poly1305", "kdf-iterations": 12000, "sniffing-attempts": 8,
		}, Next: next})
		b.add(tcpConnector(p+"visitor", b.c.VisitorSNI, 443))
	case "quic":
		b.udpListener(p+"in", port, allow, p+"quic")
		b.add(b.quicServer(p+"quic", next))
	case "kcp", "kcp-fec":
		b.udpListener(p+"in", port, allow, p+"kcp")
		b.add(Node{Name: p + "kcp", Type: "KcpServer", Settings: b.kcpSettings(b.m.carrier == "kcp-fec"), Next: next})
	case "kcp-tls":
		b.udpListener(p+"in", port, allow, p+"kcp")
		b.add(Node{Name: p + "kcp", Type: "KcpServer", Settings: b.kcpSettings(false), Next: p + "tls"})
		b.add(b.tlsServer(p+"tls", next, []string{"http/1.1"}))
	case "enet":
		st := obj{}
		if b.game() {
			st = obj{"ping-interval-ms": 1000, "no-recv-timeout-ms": 10000}
		}
		b.udpListener(p+"in", port, allow, p+"enet")
		b.add(Node{Name: p + "enet", Type: "EnetServer", Settings: st, Next: next})
	case "gns":
		b.udpListener(p+"in", port, allow, p+"gns")
		b.add(Node{Name: p + "gns", Type: "GnsServer", Settings: obj{"send-rate": 104857600}, Next: next})
	case "bgp4":
		b.tcpListener(p+"in", port, allow, p+"bgp")
		b.add(Node{Name: p + "bgp", Type: "Bgp4Server", Settings: obj{}, Next: next})
	case "rtmp":
		b.tcpListener(p+"in", port, allow, p+"rtmp")
		b.add(Node{Name: p + "rtmp", Type: "RtmpServer", Settings: obj{"app": "live", "stream": "s" + strings.TrimPrefix(sec.WSPath, "/")}, Next: next})
	case "rtmps":
		b.tcpListener(p+"in", port, allow, p+"tls")
		b.add(b.tlsServer(p+"tls", p+"rtmp", []string{}))
		b.add(Node{Name: p + "rtmp", Type: "RtmpServer", Settings: obj{"app": "live", "stream": "s" + strings.TrimPrefix(sec.WSPath, "/")}, Next: next})
	default:
		panic("waterwall: no server for carrier " + b.m.carrier)
	}
}

func (b *builder) muxClient(name, next string) Node {
	n := b.c.MuxConns
	if n <= 0 {
		n = 2
	}
	return Node{Name: name, Type: "MuxClient", Settings: obj{"mode": "fixed-connections-count", "per-worker-connections-count": n}, Next: next}
}

// ---- stream carriers: direct and reverse ------------------------------------

// directSlot: Iran dials Kharej.
//
//	Iran:   Listener → [UdpOverTcpClient] → [MuxClient] → carrier client
//	Kharej: carrier server → [MuxServer] → [UdpOverTcpServer] → target
func (b *builder) directSlot(s slot) {
	p := pfx(s)
	if b.c.Role == RoleIran {
		entry := b.carrierClientWithMux(p, b.c.KharejIP, s.tport)
		if s.proto == "udp" {
			b.add(Node{Name: p + "uot", Type: "UdpOverTcpClient", Next: entry})
			entry = p + "uot"
		}
		b.userListener(p+"user", s, entry)
		return
	}
	next := b.serverTail(p, s)
	b.carrierServer(p, s.tport, b.c.IranIP, next)
}

// carrierClientWithMux adds [MuxClient →] carrier client toward the peer and
// returns the entry node.
func (b *builder) carrierClientWithMux(p, host string, port int) string {
	entry := b.carrierClient(p, host, port)
	if !b.c.Mux {
		return entry
	}
	b.add(b.muxClient(p+"muxc", entry))
	return p + "muxc"
}

// serverTail adds [MuxServer →] [UdpOverTcpServer →] target and returns its entry.
func (b *builder) serverTail(p string, s slot) string {
	b.targetConnector(p+"target", s)
	entry := p + "target"
	if s.proto == "udp" {
		b.add(Node{Name: p + "uos", Type: "UdpOverTcpServer", Next: entry})
		entry = p + "uos"
	}
	if b.c.Mux {
		b.add(Node{Name: p + "muxs", Type: "MuxServer", Settings: obj{}, Next: entry})
		entry = p + "muxs"
	}
	return entry
}

// reverseSlot: Kharej dials Iran and keeps reverse links ready.
//
//	Iran:   Listener → [UdpOverTcpClient] → Bridge ⇄ Bridge ← ReverseServer ← [MuxServer] ← carrier server
//	Kharej: target ← [UdpOverTcpServer] ← Bridge ⇄ Bridge → ReverseClient → [MuxClient] → carrier client
func (b *builder) reverseSlot(s slot) {
	p := pfx(s)
	if b.c.Role == RoleIran {
		entry := p + "bu"
		if s.proto == "udp" {
			b.add(Node{Name: p + "uot", Type: "UdpOverTcpClient", Next: p + "bu"})
			entry = p + "uot"
		}
		b.userListener(p+"user", s, entry)
		b.add(Node{Name: p + "bu", Type: "Bridge", Settings: obj{"pair": p + "br"}})
		b.add(Node{Name: p + "br", Type: "Bridge", Settings: obj{"pair": p + "bu"}})
		b.add(Node{Name: p + "rev", Type: "ReverseServer", Settings: obj{"reverse-secret": b.c.Secrets.ReverseKey}, Next: p + "br"})
		next := p + "rev"
		if b.c.Mux {
			b.add(Node{Name: p + "muxs", Type: "MuxServer", Settings: obj{}, Next: next})
			next = p + "muxs"
		}
		b.carrierServer(p, s.tport, b.c.KharejIP, next)
		return
	}
	b.targetConnector(p+"target", s)
	local := p + "target"
	if s.proto == "udp" {
		b.add(Node{Name: p + "uos", Type: "UdpOverTcpServer", Next: local})
		local = p + "uos"
	}
	b.add(Node{Name: p + "bl", Type: "Bridge", Settings: obj{"pair": p + "brc"}, Next: local})
	b.add(Node{Name: p + "brc", Type: "Bridge", Settings: obj{"pair": p + "bl"}, Next: p + "rev"})
	entry := b.carrierClientWithMux(p, b.c.IranIP, s.tport)
	b.add(Node{Name: p + "rev", Type: "ReverseClient", Settings: obj{"minimum-unused": 4, "reverse-secret": b.c.Secrets.ReverseKey}, Next: entry})
}
