package waterwall

import "fmt"

// Family groups modes in the panel.
type Family string

const (
	FamilyStream  Family = "stream"  // byte-stream carriers, direct or reverse, Mux optional
	FamilySpecial Family = "special" // relay, striping and split-direction transports
	FamilyPacket  Family = "packet"  // raw IP / TUN packet tunnels (root, raw sockets)
	FamilyGame    Family = "game"    // presets tuned for the lowest latency
)

// Mode is one WaterWall tunnel recipe. The flags drive validation, the panel
// form and the benchmark.
type Mode struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Family  Family `json:"family"`
	Summary string `json:"summary"`
	Chain   string `json:"chain"` // Iran-side chain, for display

	Reverse    bool   `json:"reverse"`     // a Kharej-initiated (reverse) variant exists
	Mux        bool   `json:"mux"`         // the Mux toggle applies
	MuxDefault bool   `json:"mux_default"` // documented recommendation
	UDPCarrier bool   `json:"udp_carrier"` // inter-server traffic is UDP
	Encrypted  bool   `json:"encrypted"`   // the inter-server transport is encrypted
	NativeUDP  bool   `json:"native_udp"`  // user UDP crosses as datagrams (no head-of-line blocking)
	Root       bool   `json:"root"`        // needs TUN and/or raw sockets
	RawCapture bool   `json:"raw_capture"` // captures ALL peer TCP or ICMP off the host stack
	SinglePort bool   `json:"single_port"` // exactly one TCP port mapping
	TCPOnly    bool   `json:"tcp_only"`    // user UDP mappings are not supported
	Bench      bool   `json:"bench"`       // included in the benchmark
	Warning    string `json:"warning,omitempty"`

	carrier string // stream carrier implementing the mode
	tuning  string // preset tuning ("", "game")
}

var modes = []Mode{
	// ---- stream carriers -------------------------------------------------
	{ID: "tcp", Name: "TCP", Family: FamilyStream, carrier: "tcp", Reverse: true, Mux: true, Bench: true,
		Summary: "Plain TCP forward between the servers. Least overhead of any stream carrier.",
		Chain:   "TcpListener → [Mux] → TcpConnector"},
	{ID: "encrypt", Name: "Encrypted TCP (AEAD)", Family: FamilyStream, carrier: "encrypt", Reverse: true, Mux: true, Encrypted: true, Bench: true,
		Summary: "TCP with ChaCha20-Poly1305 records keyed from a shared password. Authenticated, light on CPU.",
		Chain:   "TcpListener → [Mux] → EncryptionClient → TcpConnector"},
	{ID: "tls", Name: "TLS", Family: FamilyStream, carrier: "tls", Reverse: true, Mux: true, MuxDefault: true, Encrypted: true, Bench: true,
		Summary: "Real TLS 1.3 between the servers with a DVX-generated certificate.",
		Chain:   "TcpListener → [Mux] → TlsClient → TcpConnector"},
	{ID: "ws-tls", Name: "WebSocket + TLS", Family: FamilyStream, carrier: "ws-tls", Reverse: true, Mux: true, MuxDefault: true, Encrypted: true, Bench: true,
		Summary: "WebSocket framing inside TLS; looks like an ordinary wss:// connection.",
		Chain:   "TcpListener → [Mux] → HttpClient(ws) → TlsClient → TcpConnector"},
	{ID: "h2-tls", Name: "HTTP/2 + TLS", Family: FamilyStream, carrier: "h2-tls", Reverse: true, Mux: true, MuxDefault: true, Encrypted: true, Bench: true,
		Summary: "HTTP/2 request/response framing inside TLS (ALPN h2).",
		Chain:   "TcpListener → [Mux] → HttpClient(h2) → TlsClient → TcpConnector"},
	{ID: "reality", Name: "Reality", Family: FamilyStream, carrier: "reality", Reverse: true, Mux: true, MuxDefault: true, Encrypted: true, Bench: true,
		Summary: "TLS handshake borrowed from a real website; probes see that site, the peer is authenticated by password.",
		Chain:   "TcpListener → [Mux] → RealityClient → TcpConnector"},
	{ID: "quic", Name: "QUIC", Family: FamilyStream, carrier: "quic", Reverse: true, Mux: true, MuxDefault: true, UDPCarrier: true, Encrypted: true, Bench: true,
		Summary: "Encrypted QUIC (TLS 1.3) over UDP with a pinned DVX certificate.",
		Chain:   "TcpListener → [Mux] → QuicClient → UdpConnector"},
	{ID: "kcp", Name: "KCP", Family: FamilyStream, carrier: "kcp", Reverse: true, Mux: true, MuxDefault: true, UDPCarrier: true, Bench: true,
		Summary: "Reliable stream over UDP with fast retransmit; strong on lossy links. Not encrypted.",
		Chain:   "TcpListener → [Mux] → KcpClient → UdpConnector"},
	{ID: "kcp-fec", Name: "KCP + FEC", Family: FamilyStream, carrier: "kcp-fec", Reverse: true, Mux: true, MuxDefault: true, UDPCarrier: true, Bench: true,
		Summary: "KCP with Reed-Solomon forward error correction (10 data + 3 parity) to hide packet loss.",
		Chain:   "TcpListener → [Mux] → KcpClient(fec) → UdpConnector"},
	{ID: "kcp-tls", Name: "TLS over KCP", Family: FamilyStream, carrier: "kcp-tls", Reverse: true, Mux: true, MuxDefault: true, UDPCarrier: true, Encrypted: true, Bench: true,
		Summary: "KCP's UDP speed with a TLS layer inside it for encryption.",
		Chain:   "TcpListener → [Mux] → TlsClient → KcpClient → UdpConnector"},
	{ID: "enet", Name: "ENet", Family: FamilyStream, carrier: "enet", Reverse: true, Mux: true, UDPCarrier: true, Bench: true,
		Summary: "The ENet game-networking protocol over UDP (reliable, ordered).",
		Chain:   "TcpListener → [Mux] → EnetClient → UdpConnector"},
	{ID: "gns", Name: "GameNetworkingSockets", Family: FamilyStream, carrier: "gns", Reverse: true, Mux: true, UDPCarrier: true, Bench: true,
		Summary: "Valve's GameNetworkingSockets transport over UDP.",
		Chain:   "TcpListener → [Mux] → GnsClient → UdpConnector"},
	{ID: "bgp4", Name: "BGP4 framing", Family: FamilyStream, carrier: "bgp4", Reverse: true, Mux: true, MuxDefault: true, Bench: true,
		Summary: "TCP that looks like a BGP-4 session to classifiers. Framing only, not encrypted.",
		Chain:   "TcpListener → [Mux] → Bgp4Client → TcpConnector"},
	{ID: "rtmp", Name: "RTMP", Family: FamilyStream, carrier: "rtmp", Reverse: true, Mux: true, Bench: true,
		Summary: "Traffic carried as an RTMP live-stream publish. Not encrypted.",
		Chain:   "TcpListener → [Mux] → RtmpClient → TcpConnector"},
	{ID: "rtmps", Name: "RTMPS", Family: FamilyStream, carrier: "rtmps", Reverse: true, Mux: true, Encrypted: true, Bench: true,
		Summary: "RTMP live-stream publish inside TLS.",
		Chain:   "TcpListener → [Mux] → RtmpClient → TlsClient → TcpConnector"},

	// ---- special transports -----------------------------------------------
	{ID: "relay", Name: "Native relay (TCP + UDP)", Family: FamilySpecial, carrier: "relay", NativeUDP: true,
		Summary: "Each port is relayed as-is: TCP stays TCP, UDP stays UDP. No tunnel protocol at all.",
		Chain:   "TcpListener → TcpConnector · UdpListener → UdpConnector"},
	{ID: "stripe-tls", Name: "ConnectionStripe (8× TLS)", Family: FamilySpecial, carrier: "stripe-tls", Mux: true, MuxDefault: true, Encrypted: true, Bench: true,
		Summary: "Each stream is striped over 8 parallel TLS connections; beats per-connection speed caps.",
		Chain:   "TcpListener → [Mux] → ConnectionStripeClient → TlsClient → TcpConnector"},
	{ID: "hd-tls-kcp", Name: "HalfDuplex: TLS up / KCP down", Family: FamilySpecial, carrier: "hd-tls-kcp", Bench: true,
		Summary: "Upload rides TLS over TCP, download rides KCP over UDP; one connection rebuilt on Kharej.",
		Chain:   "TcpListener → HalfDuplexClient ⇉ TlsClient→TcpConnector / KcpClient→UdpConnector"},
	{ID: "hd-kcp-tls", Name: "HalfDuplex: KCP up / TLS down", Family: FamilySpecial, carrier: "hd-kcp-tls", Bench: true,
		Summary: "The swapped split: upload over KCP/UDP, download over TLS/TCP.",
		Chain:   "TcpListener → HalfDuplexClient ⇉ KcpClient→UdpConnector / TlsClient→TcpConnector"},
	{ID: "hd-tls-quic", Name: "HalfDuplex: TLS up / QUIC down", Family: FamilySpecial, carrier: "hd-tls-quic", Encrypted: true, Bench: true,
		Summary: "Upload over TLS/TCP, download over encrypted QUIC/UDP.",
		Chain:   "TcpListener → HalfDuplexClient ⇉ TlsClient→TcpConnector / QuicClient→UdpConnector"},

	// ---- packet tunnels ---------------------------------------------------
	{ID: "bitswap-cwr", Name: "BitSwap PSH↔CWR", Family: FamilyPacket, carrier: "bitswap-cwr", Root: true, RawCapture: true,
		Summary: "Raw IPv4 tunnel that swaps TCP flags (upload PSH↔CWR, download PSH↔RST) plus XOR; Mux inside.",
		Chain:   "TUN → IpOverrider → XOR → IpManipulator → RawSocket",
		Warning: "Captures all TCP from the peer server's IP — SSH and other tunnels between these two servers stop working."},
	{ID: "bitswap-rst", Name: "BitSwap PSH↔RST", Family: FamilyPacket, carrier: "bitswap-rst", Root: true, RawCapture: true,
		Summary: "BitSwap with PSH↔RST both ways; much faster than CWR on some networks.",
		Chain:   "TUN → IpOverrider → XOR → IpManipulator → RawSocket",
		Warning: "Captures all TCP from the peer server's IP — SSH and other tunnels between these two servers stop working."},
	{ID: "bitswap-syn", Name: "BitSwap PSH↔SYN", Family: FamilyPacket, carrier: "bitswap-syn", Root: true, RawCapture: true,
		Summary: "BitSwap with upload PSH↔SYN; sometimes the fastest variant.",
		Chain:   "TUN → IpOverrider → XOR → IpManipulator → RawSocket",
		Warning: "Captures all TCP from the peer server's IP — SSH and other tunnels between these two servers stop working."},
	{ID: "protoswap", Name: "ProtoSwap (IP proto 50)", Family: FamilyPacket, carrier: "protoswap", Root: true, RawCapture: true,
		Summary: "TCP packets cross as IP protocol 50 with XOR; restored before delivery.",
		Chain:   "TUN → IpOverrider → IpManipulator(protoswap) → XOR → RawSocket",
		Warning: "Captures all IP-protocol-50 traffic from the peer server's IP."},
	{ID: "ping-tun", Name: "ICMP Ping tunnel (TUN)", Family: FamilyPacket, carrier: "ping-tun", Root: true, RawCapture: true, NativeUDP: true,
		Summary: "All packets ride inside ICMP Echo Requests between the servers; TCP and UDP ports.",
		Chain:   "TUN → PingClient → IpOverrider → RawSocket",
		Warning: "Captures all ICMP from the peer server's IP (normal ping between the servers stops)."},
	{ID: "ping-bridge", Name: "ICMP Ping tunnel (no TUN)", Family: FamilyPacket, carrier: "ping-bridge", Root: true, RawCapture: true, SinglePort: true, TCPOnly: true,
		Summary: "One TCP port carried inside ICMP Echo, packetised in userspace; no TUN interface.",
		Chain:   "TcpListener → ConnectionToPackets → PingClient → IpOverrider → RawSocket",
		Warning: "Captures all ICMP from the peer server's IP (normal ping between the servers stops)."},
	{ID: "faketcp-tun", Name: "Fake TCP header (TUN)", Family: FamilyPacket, carrier: "faketcp-tun", Root: true, RawCapture: true, NativeUDP: true, Encrypted: true,
		Summary: "UDP/TCP packets disguised with a fake TCP header and encrypted; UDP stays unreliable (game friendly).",
		Chain:   "TUN → FakeTcpHeaderClient(password) → IpOverrider → RawSocket",
		Warning: "Captures all TCP from the peer server's IP — SSH and other tunnels between these two servers stop working."},
	{ID: "faketcp-bridge", Name: "Fake TCP header (no TUN)", Family: FamilyPacket, carrier: "faketcp-bridge", Root: true, RawCapture: true, SinglePort: true, TCPOnly: true, Encrypted: true,
		Summary: "One TCP port carried with a fake TCP header, packetised in userspace; no TUN interface.",
		Chain:   "TcpListener → ConnectionToPackets → FakeTcpHeaderClient → IpOverrider → RawSocket",
		Warning: "Captures all TCP from the peer server's IP — SSH and other tunnels between these two servers stop working."},
	{ID: "wireguard", Name: "WireGuard", Family: FamilyPacket, carrier: "wireguard", Root: true, UDPCarrier: true, Encrypted: true, NativeUDP: true, Bench: true,
		Summary: "WaterWall's built-in WireGuard between two TUN interfaces; ports are forwarded across it.",
		Chain:   "TUN → WireGuardClient → UdpConnector"},

	// ---- gaming presets -----------------------------------------------------
	{ID: "game-relay", Name: "🎮 Game · Native relay", Family: FamilyGame, carrier: "relay", tuning: "game", NativeUDP: true,
		Summary: "Lowest possible ping: game UDP and TCP relayed untouched, no encapsulation, no retransmit delay.",
		Chain:   "TcpListener → TcpConnector · UdpListener → UdpConnector"},
	{ID: "game-wg", Name: "🎮 Game · WireGuard", Family: FamilyGame, carrier: "wireguard", tuning: "game", Root: true, UDPCarrier: true, Encrypted: true, NativeUDP: true,
		Summary: "Encrypted, datagram-preserving tunnel with 25 s keepalive and a safe 1380 MTU; UDP never waits on retransmits.",
		Chain:   "TUN → WireGuardClient → UdpConnector"},
	{ID: "game-kcp", Name: "🎮 Game · KCP turbo", Family: FamilyGame, carrier: "kcp", tuning: "game", UDPCarrier: true, Bench: true,
		Summary: "KCP in turbo mode: nodelay, 10 ms tick, fast resend after 2, no congestion back-off, 10 ms min RTO.",
		Chain:   "TcpListener → KcpClient(turbo) → UdpConnector"},
	{ID: "game-kcp-fec", Name: "🎮 Game · KCP turbo + FEC", Family: FamilyGame, carrier: "kcp-fec", tuning: "game", UDPCarrier: true, Bench: true,
		Summary: "KCP turbo plus FEC (10+3): lost packets are rebuilt without waiting a round trip. Best on lossy Wi-Fi/mobile paths.",
		Chain:   "TcpListener → KcpClient(turbo, fec) → UdpConnector"},
	{ID: "game-enet", Name: "🎮 Game · ENet", Family: FamilyGame, carrier: "enet", tuning: "game", UDPCarrier: true, Bench: true,
		Summary: "ENet (the protocol many games use) with 1 s pings so dead paths are noticed fast.",
		Chain:   "TcpListener → EnetClient → UdpConnector"},
	{ID: "game-faketcp", Name: "🎮 Game · FakeTCP UDP", Family: FamilyGame, carrier: "faketcp-tun", tuning: "game", Root: true, RawCapture: true, NativeUDP: true, Encrypted: true,
		Summary: "For networks that throttle UDP: game datagrams look like TCP but are never retransmitted or reordered.",
		Chain:   "TUN → FakeTcpHeaderClient → IpOverrider → RawSocket",
		Warning: "Captures all TCP from the peer server's IP — SSH and other tunnels between these two servers stop working."},
}

// Modes returns the catalog in display order.
func Modes() []Mode { return append([]Mode(nil), modes...) }

// LookupMode finds a mode by ID.
func LookupMode(id string) (Mode, bool) {
	for _, m := range modes {
		if m.ID == id {
			return m, true
		}
	}
	return Mode{}, false
}

// Variant is one concrete runnable combination: a mode plus its direction and
// Mux choice. The panel lists every variant.
type Variant struct {
	Key     string `json:"key"`
	Mode    string `json:"mode"`
	Reverse bool   `json:"reverse"`
	Mux     bool   `json:"mux"`
	Label   string `json:"label"`
}

// Variants expands every mode into each supported direction × Mux choice.
func Variants() []Variant {
	var out []Variant
	for _, m := range modes {
		dirs := []bool{false}
		if m.Reverse {
			dirs = append(dirs, true)
		}
		muxes := []bool{false}
		if m.Mux {
			muxes = append(muxes, true)
		}
		for _, rev := range dirs {
			for _, mux := range muxes {
				out = append(out, Variant{Key: VariantKey(m.ID, rev, mux), Mode: m.ID, Reverse: rev, Mux: mux, Label: variantLabel(m, rev, mux)})
			}
		}
	}
	return out
}

// VariantKey is the stable identifier of a variant, e.g. "tls/reverse/mux".
func VariantKey(mode string, reverse, mux bool) string {
	d, x := "direct", "plain"
	if reverse {
		d = "reverse"
	}
	if mux {
		x = "mux"
	}
	return fmt.Sprintf("%s/%s/%s", mode, d, x)
}

func variantLabel(m Mode, reverse, mux bool) string {
	s := m.Name
	if m.Reverse {
		if reverse {
			s += " · reverse"
		} else {
			s += " · direct"
		}
	}
	if m.Mux {
		if mux {
			s += " · Mux"
		} else {
			s += " · no Mux"
		}
	}
	return s
}
