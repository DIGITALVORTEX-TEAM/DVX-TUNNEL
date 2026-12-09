package waterwall

import "fmt"

// ---- native relay -----------------------------------------------------------

// relay forwards every port in its own protocol: no encapsulation at all.
func (b *builder) relay() {
	for _, s := range slots(b.c) {
		p := pfx(s)
		if b.c.Role == RoleIran {
			out := tcpConnector(p+"out", b.c.KharejIP, s.tport)
			if s.proto == "udp" {
				out = udpConnector(p+"out", b.c.KharejIP, s.tport)
			}
			b.userListener(p+"user", s, p+"out")
			b.add(out)
			continue
		}
		b.targetConnector(p+"target", s)
		if s.proto == "udp" {
			b.udpListener(p+"in", s.tport, b.c.IranIP, p+"target")
		} else {
			b.tcpListener(p+"in", s.tport, b.c.IranIP, p+"target")
		}
	}
}

// ---- ConnectionStripe over TLS ----------------------------------------------

func (b *builder) stripe(s slot) {
	p := pfx(s)
	if b.c.Role == RoleIran {
		b.add(Node{Name: p + "stripe", Type: "ConnectionStripeClient", Settings: obj{"connections": 8}, Next: p + "tls"})
		b.add(b.tlsClient(p+"tls", p+"out", []string{"http/1.1"}))
		b.add(tcpConnector(p+"out", b.c.KharejIP, s.tport))
		entry := p + "stripe"
		if b.c.Mux {
			b.add(b.muxClient(p+"muxc", entry))
			entry = p + "muxc"
		}
		if s.proto == "udp" {
			b.add(Node{Name: p + "uot", Type: "UdpOverTcpClient", Next: entry})
			entry = p + "uot"
		}
		b.userListener(p+"user", s, entry)
		return
	}
	next := b.serverTail(p, s)
	b.tcpListener(p+"in", s.tport, b.c.IranIP, p+"tls")
	b.add(b.tlsServer(p+"tls", p+"stripe", []string{"http/1.1"}))
	b.add(Node{Name: p + "stripe", Type: "ConnectionStripeServer", Settings: obj{"max-connections": 32}, Next: next})
}

// ---- HalfDuplex: one direction per transport --------------------------------

func (b *builder) halfDuplex(s slot) {
	p := pfx(s)
	udpKind := "kcp"
	if b.m.carrier == "hd-tls-quic" {
		udpKind = "quic"
	}
	tcpPort, udpPort := s.tport, s.tport+1
	if b.c.Role == RoleIran {
		up, down := p+"tls", p+"udp"
		if b.m.carrier == "hd-kcp-tls" {
			up, down = down, up
		}
		entry := p + "hd"
		if s.proto == "udp" {
			b.add(Node{Name: p + "uot", Type: "UdpOverTcpClient", Next: entry})
			entry = p + "uot"
		}
		b.userListener(p+"user", s, entry)
		b.add(Node{Name: p + "hd", Type: "HalfDuplexClient", Settings: obj{"upload": up, "download": down}})
		b.add(b.tlsClient(p+"tls", p+"tout", []string{"http/1.1"}))
		b.add(tcpConnector(p+"tout", b.c.KharejIP, tcpPort))
		if udpKind == "quic" {
			b.add(b.quicClient(p+"udp", p+"uout"))
		} else {
			b.add(Node{Name: p + "udp", Type: "KcpClient", Settings: b.kcpSettings(false), Next: p + "uout"})
		}
		b.add(udpConnector(p+"uout", b.c.KharejIP, udpPort))
		return
	}
	next := b.serverTail(p, s)
	b.tcpListener(p+"tin", tcpPort, b.c.IranIP, p+"tls")
	b.add(b.tlsServer(p+"tls", p+"hs1", []string{"http/1.1"}))
	b.add(Node{Name: p + "hs1", Type: "HalfDuplexServer", Next: next})
	b.udpListener(p+"uin", udpPort, b.c.IranIP, p+"udp")
	if udpKind == "quic" {
		b.add(b.quicServer(p+"udp", p+"hs2"))
	} else {
		b.add(Node{Name: p + "udp", Type: "KcpServer", Settings: b.kcpSettings(false), Next: p + "hs2"})
	}
	b.add(Node{Name: p + "hs2", Type: "HalfDuplexServer", Settings: obj{"pair": p + "hs1"}})
}

// ---- packet tunnels: shared inner addressing --------------------------------

func (b *builder) inner(host int) string { return fmt.Sprintf("10.88.%d.%d", b.c.Net, host) }

func (b *builder) tunName(prefix string) string { return prefix + b.c.Name }

func ipOverrider(name, next, upSrc, upDst, downSrc, downDst string) Node {
	return Node{Name: name, Type: "IpOverrider", Settings: obj{
		"up":   obj{"source-ip": obj{"ipv4": upSrc}, "dest-ip": obj{"ipv4": upDst}},
		"down": obj{"source-ip": obj{"ipv4": downSrc}, "dest-ip": obj{"ipv4": downDst}},
	}, Next: next}
}

func xorNode(name, typ, next string) Node {
	return Node{Name: name, Type: typ, Settings: obj{"method": "xor", "xor_key": 90, "skip": "transport"}, Next: next}
}

// innerForward carries the user ports across an established inner IP link.
// Iran listeners dial dialIP; Kharej listeners bind bindIP and accept only
// srcIP. With viaTCP, UDP ports are framed onto inner TCP (UdpOverTcp) because
// the packet carrier only transforms TCP; with mux, TCP rides MuxClient.
func (b *builder) innerForward(dialIP, bindIP, srcIP string, viaTCP, mux bool) {
	for k, s := range slots(b.c) {
		p := pfx(s)
		innerPort := b.c.TransportPort + innerOffset + k
		innerProto := s.proto
		if viaTCP {
			innerProto = "tcp"
		}
		if b.c.Role == RoleIran {
			var entry string
			if innerProto == "udp" {
				b.add(udpConnector(p+"inner", dialIP, innerPort))
				entry = p + "inner"
			} else {
				b.add(tcpConnector(p+"inner", dialIP, innerPort))
				entry = p + "inner"
				if mux {
					b.add(Node{Name: p + "muxc", Type: "MuxClient", Settings: obj{"mode": "fixed-connections-count", "per-worker-connections-count": 8}, Next: entry})
					entry = p + "muxc"
				}
				if s.proto == "udp" {
					b.add(Node{Name: p + "uot", Type: "UdpOverTcpClient", Next: entry})
					entry = p + "uot"
				}
			}
			b.userListener(p+"user", s, entry)
			continue
		}
		b.targetConnector(p+"target", s)
		next := p + "target"
		if innerProto == "udp" {
			b.add(Node{Name: p + "in", Type: "UdpListener", Settings: obj{"address": bindIP, "port": innerPort, "whitelist": []string{srcIP + "/32"}}, Next: next})
			continue
		}
		if s.proto == "udp" {
			b.add(Node{Name: p + "uos", Type: "UdpOverTcpServer", Next: next})
			next = p + "uos"
		}
		if mux {
			b.add(Node{Name: p + "muxs", Type: "MuxServer", Settings: obj{}, Next: next})
			next = p + "muxs"
		}
		b.add(Node{Name: p + "in", Type: "TcpListener", Settings: obj{"address": bindIP, "port": innerPort, "nodelay": true, "whitelist": []string{srcIP + "/32"}}, Next: next})
	}
}

// ---- BitSwap with Mux ---------------------------------------------------------

func (b *builder) bitswap() {
	flag := map[string]string{"bitswap-cwr": "cwr", "bitswap-rst": "rst", "bitswap-syn": "syn"}[b.m.carrier]
	local, peer := b.inner(1), b.inner(2)
	cidr := local + "/24"
	if b.c.Role == RoleIran {
		b.add(Node{Name: "tun", Type: "TunDevice", Settings: obj{"device-name": b.tunName("ww"), "device-ip": cidr, "device-mtu": 1400}, Next: "ipov"})
		b.add(ipOverrider("ipov", "split", b.c.IranIP, b.c.KharejIP, peer, local))
		b.add(Node{Name: "split", Type: "PacketSplitStream", Settings: obj{"up": "obfc", "down": "obfs"}})
		b.add(xorNode("obfc", "ObfuscatorClient", "ipm_up"))
		b.add(Node{Name: "ipm_up", Type: "IpManipulator", Settings: obj{"up-tcp-bit-psh": "packet->" + flag, "up-tcp-bit-" + flag: "packet->psh"}, Next: "rd"})
		b.add(Node{Name: "rd", Type: "RawSocket", Settings: obj{}})
		b.add(xorNode("obfs", "ObfuscatorServer", "ipm_dw"))
		b.add(Node{Name: "ipm_dw", Type: "IpManipulator", Settings: obj{"dw-tcp-bit-psh": "packet->rst", "dw-tcp-bit-rst": "packet->psh"}, Next: "rd2"})
		b.add(Node{Name: "rd2", Type: "RawSocket", Settings: obj{"capture-filter-mode": "source-ip", "capture-ip": b.c.KharejIP, "capture-protocols": []int{6}}})
	} else {
		b.add(Node{Name: "tun2", Type: "TunDevice", Settings: obj{"device-name": b.tunName("wx"), "device-ip": fmt.Sprintf("10.89.%d.1/24", b.c.Net), "device-mtu": 1400}, Next: "ipcorrect"})
		b.add(ipOverrider("ipcorrect", "obfs", peer, local, peer, local))
		b.add(xorNode("obfs", "ObfuscatorServer", "ipm_in"))
		b.add(Node{Name: "ipm_in", Type: "IpManipulator", Settings: obj{"dw-tcp-bit-psh": "packet->" + flag, "dw-tcp-bit-" + flag: "packet->psh"}, Next: "rdin"})
		b.add(Node{Name: "rdin", Type: "RawSocket", Settings: obj{"capture-filter-mode": "source-ip", "capture-ip": b.c.IranIP, "capture-protocols": []int{6}}})
		b.add(Node{Name: "tun", Type: "TunDevice", Settings: obj{"device-name": b.tunName("ww"), "device-ip": cidr, "device-mtu": 1400}, Next: "ipov"})
		b.add(ipOverrider("ipov", "obfc", b.c.KharejIP, b.c.IranIP, peer, local))
		b.add(xorNode("obfc", "ObfuscatorClient", "ipm"))
		b.add(Node{Name: "ipm", Type: "IpManipulator", Settings: obj{"up-tcp-bit-psh": "packet->rst", "up-tcp-bit-rst": "packet->psh"}, Next: "rd"})
		b.add(Node{Name: "rd", Type: "RawSocket", Settings: obj{}})
	}
	// Both hosts own .1; Iran dials the peer view .2, which Kharej rewrites to .1.
	b.innerForward(peer, local, peer, true, true)
}

// ---- ProtoSwap ------------------------------------------------------------------

const protoSwapNumber = 50

func (b *builder) protoswap() {
	local, peer := b.inner(1), b.inner(2)
	tun := Node{Name: "tun", Type: "TunDevice", Settings: obj{"device-name": b.tunName("ww"), "device-ip": local + "/24", "device-mtu": 1400}, Next: "ipov"}
	ipm := Node{Name: "ipm", Type: "IpManipulator", Settings: obj{"protoswap-tcp": protoSwapNumber}}
	if b.c.Role == RoleIran {
		b.add(tun)
		b.add(ipOverrider("ipov", "ipm", b.c.IranIP, b.c.KharejIP, peer, local))
		ipm.Next = "obf"
		b.add(ipm)
		b.add(xorNode("obf", "ObfuscatorClient", "rd"))
		b.add(Node{Name: "rd", Type: "RawSocket", Settings: obj{"capture-filter-mode": "source-ip", "capture-ip": b.c.KharejIP, "capture-protocols": []int{protoSwapNumber}}})
	} else {
		b.add(tun)
		b.add(ipOverrider("ipov", "ipm", b.c.KharejIP, b.c.IranIP, peer, local))
		ipm.Next = "obf"
		b.add(ipm)
		b.add(xorNode("obf", "ObfuscatorServer", "rd"))
		b.add(Node{Name: "rd", Type: "RawSocket", Settings: obj{"capture-filter-mode": "source-ip", "capture-ip": b.c.IranIP, "capture-protocols": []int{protoSwapNumber}}})
	}
	b.innerForward(peer, local, peer, true, false)
}

// ---- ICMP Ping and Fake TCP header -----------------------------------------------

func (b *builder) icmpOrFake() {
	ping := b.m.carrier == "ping-tun" || b.m.carrier == "ping-bridge"
	bridge := b.m.carrier == "ping-bridge" || b.m.carrier == "faketcp-bridge"
	iranIn, kharejIn := b.inner(1), b.inner(2)
	proto := 6
	if ping {
		proto = 1
	}
	raw := func(next, capture string) Node {
		st := obj{"capture-filter-mode": "source-ip", "capture-ips": []string{capture}, "capture-protocols": []int{proto}, "fragment-policy": "reassemble"}
		if ping {
			st["opaque-flow-mode"] = "peer"
		}
		return Node{Name: "raw", Type: "RawSocket", Settings: st, Next: next}
	}
	fake := obj{
		"server-port": b.c.TransportPort, "client-port-range": []int{b.c.TransportPort + 1, b.c.TransportPort + 16},
		"password": b.c.Secrets.Password, "options": "",
	}
	tun := func(cidr, next string) Node {
		return Node{Name: "tun", Type: "TunDevice", Settings: obj{
			"device-name": b.tunName("ww"), "device-ip": cidr, "device-mtu": 1400,
			"route-table": "off", "gso": false, "fragment-policy": "reassemble",
		}, Next: next}
	}
	innerPort := b.c.TransportPort + innerOffset

	if b.c.Role == RoleIran {
		if bridge {
			s := slots(b.c)[0]
			b.userListener("user", s, "c2p")
			b.add(Node{Name: "c2p", Type: "ConnectionToPackets", Settings: obj{"source-ipv4": iranIn, "target-address": kharejIn, "port": innerPort, "mtu": 1400}, Next: "carrier"})
		} else {
			b.add(tun(iranIn+"/30", "carrier"))
		}
		if ping {
			b.add(Node{Name: "carrier", Type: "PingClient", Next: "ipov"})
		} else {
			b.add(Node{Name: "carrier", Type: "FakeTcpHeaderClient", Settings: fake, Next: "ipov"})
		}
		b.add(ipOverrider("ipov", "raw", b.c.IranIP, b.c.KharejIP, kharejIn, iranIn))
		b.add(raw("", b.c.KharejIP))
	} else {
		b.add(raw("ipov", b.c.IranIP))
		b.add(ipOverrider("ipov", "carrier", iranIn, kharejIn, b.c.KharejIP, b.c.IranIP))
		next := "tun"
		if bridge {
			next = "p2c"
		}
		if ping {
			b.add(Node{Name: "carrier", Type: "PingServer", Next: next})
		} else {
			b.add(Node{Name: "carrier", Type: "FakeTcpHeaderServer", Settings: fake, Next: next})
		}
		if bridge {
			s := slots(b.c)[0]
			b.add(Node{Name: "p2c", Type: "PacketsToConnection", Settings: obj{"mtu": 1400}, Next: "target"})
			b.targetConnector("target", s)
		} else {
			b.add(tun(kharejIn+"/30", ""))
		}
	}
	if !bridge {
		b.innerForward(kharejIn, kharejIn, iranIn, false, false)
	}
}

// ---- WireGuard ---------------------------------------------------------------------

func (b *builder) wireguard() {
	iranIn, kharejIn := b.inner(1), b.inner(2)
	mtu := 1420
	if b.game() {
		mtu = 1380
	}
	sec := b.c.Secrets
	if b.c.Role == RoleIran {
		b.add(Node{Name: "tun", Type: "TunDevice", Settings: obj{"device-name": b.tunName("ww"), "device-ip": iranIn + "/30", "device-mtu": mtu, "route-table": "off"}, Next: "wg"})
		b.add(Node{Name: "wg", Type: "WireGuardClient", Settings: obj{
			"privatekey": sec.WGIranPriv, "mtu": mtu,
			"peers": []obj{{
				"publickey": sec.WGKharejPub, "allowedips": kharejIn + "/32",
				"endpoint": fmt.Sprintf("%s:%d", b.c.KharejIP, b.c.TransportPort), "persistentkeepalive": 25,
			}},
		}, Next: "out"})
		b.add(Node{Name: "out", Type: "UdpConnector", Settings: obj{"address": "dest_context->address", "port": "dest_context->port"}})
	} else {
		b.udpListener("in", b.c.TransportPort, b.c.IranIP, "wg")
		b.add(Node{Name: "wg", Type: "WireGuardServer", Settings: obj{
			"mode": "packet", "privatekey": sec.WGKharejPriv, "mtu": mtu,
			"peers": []obj{{"publickey": sec.WGIranPub, "allowedips": iranIn + "/32"}},
		}, Next: "tun"})
		b.add(Node{Name: "tun", Type: "TunDevice", Settings: obj{"device-name": b.tunName("ww"), "device-ip": kharejIn + "/30", "device-mtu": mtu, "route-table": "off"}})
	}
	b.innerForward(kharejIn, kharejIn, iranIn, false, false)
}
