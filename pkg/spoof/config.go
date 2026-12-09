package spoof

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"
)

// Role is which side of the pipe a server runs.
type Role string

const (
	// RoleLocal is the Iran/client side: it listens on 127.0.0.1 for WireGuard
	// and sends spoofed packets to the remote's real IP.
	RoleLocal Role = "local"
	// RoleRemote is the foreign/server side: it forwards decapsulated traffic to
	// a local WireGuard listener and replies with spoofed packets.
	RoleRemote Role = "remote"
)

func (r Role) valid() bool { return r == RoleLocal || r == RoleRemote }

// Other returns the role of the peer server.
func (r Role) Other() Role {
	if r == RoleLocal {
		return RoleRemote
	}
	return RoleLocal
}

// Transport is a spoof carrier. v3 of the core lets each direction use a
// different one.
type Transport string

const (
	TransportICMP   Transport = "icmp"
	TransportICMPv6 Transport = "icmpv6"
	TransportUDP    Transport = "udp"
	TransportTCP    Transport = "tcp" // TCP with the SYN flag
)

// Transports is the full set, in a stable order for UIs and matrices.
var Transports = []Transport{TransportICMP, TransportICMPv6, TransportUDP, TransportTCP}

func (t Transport) valid() bool {
	switch t {
	case TransportICMP, TransportICMPv6, TransportUDP, TransportTCP:
		return true
	}
	return false
}

// DefaultForwardPort is the WireGuard listener the remote side forwards into.
const DefaultForwardPort = 51820

// DefaultLocalPort is the loopback UDP port the local core listens on by default.
const DefaultLocalPort = 51821

// DefaultWGMTU is the WireGuard MTU recommended for the spoof pipe.
const DefaultWGMTU = 1280

// Config is one side of a spoof tunnel. The same struct describes both roles;
// CoreConfig projects it onto the core binary's per-role JSON schema.
type Config struct {
	Name string `json:"name"`
	Role Role   `json:"role"`

	// PeerIP is the other server's real, routable IP.
	PeerIP string `json:"peer_ip"`
	// SelfIP is this server's own real, routable IP. It is optional in the config
	// but is embedded in the setup bundle so the pasting side learns our address.
	SelfIP string `json:"self_ip,omitempty"`

	// The pipe uses four ports. ServerPort and ClientPort are shared facts both
	// sides agree on; LocalPort and ForwardPort are each side's own loopback port.

	// ServerPort is the public UDP port the remote (server) core listens on. The
	// local side sends its spoofed packets here.
	ServerPort int `json:"server_port"`
	// ClientPort is the UDP port on the local (client) side where the server's
	// spoofed replies arrive.
	ClientPort int `json:"client_port"`
	// LocalPort (local role) is the 127.0.0.1 UDP port the local core listens on;
	// WireGuard dials it as its endpoint.
	LocalPort int `json:"local_port,omitempty"`
	// ForwardPort (remote role) is the local WireGuard listener to forward into
	// (default 51820).
	ForwardPort int `json:"forward_port,omitempty"`

	// SpoofIPs is the round-robin pool of source IPs to forge. Written to a
	// spoof-ip-file; one IP is used per outgoing packet.
	SpoofIPs []string `json:"spoof_ips"`
	// SpoofPort is the forged source/destination port for the carrier.
	SpoofPort int `json:"spoof_port"`
	// PeerSpoofIPs is the pool the PEER should forge back to us. It is not used by
	// our own core; it is carried in the setup bundle so the peer gets its pool.
	PeerSpoofIPs []string `json:"peer_spoof_ips,omitempty"`

	SendTransport Transport `json:"send_transport"`
	RecvTransport Transport `json:"recv_transport"`

	WG WG `json:"wg"`
}

// Validate checks a config is internally consistent and safe to write. It does
// not contact the network.
func (c *Config) Validate() error {
	c.Name = strings.TrimSpace(c.Name)
	if !ValidName(c.Name) {
		return fmt.Errorf("invalid name %q: use 1-12 chars of a-z, 0-9, -", c.Name)
	}
	if !c.Role.valid() {
		return fmt.Errorf("invalid role %q", c.Role)
	}
	if ip := net.ParseIP(c.PeerIP); ip == nil {
		return fmt.Errorf("peer IP %q is not a valid IP address", c.PeerIP)
	}
	if s := strings.TrimSpace(c.SelfIP); s != "" && net.ParseIP(s) == nil {
		return fmt.Errorf("self IP %q is not a valid IP address", c.SelfIP)
	}
	for _, pair := range []struct {
		name string
		port int
		must bool
	}{
		{"server_port", c.ServerPort, true},
		{"client_port", c.ClientPort, true},
		{"spoof_port", c.SpoofPort, true},
		{"local_port", c.LocalPort, c.Role == RoleLocal},
		{"forward_port", c.ForwardPort, c.Role == RoleRemote},
	} {
		if pair.must && (pair.port < 1 || pair.port > 65535) {
			return fmt.Errorf("%s %d is out of range 1-65535", pair.name, pair.port)
		}
		if !pair.must && pair.port != 0 && (pair.port < 1 || pair.port > 65535) {
			return fmt.Errorf("%s %d is out of range 1-65535", pair.name, pair.port)
		}
	}
	if !c.SendTransport.valid() {
		return fmt.Errorf("invalid send transport %q", c.SendTransport)
	}
	if !c.RecvTransport.valid() {
		return fmt.Errorf("invalid recv transport %q", c.RecvTransport)
	}
	if len(c.SpoofIPs) == 0 {
		return fmt.Errorf("at least one spoof IP is required (run the finder first)")
	}
	seen := map[string]bool{}
	for _, raw := range c.SpoofIPs {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil {
			return fmt.Errorf("spoof IP %q is not a valid IP address", raw)
		}
		if seen[ip.String()] {
			return fmt.Errorf("spoof IP %q is listed twice", raw)
		}
		seen[ip.String()] = true
	}
	for _, raw := range c.PeerSpoofIPs {
		if net.ParseIP(strings.TrimSpace(raw)) == nil {
			return fmt.Errorf("peer spoof IP %q is not a valid IP address", raw)
		}
	}
	return c.WG.validate(c.Role)
}

// SpoofIPFile is the newline-separated pool written for the core's spoof-ip-file.
func (c *Config) SpoofIPFile() []byte {
	ips := make([]string, 0, len(c.SpoofIPs))
	for _, raw := range c.SpoofIPs {
		if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil {
			ips = append(ips, ip.String())
		}
	}
	sort.Strings(ips)
	return []byte(strings.Join(ips, "\n") + "\n")
}

// coreConfig is the JSON the spoof core consumes (spoof run -c core.json). The
// keys follow the documented v3 schema; the exact names live here so a single
// edit tracks any upstream change. Only the fields for the active role are set.
type coreConfig struct {
	Mode          string `json:"mode"`
	Listen        string `json:"listen,omitempty"`      // local: 127.0.0.1:<core_port>
	Remote        string `json:"remote,omitempty"`      // local: server real IP
	RemotePort    int    `json:"remote_port,omitempty"` // local
	RecvPort      int    `json:"recv_port,omitempty"`   // local
	Forward       string `json:"forward,omitempty"`     // remote: 127.0.0.1:<forward_port>
	ClientIP      string `json:"client_ip,omitempty"`   // remote: client real IP
	ClientPort    int    `json:"client_port,omitempty"` // remote
	ListenPort    int    `json:"listen_port,omitempty"` // remote
	SpoofIPFile   string `json:"spoof-ip-file"`         // path to the round-robin pool
	SpoofPort     int    `json:"spoof-port"`            //
	SendTransport string `json:"send-transport"`        //
	RecvTransport string `json:"recv-transport"`        //
}

// CoreConfig projects the config onto the core binary's per-role JSON schema.
func (c *Config) CoreConfig() ([]byte, error) {
	cc := coreConfig{
		Mode:          string(c.Role),
		SpoofIPFile:   SpoofIPFilePath(c.Name),
		SpoofPort:     c.SpoofPort,
		SendTransport: string(c.SendTransport),
		RecvTransport: string(c.RecvTransport),
	}
	switch c.Role {
	case RoleLocal:
		cc.Listen = fmt.Sprintf("127.0.0.1:%d", c.LocalPort)
		cc.Remote = c.PeerIP
		cc.RemotePort = c.ServerPort
		cc.RecvPort = c.ClientPort
	case RoleRemote:
		fwd := c.ForwardPort
		if fwd == 0 {
			fwd = DefaultForwardPort
		}
		cc.Forward = fmt.Sprintf("127.0.0.1:%d", fwd)
		cc.ClientIP = c.PeerIP
		cc.ClientPort = c.ClientPort
		cc.ListenPort = c.ServerPort
	}
	return json.MarshalIndent(cc, "", "  ")
}
