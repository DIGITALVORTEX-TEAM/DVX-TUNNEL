package spoof

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// WG holds the WireGuard material and addressing for one side of a spoof tunnel.
// The core pipe is unencrypted; WireGuard on top provides confidentiality and a
// stable interface. The local side dials the server over the loopback core port.
type WG struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
	// PeerPublicKey is the other side's WireGuard public key.
	PeerPublicKey string `json:"peer_public_key"`
	// Address is this side's tunnel IP with CIDR, e.g. 10.77.0.1/30.
	Address string `json:"address"`
	// AllowedIPs routed to the peer, comma-separated.
	AllowedIPs string `json:"allowed_ips"`
	// ListenPort is the WireGuard UDP port (remote side listens; local side 0).
	ListenPort int `json:"listen_port,omitempty"`
	// MTU for the WireGuard interface.
	MTU int `json:"mtu,omitempty"`
}

// DefaultWG returns a keypair-less WG block with sane addressing for a role.
// Local gets 10.77.0.2/30, remote 10.77.0.1/30; the remote listens, the local
// dials it over loopback (its Endpoint is set when the core config is known).
func DefaultWG(role Role, forwardPort int) WG {
	w := WG{MTU: DefaultWGMTU, AllowedIPs: "0.0.0.0/0, ::/0"}
	if role == RoleRemote {
		w.Address = "10.77.0.1/30"
		w.ListenPort = forwardPort
		w.AllowedIPs = "10.77.0.2/32"
	} else {
		w.Address = "10.77.0.2/30"
	}
	return w
}

func (w *WG) validate(role Role) error {
	if err := checkKey(w.PrivateKey, "private key"); err != nil {
		return err
	}
	if err := checkKey(w.PublicKey, "public key"); err != nil {
		return err
	}
	if err := checkKey(w.PeerPublicKey, "peer public key"); err != nil {
		return err
	}
	if _, _, err := net.ParseCIDR(strings.TrimSpace(w.Address)); err != nil {
		return fmt.Errorf("wireguard address %q is not valid CIDR", w.Address)
	}
	if strings.TrimSpace(w.AllowedIPs) == "" {
		return fmt.Errorf("wireguard allowed IPs are required")
	}
	for _, a := range strings.Split(w.AllowedIPs, ",") {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(a)); err != nil {
			return fmt.Errorf("wireguard allowed IP %q is not valid CIDR", a)
		}
	}
	if role == RoleRemote && (w.ListenPort < 1 || w.ListenPort > 65535) {
		return fmt.Errorf("wireguard listen port %d is out of range", w.ListenPort)
	}
	return nil
}

func checkKey(k, what string) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k))
	if err != nil || len(raw) != 32 {
		return fmt.Errorf("wireguard %s is not a 32-byte base64 key", what)
	}
	return nil
}

// Keypair is a WireGuard X25519 keypair, base64-encoded as WireGuard expects.
type Keypair struct {
	PrivateKey string
	PublicKey  string
}

// GenerateKeypair makes a WireGuard-compatible Curve25519 keypair in Go, so DVX
// does not depend on the wg(8) binary being present to create one.
func GenerateKeypair() (Keypair, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return Keypair{}, err
	}
	// Clamp per RFC 7748 / WireGuard.
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return Keypair{}, err
	}
	return Keypair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv[:]),
		PublicKey:  base64.StdEncoding.EncodeToString(pub),
	}, nil
}

// WGQuickConfig renders the wg-quick config for this side. The local side points
// its single peer Endpoint at the loopback core port, so WireGuard traffic flows
// through the spoof pipe; the remote side listens and accepts the local peer.
func (c *Config) WGQuickConfig() string {
	var b strings.Builder
	b.WriteString("# Managed by DVX spoof engine — do not edit by hand.\n")
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", strings.TrimSpace(c.WG.PrivateKey))
	fmt.Fprintf(&b, "Address = %s\n", strings.TrimSpace(c.WG.Address))
	if c.WG.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", c.WG.MTU)
	}
	if c.Role == RoleRemote && c.WG.ListenPort > 0 {
		fmt.Fprintf(&b, "ListenPort = %d\n", c.WG.ListenPort)
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", strings.TrimSpace(c.WG.PeerPublicKey))
	fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.TrimSpace(c.WG.AllowedIPs))
	if c.Role == RoleLocal {
		// Reach the remote's WireGuard listener through the local core pipe: the
		// local core listens on 127.0.0.1:LocalPort and carries this to the server.
		fmt.Fprintf(&b, "Endpoint = 127.0.0.1:%d\n", c.LocalPort)
		fmt.Fprintf(&b, "PersistentKeepalive = 25\n")
	}
	return b.String()
}
