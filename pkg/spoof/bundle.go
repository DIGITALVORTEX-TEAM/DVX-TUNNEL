package spoof

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"strings"
)

// BundlePrefix tags a DVX spoof setup bundle. It mirrors the catalog's dvx://
// setup links: paste the string printed on one server into the other to
// auto-configure the peer side.
const BundlePrefix = "spf1_"

// bundlePayload is the peer-provisioning document carried by a spf1_ bundle. It
// describes the OTHER server's side so pasting it there needs no retyping. The
// spoof-IP pools and transports are per direction and already oriented for the
// receiving peer.
type bundlePayload struct {
	V    int    `json:"v"`
	Name string `json:"name"`
	Role Role   `json:"role"` // the role the PASTING server should take
	// PeerIP is the real IP of the server that PRODUCED the bundle.
	PeerIP     string `json:"peer_ip"`
	ServerPort int    `json:"server_port"`
	ClientPort int    `json:"client_port"`

	SpoofIPs      []string  `json:"spoof_ips"`
	SpoofPort     int       `json:"spoof_port"`
	SendTransport Transport `json:"send_transport"`
	RecvTransport Transport `json:"recv_transport"`

	// WGPeerPublicKey is the producing server's WireGuard public key, which the
	// pasting side records as its peer. The pasting side generates its own keys.
	WGPeerPublicKey string `json:"wg_peer_public_key"`
	WGAddress       string `json:"wg_address"` // address the pasting side should take
	WGAllowedIPs    string `json:"wg_allowed_ips"`
	WGListenPort    int    `json:"wg_listen_port,omitempty"`
}

// EncodeBundle produces the spf1_ string to paste on the peer. c is this
// server's own config; the bundle describes the complementary side.
func (c Config) EncodeBundle() (string, error) {
	if err := (&c).Validate(); err != nil {
		return "", err
	}
	peerRole := c.Role.Other()
	p := bundlePayload{
		V:               1,
		Name:            c.Name,
		Role:            peerRole,
		PeerIP:          c.SelfIP, // the pasting side's peer is *us*
		ServerPort:      c.ServerPort,
		ClientPort:      c.ClientPort,
		SpoofIPs:        peerPool(&c),
		SpoofPort:       c.SpoofPort,
		SendTransport:   c.RecvTransport, // mirror: our recv is their send
		RecvTransport:   c.SendTransport,
		WGPeerPublicKey: c.WG.PublicKey,
		WGAllowedIPs:    c.WG.AllowedIPs,
		WGListenPort:    c.WG.ListenPort,
	}
	// The pasting side takes the opposite WireGuard address.
	if peerRole == RoleRemote {
		p.WGAddress = "10.77.0.1/30"
	} else {
		p.WGAddress = "10.77.0.2/30"
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	sum := crc32.ChecksumIEEE(raw)
	framed := fmt.Sprintf("%08x:", sum)
	return BundlePrefix + base64.RawURLEncoding.EncodeToString(append([]byte(framed), raw...)), nil
}

// DecodeBundle parses a spf1_ bundle into a Config for the pasting server. The
// caller must still set PeerIP to the producing server's real IP if the bundle
// did not carry it, and generate local WireGuard keys.
func DecodeBundle(s string) (Config, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, BundlePrefix) {
		return Config{}, fmt.Errorf("not a spoof bundle: must start with %s", BundlePrefix)
	}
	if len(s) > 16384 {
		return Config{}, errors.New("spoof bundle is too long")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, BundlePrefix))
	if err != nil {
		return Config{}, fmt.Errorf("spoof bundle is not valid base64url: %w", err)
	}
	sep := strings.IndexByte(string(raw), ':')
	if sep != 8 {
		return Config{}, errors.New("spoof bundle is malformed (bad checksum frame)")
	}
	var sum uint32
	if _, err := fmt.Sscanf(string(raw[:8]), "%08x", &sum); err != nil {
		return Config{}, errors.New("spoof bundle is malformed (bad checksum)")
	}
	body := raw[sep+1:]
	if crc32.ChecksumIEEE(body) != sum {
		return Config{}, errors.New("spoof bundle is corrupted (checksum mismatch)")
	}
	var p bundlePayload
	if err := json.Unmarshal(body, &p); err != nil {
		return Config{}, fmt.Errorf("spoof bundle payload is invalid: %w", err)
	}
	if p.V != 1 {
		return Config{}, fmt.Errorf("unsupported spoof bundle version %d", p.V)
	}
	c := Config{
		Name:          p.Name,
		Role:          p.Role,
		PeerIP:        p.PeerIP,
		ServerPort:    p.ServerPort,
		ClientPort:    p.ClientPort,
		SpoofIPs:      p.SpoofIPs,
		SpoofPort:     p.SpoofPort,
		SendTransport: p.SendTransport,
		RecvTransport: p.RecvTransport,
		WG: WG{
			PeerPublicKey: p.WGPeerPublicKey,
			Address:       p.WGAddress,
			AllowedIPs:    p.WGAllowedIPs,
			ListenPort:    p.WGListenPort,
			MTU:           DefaultWGMTU,
		},
	}
	// Each side owns its loopback port; fill the pasting side's default.
	switch c.Role {
	case RoleLocal:
		c.LocalPort = DefaultLocalPort
	case RoleRemote:
		c.ForwardPort = DefaultForwardPort
	}
	return c, nil
}

// peerPool is the forging pool the peer should use: its own PeerSpoofIPs if the
// finder found a distinct recv-direction pool, else a copy of our own pool.
func peerPool(c *Config) []string {
	if len(c.PeerSpoofIPs) > 0 {
		return append([]string(nil), c.PeerSpoofIPs...)
	}
	return append([]string(nil), c.SpoofIPs...)
}

// ValidBundle reports whether s is a well-formed spf1_ bundle.
func ValidBundle(s string) bool {
	_, err := DecodeBundle(s)
	return err == nil
}
