package waterwall

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

// Role is which side of the Iran↔Kharej pair this server is.
type Role string

const (
	RoleIran   Role = "iran"   // user entry
	RoleKharej Role = "kharej" // service exit
)

// Other returns the opposite role.
func (r Role) Other() Role {
	if r == RoleIran {
		return RoleKharej
	}
	return RoleIran
}

// Port is one forwarded port: users connect to Iran:Port and reach
// TargetHost:Target on Kharej.
type Port struct {
	Port   int    `json:"port"`
	Target int    `json:"target,omitempty"` // default: Port
	Proto  string `json:"proto"`            // tcp | udp | both
}

func (p Port) target() int {
	if p.Target > 0 {
		return p.Target
	}
	return p.Port
}

func (p Port) tcp() bool { return p.Proto == "tcp" || p.Proto == "both" }
func (p Port) udp() bool { return p.Proto == "udp" || p.Proto == "both" }

// Secrets are generated once on the server that creates a tunnel and travel to
// the peer inside the setup bundle.
type Secrets struct {
	Password     string `json:"password"`               // Encryption/Reality/FakeTCP shared secret
	ReverseKey   string `json:"reverse_key,omitempty"`  // ReverseClient handshake XOR secret
	WSPath       string `json:"ws_path,omitempty"`      // WebSocket / HTTP2 path
	CAPEM        string `json:"ca_pem,omitempty"`       // trust root for QUIC verification
	CertPEM      string `json:"cert_pem,omitempty"`     // leaf + CA chain for TLS/QUIC servers
	KeyPEM       string `json:"key_pem,omitempty"`      // leaf private key
	WGIranPriv   string `json:"wg_iran_priv,omitempty"` // WireGuard keys
	WGIranPub    string `json:"wg_iran_pub,omitempty"`
	WGKharejPriv string `json:"wg_kharej_priv,omitempty"`
	WGKharejPub  string `json:"wg_kharej_pub,omitempty"`
}

// Config is one WaterWall tunnel side. Both sides share every field except
// Role, so the setup bundle is the same document with the role flipped.
type Config struct {
	Name          string  `json:"name"`
	Mode          string  `json:"mode"`
	Role          Role    `json:"role"`
	Reverse       bool    `json:"reverse"`
	Mux           bool    `json:"mux"`
	MuxConns      int     `json:"mux_conns,omitempty"` // Mux parents per worker
	IranIP        string  `json:"iran_ip"`
	KharejIP      string  `json:"kharej_ip"`
	Ports         []Port  `json:"ports"`
	TargetHost    string  `json:"target_host,omitempty"` // Kharej destination host, default 127.0.0.1
	TransportPort int     `json:"transport_port"`        // first inter-server port
	Net           int     `json:"net,omitempty"`         // inner /24 index for packet modes (1..250)
	VisitorSNI    string  `json:"visitor_sni,omitempty"` // Reality: real site name
	Workers       int     `json:"workers,omitempty"`
	Secrets       Secrets `json:"secrets"`
	CreatedAt     int64   `json:"created_at,omitempty"`
}

// tlsName is the DNS name in DVX-generated certificates.
const tlsName = "edge.dvx-waterwall.internal"

// DefaultVisitorSNI is the Reality cover site used when none is given.
const DefaultVisitorSNI = "www.speedtest.net"

// ModeInfo returns the config's mode.
func (c *Config) ModeInfo() Mode {
	m, _ := LookupMode(c.Mode)
	return m
}

func (c *Config) targetHost() string {
	if c.TargetHost == "" {
		return "127.0.0.1"
	}
	return c.TargetHost
}

func validIPv4(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	return ip != nil && ip.To4() != nil && !ip.IsUnspecified() && !ip.IsMulticast()
}

// Normalize fills defaults and drops options the mode does not support.
func (c *Config) Normalize() {
	m := c.ModeInfo()
	if !m.Reverse {
		c.Reverse = false
	}
	if !m.Mux {
		c.Mux = false
	}
	if c.Mux && c.MuxConns <= 0 {
		c.MuxConns = 2
	}
	if !c.Mux {
		c.MuxConns = 0
	}
	if c.TransportPort == 0 {
		c.TransportPort = 8443
	}
	if m.carrier == "reality" && c.VisitorSNI == "" {
		c.VisitorSNI = DefaultVisitorSNI
	}
	for i := range c.Ports {
		c.Ports[i].Proto = strings.ToLower(strings.TrimSpace(c.Ports[i].Proto))
		if c.Ports[i].Proto == "" {
			c.Ports[i].Proto = "tcp"
		}
	}
	if c.CreatedAt == 0 {
		c.CreatedAt = time.Now().Unix()
	}
}

// Validate checks a config is complete and coherent for its mode.
func (c *Config) Validate() error {
	if !ValidName(c.Name) {
		return errors.New("name must be 1–12 chars: lowercase letters, digits, dashes")
	}
	m, ok := LookupMode(c.Mode)
	if !ok {
		return fmt.Errorf("unknown mode %q", c.Mode)
	}
	if c.Role != RoleIran && c.Role != RoleKharej {
		return errors.New("role must be iran or kharej")
	}
	if !validIPv4(c.IranIP) || !validIPv4(c.KharejIP) {
		return errors.New("enter the public IPv4 of both the Iran and the Kharej server")
	}
	if c.IranIP == c.KharejIP {
		return errors.New("the Iran and Kharej IPs must differ")
	}
	if len(c.Ports) == 0 {
		return errors.New("add at least one port to forward")
	}
	if len(c.Ports) > 32 {
		return errors.New("at most 32 port mappings per tunnel")
	}
	seen := map[string]bool{}
	for _, p := range c.Ports {
		if p.Port < 1 || p.Port > 65535 || p.target() < 1 || p.target() > 65535 {
			return fmt.Errorf("port %d is out of range", p.Port)
		}
		if p.Proto != "tcp" && p.Proto != "udp" && p.Proto != "both" {
			return fmt.Errorf("port %d: protocol must be tcp, udp or both", p.Port)
		}
		if m.TCPOnly && p.udp() {
			return fmt.Errorf("%s carries TCP only; set port %d to tcp", m.Name, p.Port)
		}
		for _, proto := range []string{"tcp", "udp"} {
			if (proto == "tcp" && p.tcp()) || (proto == "udp" && p.udp()) {
				k := fmt.Sprintf("%s/%d", proto, p.Port)
				if seen[k] {
					return fmt.Errorf("port %s is listed twice", k)
				}
				seen[k] = true
			}
		}
	}
	if m.SinglePort && len(c.Ports) != 1 {
		return fmt.Errorf("%s forwards exactly one TCP port", m.Name)
	}
	if c.TransportPort < 1 || c.TransportPort+transportSpan(c) > 65535 {
		return errors.New("transport port is out of range")
	}
	if c.TargetHost != "" && net.ParseIP(c.TargetHost) == nil {
		return errors.New("target host must be an IP address")
	}
	if m.Root && (c.Net < 1 || c.Net > 250) {
		return errors.New("packet tunnels need an inner network index 1–250")
	}
	if c.Mux && (c.MuxConns < 1 || c.MuxConns > 64) {
		return errors.New("Mux connections per worker must be 1–64")
	}
	if c.Workers < 0 || c.Workers > 64 {
		return errors.New("workers must be 0 (auto) to 64")
	}
	if m.carrier == "reality" && !validHostname(c.VisitorSNI) {
		return errors.New("Reality needs a real website name, e.g. www.speedtest.net")
	}
	return c.Secrets.validate(m)
}

func validHostname(s string) bool {
	if len(s) < 3 || len(s) > 253 || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		if !(r == '.' || r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return strings.Contains(s, ".")
}

func (s Secrets) validate(m Mode) error {
	if len(s.Password) < 16 || len(s.Password) > 32 {
		return errors.New("tunnel password must be 16–32 characters")
	}
	if needsCert(m.carrier) && (s.CertPEM == "" || s.KeyPEM == "" || s.CAPEM == "") {
		return errors.New("missing generated certificate; recreate the tunnel")
	}
	if m.carrier == "wireguard" && (s.WGIranPriv == "" || s.WGIranPub == "" || s.WGKharejPriv == "" || s.WGKharejPub == "") {
		return errors.New("missing WireGuard keys; recreate the tunnel")
	}
	return nil
}

func needsCert(carrier string) bool {
	switch carrier {
	case "tls", "ws-tls", "h2-tls", "quic", "kcp-tls", "rtmps", "stripe-tls", "hd-tls-kcp", "hd-kcp-tls", "hd-tls-quic":
		return true
	}
	return false
}

// NewSecrets generates every secret the mode needs.
func NewSecrets(mode string) (Secrets, error) {
	m, ok := LookupMode(mode)
	if !ok {
		return Secrets{}, fmt.Errorf("unknown mode %q", mode)
	}
	var s Secrets
	var err error
	if s.Password, err = randHex(16); err != nil {
		return s, err
	}
	if s.ReverseKey, err = randHex(16); err != nil {
		return s, err
	}
	if p, err := randHex(6); err == nil {
		s.WSPath = "/" + p
	}
	if needsCert(m.carrier) {
		if s.CAPEM, s.CertPEM, s.KeyPEM, err = GenerateCert(); err != nil {
			return s, err
		}
	}
	if m.carrier == "wireguard" {
		if s.WGIranPriv, s.WGIranPub, err = wgKeypair(); err != nil {
			return s, err
		}
		if s.WGKharejPriv, s.WGKharejPub, err = wgKeypair(); err != nil {
			return s, err
		}
	}
	return s, nil
}

func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func wgKeypair() (priv, pub string, err error) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", "", err
	}
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
	p, err := curve25519.X25519(k[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k[:]), base64.StdEncoding.EncodeToString(p), nil
}

// GenerateCert makes a private CA and a leaf for tlsName signed by it. The CA
// PEM is the QUIC trust root; the leaf+CA chain and key go to the TLS server.
func GenerateCert() (caPEM, chainPEM, keyPEM string, err error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return
	}
	now := time.Now().Add(-time.Hour)
	serial := func() *big.Int {
		n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
		return n
	}
	caTpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "DVX WaterWall CA"},
		NotBefore:             now,
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		return
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return
	}
	leafTpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: tlsName},
		DNSNames:     []string{tlsName},
		NotBefore:    now,
		NotAfter:     now.AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return
	}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	leaf := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return ca, leaf + ca, key, nil
}
