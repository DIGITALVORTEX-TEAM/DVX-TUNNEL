// Package gretls supplies role-specific identities for the paired GRE transport.
package gretls

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"dvx/pkg/crypto"
	"encoding/hex"
	"errors"
	"math/big"
	"time"
)

const DataPort = "35440"
const BenchPort = "35441"

// Each side pins the other role's self-signed leaf. The setup token is a
// shared credential, so possession of the link authorizes both roles.
func identity(token, role string) (tls.Certificate, error) {
	seed := crypto.DeriveSubkey(token, "gre-tls/v1/identity/"+role)
	key := ed25519.NewKeyFromSeed(seed[:])
	name := role + ".dvx.invalid"
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Unix(1577836800, 0), NotAfter: time.Unix(4102444800, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, err
}

func Config(token, role string) (*tls.Config, error) {
	secret, err := hex.DecodeString(token)
	if err != nil || len(secret) != 32 || (role != "iran" && role != "kharej") {
		return nil, errors.New("invalid gre-tls identity")
	}
	peer := "iran"
	if role == "iran" {
		peer = "kharej"
	}
	local, err := identity(token, role)
	if err != nil {
		return nil, err
	}
	remote, err := identity(token, peer)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(remote.Leaf)
	return &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{local},
		ServerName: peer + ".dvx.invalid", RootCAs: pool, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientSessionCache: tls.NewLRUClientSessionCache(16),
	}, nil
}
