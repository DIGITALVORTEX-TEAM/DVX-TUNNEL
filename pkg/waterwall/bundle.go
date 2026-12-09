package waterwall

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"strings"
)

// BundlePrefix tags a WaterWall setup bundle. Paste the bundle printed on one
// server into the other server's panel to create the matching side. It carries
// the tunnel's shared secrets, so it must only be moved between your servers.
const BundlePrefix = "wwt1_"

// EncodeBundle returns the bundle for the peer of c.
func (c Config) EncodeBundle() (string, error) {
	if err := c.Validate(); err != nil {
		return "", err
	}
	peer := c
	peer.Role = c.Role.Other()
	return encodeFramed(BundlePrefix, peer)
}

// DecodeBundle parses a bundle into the config the pasting server should run.
func DecodeBundle(s string) (Config, error) {
	var c Config
	if err := decodeFramed(BundlePrefix, s, &c); err != nil {
		return c, err
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		return c, fmt.Errorf("bundle is not a valid tunnel: %w", err)
	}
	return c, nil
}

func encodeFramed(prefix string, v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	framed := fmt.Sprintf("%08x:", crc32.ChecksumIEEE(raw))
	return prefix + base64.RawURLEncoding.EncodeToString(append([]byte(framed), raw...)), nil
}

func decodeFramed(prefix, s string, v any) error {
	s = strings.Join(strings.Fields(s), "")
	if !strings.HasPrefix(s, prefix) {
		return fmt.Errorf("not a %s… string", prefix)
	}
	if len(s) > 256<<10 {
		return errors.New("bundle is too large")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, prefix))
	if err != nil || len(raw) < 10 || raw[8] != ':' {
		return errors.New("bundle is damaged; copy it again")
	}
	var sum uint32
	if _, err := fmt.Sscanf(string(raw[:8]), "%08x", &sum); err != nil || sum != crc32.ChecksumIEEE(raw[9:]) {
		return errors.New("bundle checksum mismatch; copy it again")
	}
	if err := json.Unmarshal(raw[9:], v); err != nil {
		return errors.New("bundle content is invalid")
	}
	return nil
}
