package waterwall

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"dvx/pkg/atomicfile"
)

// CoreFile renders core.json for a tunnel working directory.
func CoreFile(c *Config) ([]byte, error) {
	mtu := 1500
	if m := c.ModeInfo(); m.carrier == "faketcp-tun" || m.carrier == "faketcp-bridge" {
		mtu = 1400
	}
	logCh := func(file string) obj { return obj{"loglevel": "WARN", "file": file, "console": true} }
	misc := obj{"ram-profile": "server", "mtu": mtu, "try-enabling-bbr": true}
	if c.Workers > 0 {
		misc["workers"] = c.Workers
	}
	core := obj{
		"log": obj{
			"path": "logs/", "core": logCh("core.log"), "network": logCh("network.log"),
			"dns": logCh("dns.log"), "internal": logCh("internal.log"),
		},
		"misc":    misc,
		"dns":     obj{"domain-strategy": "prefer-ipv4"},
		"configs": []string{"config.json"},
	}
	return json.MarshalIndent(core, "", "  ")
}

// Files returns every file a side needs in dir, keyed by file name.
func Files(c *Config, dir string) (map[string][]byte, error) {
	nf, err := BuildNodes(c, dir)
	if err != nil {
		return nil, err
	}
	cfg, err := json.MarshalIndent(nf, "", "  ")
	if err != nil {
		return nil, err
	}
	core, err := CoreFile(c)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{"core.json": core, "config.json": cfg}
	if needsCert(c.ModeInfo().carrier) {
		out["ca.pem"] = []byte(c.Secrets.CAPEM)
		out["server.pem"] = []byte(c.Secrets.CertPEM)
		out["server.key"] = []byte(c.Secrets.KeyPEM)
	}
	return out, nil
}

// writeDir materializes files into dir with 0600 perms (they hold secrets).
func writeDir(dir string, files map[string][]byte) error {
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	for name, data := range files {
		if err := writeFile0600(filepath.Join(dir, name), data); err != nil {
			return err
		}
	}
	return nil
}

// WriteConfigFiles writes a tunnel's working directory.
func WriteConfigFiles(c *Config) error {
	files, err := Files(c, TunnelDir(c.Name))
	if err != nil {
		return err
	}
	return writeDir(TunnelDir(c.Name), files)
}

// RemoveConfigFiles deletes a tunnel's working directory.
func RemoveConfigFiles(name string) error {
	if !ValidName(name) {
		return fmt.Errorf("invalid tunnel name")
	}
	return os.RemoveAll(TunnelDir(name))
}

func writeFile0600(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	return atomicfile.Replace(name, path)
}

// Store is the on-disk set of configured tunnels (state.json, 0600).
type Store struct {
	mu      sync.Mutex
	tunnels map[string]Config
}

type stateFile struct {
	Version int      `json:"version"`
	Tunnels []Config `json:"tunnels"`
}

// LoadStore reads the state file, or returns an empty store.
func LoadStore() (*Store, error) {
	s := &Store{tunnels: map[string]Config{}}
	raw, err := os.ReadFile(StatePath())
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var sf stateFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		return nil, fmt.Errorf("WaterWall state file is corrupt: %w", err)
	}
	for _, c := range sf.Tunnels {
		s.tunnels[c.Name] = c
	}
	return s, nil
}

// List returns all tunnels sorted by name.
func (s *Store) List() []Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Config, 0, len(s.tunnels))
	for _, c := range s.tunnels {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Get returns one tunnel.
func (s *Store) Get(name string) (Config, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.tunnels[name]
	return c, ok
}

// FreeNet returns the lowest inner-network index no other tunnel uses.
func (s *Store) FreeNet(except string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	used := map[int]bool{}
	for n, c := range s.tunnels {
		if n != except {
			used[c.Net] = true
		}
	}
	for i := 1; i <= 250; i++ {
		if !used[i] {
			return i
		}
	}
	return 0
}

// Conflicts reports another tunnel already listening on one of c's user or
// transport ports on this host.
func (s *Store) Conflicts(c *Config) error {
	mine := hostPorts(c)
	s.mu.Lock()
	defer s.mu.Unlock()
	for n, o := range s.tunnels {
		if n == c.Name {
			continue
		}
		for k := range hostPorts(&o) {
			if mine[k] {
				return fmt.Errorf("port %s is already used by WaterWall tunnel %q", k, n)
			}
		}
	}
	return nil
}

// hostPorts lists the ports a side binds on its public interface.
func hostPorts(c *Config) map[string]bool {
	out := map[string]bool{}
	m := c.ModeInfo()
	if c.Role == RoleIran {
		for _, p := range c.Ports {
			if p.tcp() {
				out[fmt.Sprintf("tcp/%d", p.Port)] = true
			}
			if p.udp() {
				out[fmt.Sprintf("udp/%d", p.Port)] = true
			}
		}
	}
	serverSide := (c.Role == RoleKharej) != c.Reverse
	if m.Root || !serverSide {
		return out
	}
	for _, s := range slots(c) {
		proto := "tcp"
		if m.UDPCarrier || (m.carrier == "relay" && s.proto == "udp") {
			proto = "udp"
		}
		out[fmt.Sprintf("%s/%d", proto, s.tport)] = true
		if slotWidth(m.carrier) == 2 {
			out[fmt.Sprintf("udp/%d", s.tport+1)] = true
		}
	}
	return out
}

// Put validates and persists a tunnel.
func (s *Store) Put(c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tunnels[c.Name] = c
	return s.save()
}

// Delete removes a tunnel.
func (s *Store) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tunnels, name)
	return s.save()
}

func (s *Store) save() error {
	if err := os.MkdirAll(Dir, 0o700); err != nil {
		return err
	}
	sf := stateFile{Version: 1}
	for _, c := range s.tunnels {
		sf.Tunnels = append(sf.Tunnels, c)
	}
	sort.Slice(sf.Tunnels, func(i, j int) bool { return sf.Tunnels[i].Name < sf.Tunnels[j].Name })
	raw, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return err
	}
	return writeFile0600(StatePath(), raw)
}
