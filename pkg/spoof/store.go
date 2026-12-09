package spoof

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"dvx/pkg/atomicfile"
)

// Store is the on-disk set of configured spoof tunnels, persisted as one JSON
// file at StatePath with 0600 perms (it holds WireGuard private keys).
type Store struct {
	mu      sync.Mutex
	tunnels map[string]Config
}

type stateFile struct {
	Version int      `json:"version"`
	Tunnels []Config `json:"tunnels"`
}

// LoadStore reads the state file, returning an empty store if none exists.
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
		return nil, fmt.Errorf("spoof state file is corrupt: %w", err)
	}
	for _, c := range sf.Tunnels {
		s.tunnels[c.Name] = c
	}
	return s, nil
}

// List returns all tunnels, sorted by name.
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

// Get returns one tunnel by name.
func (s *Store) Get(name string) (Config, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.tunnels[name]
	return c, ok
}

// Put validates and persists a tunnel, replacing any of the same name.
func (s *Store) Put(c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tunnels[c.Name] = c
	return s.save()
}

// Delete removes a tunnel by name and persists.
func (s *Store) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tunnels, name)
	return s.save()
}

// save writes the state file atomically at 0600. Caller holds s.mu.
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
	tmp, err := os.CreateTemp(Dir, ".state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	return atomicfile.Replace(tmpName, StatePath())
}

// WriteConfigFiles writes a tunnel's core.json, spoof-IP pool and wg.conf to
// disk with 0600 perms, creating the per-tunnel directory. It is the single
// place that materializes a Config onto the filesystem.
func WriteConfigFiles(c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	dir := TunnelDir(c.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	core, err := c.CoreConfig()
	if err != nil {
		return err
	}
	for _, f := range []struct {
		path string
		data []byte
	}{
		{CoreConfigPath(c.Name), core},
		{SpoofIPFilePath(c.Name), c.SpoofIPFile()},
	} {
		if err := writeFile0600(f.path, f.data); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(WGConfPath(c.Name)), 0o700); err != nil {
		return err
	}
	return writeFile0600(WGConfPath(c.Name), []byte(c.WGQuickConfig()))
}

func writeFile0600(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	return atomicfile.Replace(tmpName, path)
}

// RemoveConfigFiles deletes a tunnel's on-disk config directory and wg.conf.
func RemoveConfigFiles(name string) error {
	_ = os.Remove(WGConfPath(name))
	return os.RemoveAll(TunnelDir(name))
}
