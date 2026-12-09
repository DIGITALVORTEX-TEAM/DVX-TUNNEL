package spoof

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"dvx/pkg/atomicfile"
)

// asset is one architecture's pinned release binary.
type asset struct {
	File   string // release asset filename
	SHA256 string // lowercase hex sha256 of the asset
}

// Release pins an exact spoof core release. Bumping to a new core version is a
// one-struct edit: change Version and the per-arch digests together.
type Release struct {
	Version string
	BaseURL string           // release download base, no trailing slash
	Assets  map[string]asset // keyed by GOARCH (amd64, arm64)
}

// pinnedRelease is the sha256-pinned ParsaKSH/spoof-tunnel core DVX installs.
// Apache-2.0; see NOTICE. Digests are the GitHub release asset sha256 for
// v3.0.2, verified 2026-12.
var pinnedRelease = Release{
	Version: "v3.0.2",
	BaseURL: "https://github.com/ParsaKSH/spoof-tunnel/releases/download",
	Assets: map[string]asset{
		"amd64": {File: "spoof-linux-amd64", SHA256: "a8dfe9e838ad5655b467765eae6f374e5f63af31bf2dded9aab295815fbcabf8"},
		"arm64": {File: "spoof-linux-arm64", SHA256: "caf08b3960d4eea72910fb0613a8893560a41f5b2f2e18f9a6c595c9ad7ea16c"},
	},
}

// httpClient fetches the core; a variable so tests can point it at a stub.
var httpClient = &http.Client{Timeout: 5 * time.Minute}

// PinnedVersion is the core release DVX installs.
func PinnedVersion() string { return pinnedRelease.Version }

// versionMarker records the installed core version next to the binary.
func versionMarker() string { return filepath.Join(BinDir, "spoof.version") }

// Installed reports the installed core version, or ("", false) if absent.
func Installed() (string, bool) {
	if _, err := os.Stat(CorePath()); err != nil {
		return "", false
	}
	v, err := os.ReadFile(versionMarker())
	if err != nil {
		return "unknown", true
	}
	return strings.TrimSpace(string(v)), true
}

// NeedsInstall reports whether the pinned core is not yet installed.
func NeedsInstall() bool {
	v, ok := Installed()
	return !ok || v != pinnedRelease.Version
}

// assetForHost returns the pinned asset for the running architecture.
func assetForHost() (asset, error) {
	a, ok := pinnedRelease.Assets[runtime.GOARCH]
	if !ok {
		return asset{}, fmt.Errorf("spoof core has no pinned build for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	return a, nil
}

// Install downloads the pinned core, verifies its sha256, and installs it
// atomically to CorePath. It fails closed on any mismatch and keeps the previous
// binary as spoof.prev for Rollback. A no-op if the pinned version is already in.
func Install(ctx context.Context) error {
	if !NeedsInstall() {
		return nil
	}
	a, err := assetForHost()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(BinDir, 0o755); err != nil {
		return err
	}
	url := pinnedRelease.BaseURL + "/" + pinnedRelease.Version + "/" + a.File
	tmp, err := download(ctx, url)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)

	sum, err := sha256File(tmp)
	if err != nil {
		return err
	}
	if sum != strings.ToLower(a.SHA256) {
		return fmt.Errorf("spoof core checksum mismatch: got %s, want %s (refusing to install)", sum, a.SHA256)
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	// Keep the current binary for rollback, then swap the new one in.
	if _, err := os.Stat(CorePath()); err == nil {
		_ = atomicfile.Replace(CorePath(), corePrevPath())
	}
	if err := atomicfile.Replace(tmp, CorePath()); err != nil {
		return fmt.Errorf("install spoof core: %w", err)
	}
	if err := os.WriteFile(versionMarker(), []byte(pinnedRelease.Version+"\n"), 0o644); err != nil {
		return err
	}
	return nil
}

// Rollback restores the previous core binary after a failed update. It fails if
// there is no saved previous binary.
func Rollback() error {
	if _, err := os.Stat(corePrevPath()); err != nil {
		return fmt.Errorf("no previous spoof core to roll back to")
	}
	if err := atomicfile.Replace(corePrevPath(), CorePath()); err != nil {
		return err
	}
	_ = os.Remove(versionMarker())
	return nil
}

// download streams url to a temp file in BinDir and returns its path.
func download(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download spoof core: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download spoof core: HTTP %d", resp.StatusCode)
	}
	f, err := os.CreateTemp(BinDir, ".spoof-dl-*")
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// sha256File returns the lowercase hex sha256 of a file.
func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
