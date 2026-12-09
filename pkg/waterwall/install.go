package waterwall

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"dvx/pkg/atomicfile"
)

type asset struct {
	File   string // release asset filename (a zip)
	SHA256 string // lowercase hex sha256 of the zip
}

// Release pins an exact WaterWall release. Bumping the core is a one-struct
// edit: change Version and every digest together.
type Release struct {
	Version string
	BaseURL string
	Assets  map[string]asset // keyed by GOARCH, plus "amd64-old" for CPUs without AVX2
}

// pinnedRelease is the sha256-pinned radkesvat/WaterWall core DVX installs.
// MPL-2.0; see NOTICE. Digests are the GitHub release asset sha256 for v1.6.2,
// verified 2026-12.
var pinnedRelease = Release{
	Version: "v1.6.2",
	BaseURL: "https://github.com/radkesvat/WaterWall/releases/download",
	Assets: map[string]asset{
		"amd64":     {File: "Waterwall-linux-gcc-x64.zip", SHA256: "00a0ca152c1da92686ef65dc1c9f1bf365d2087c68326bf869b29c5666f78d73"},
		"amd64-old": {File: "Waterwall-linux-gcc-x64-old-cpu.zip", SHA256: "9a5fd1c10961ceae6a3347ff7927a629f6d75619033213b4aa763dae1ec1cfe3"},
		"arm64":     {File: "Waterwall-linux-gcc-arm64.zip", SHA256: "cd261fa36e9daaeac14c00bd828cf0478ff93bf3cab79f7e3327b5cb0357684f"},
	},
}

var httpClient = &http.Client{Timeout: 5 * time.Minute}

// cpuInfoPath is read to pick the old-CPU build; a variable for tests.
var cpuInfoPath = "/proc/cpuinfo"

// maxCoreSize bounds the extracted executable (the packed build is ~10 MB).
const maxCoreSize = 256 << 20

// PinnedVersion is the core release DVX installs.
func PinnedVersion() string { return pinnedRelease.Version }

func versionMarker() string { return filepath.Join(BinDir, "waterwall.version") }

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

// NeedsInstall reports whether the pinned core is not installed yet.
func NeedsInstall() bool {
	v, ok := Installed()
	return !ok || v != pinnedRelease.Version
}

// hostHasAVX2 reports whether the CPU advertises AVX2; without it the
// old-CPU build is used.
func hostHasAVX2() bool {
	raw, err := os.ReadFile(cpuInfoPath)
	if err != nil {
		return true
	}
	for _, ln := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(ln, "flags") {
			return strings.Contains(" "+ln+" ", " avx2 ")
		}
	}
	return true
}

func assetForHost() (asset, error) {
	key := runtime.GOARCH
	if key == "amd64" && !hostHasAVX2() {
		key = "amd64-old"
	}
	a, ok := pinnedRelease.Assets[key]
	if !ok {
		return asset{}, fmt.Errorf("WaterWall has no pinned build for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	return a, nil
}

// Install downloads the pinned core zip, verifies its sha256, extracts the
// executable and installs it atomically. The previous binary is kept as
// waterwall.prev; if the new one fails to start the caller can Rollback.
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
	zipPath, err := download(ctx, url)
	if err != nil {
		return err
	}
	defer os.Remove(zipPath)
	sum, err := sha256File(zipPath)
	if err != nil {
		return err
	}
	if sum != strings.ToLower(a.SHA256) {
		return fmt.Errorf("WaterWall checksum mismatch: got %s, want %s (refusing to install)", sum, a.SHA256)
	}
	bin, err := extractCore(zipPath)
	if err != nil {
		return err
	}
	defer os.Remove(bin)
	if err := os.Chmod(bin, 0o755); err != nil {
		return err
	}
	if _, err := os.Stat(CorePath()); err == nil {
		_ = atomicfile.Replace(CorePath(), corePrevPath())
	}
	if err := atomicfile.Replace(bin, CorePath()); err != nil {
		return fmt.Errorf("install WaterWall: %w", err)
	}
	if err := checkCoreStarts(ctx); err != nil {
		if rerr := Rollback(); rerr == nil {
			return fmt.Errorf("new WaterWall core failed to start, rolled back: %w", err)
		}
		_ = os.Remove(CorePath())
		return fmt.Errorf("new WaterWall core failed to start: %w", err)
	}
	return os.WriteFile(versionMarker(), []byte(pinnedRelease.Version+"\n"), 0o644)
}

// checkCoreStarts runs the core against an invalid config path: a working
// packed loader prints a config error and exits; a broken one fails to exec.
var checkCoreStarts = func(ctx context.Context) error {
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := Run(cctx, CorePath(), "--config:/nonexistent/dvx-probe.json")
	var execErr *os.PathError
	if errors.As(err, &execErr) {
		return err
	}
	if cctx.Err() != nil {
		return errors.New("core did not exit within 15s")
	}
	if strings.Contains(out, "Exec format error") || strings.Contains(out, "Illegal instruction") {
		return errors.New(strings.TrimSpace(out))
	}
	return nil
}

// extractCore copies the WaterWall executable out of the verified zip.
func extractCore(zipPath string) (string, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", fmt.Errorf("open WaterWall archive: %w", err)
	}
	defer zr.Close()
	var entry *zip.File
	for _, f := range zr.File {
		base := strings.ToLower(path.Base(f.Name))
		if !f.FileInfo().IsDir() && (base == "waterwall" || base == "waterwall.elf") {
			entry = f
			break
		}
	}
	if entry == nil {
		return "", errors.New("WaterWall archive has no executable")
	}
	if entry.UncompressedSize64 > maxCoreSize {
		return "", errors.New("WaterWall executable in archive is too large")
	}
	rc, err := entry.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()
	out, err := os.CreateTemp(BinDir, ".waterwall-bin-*")
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(out, io.LimitReader(rc, maxCoreSize)); err != nil {
		out.Close()
		os.Remove(out.Name())
		return "", err
	}
	if err := out.Close(); err != nil {
		os.Remove(out.Name())
		return "", err
	}
	return out.Name(), nil
}

// Rollback restores the previous core binary.
func Rollback() error {
	if _, err := os.Stat(corePrevPath()); err != nil {
		return errors.New("no previous WaterWall core to roll back to")
	}
	if err := atomicfile.Replace(corePrevPath(), CorePath()); err != nil {
		return err
	}
	_ = os.Remove(versionMarker())
	return nil
}

func download(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download WaterWall: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download WaterWall: HTTP %d", resp.StatusCode)
	}
	f, err := os.CreateTemp(BinDir, ".waterwall-dl-*")
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(f, io.LimitReader(resp.Body, maxCoreSize)); err != nil {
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

func sha256File(p string) (string, error) {
	f, err := os.Open(p)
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
