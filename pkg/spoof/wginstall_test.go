package spoof

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
)

// fakeHost simulates a server: which binaries exist, whether the module is
// loaded, and what each command does.
type fakeHost struct {
	bins   map[string]bool
	module bool
	euid   int
	calls  []string
	fail   map[string]bool // command prefix -> fail
	// installs wg + wg-quick when the install step runs; loads the module on modprobe
	installWorks, modprobeWorks bool
}

func (h *fakeHost) use(t *testing.T) {
	oldRun, oldLook, oldStat, oldEuid := Run, wgLookPath, wgStat, wgEuid
	t.Cleanup(func() { Run, wgLookPath, wgStat, wgEuid = oldRun, oldLook, oldStat, oldEuid })
	wgEuid = func() int { return h.euid }
	wgLookPath = func(name string) (string, error) {
		if h.bins[name] {
			return "/usr/bin/" + name, nil
		}
		return "", errors.New("not found")
	}
	wgStat = func(string) (os.FileInfo, error) {
		if h.module {
			return nil, nil
		}
		return nil, fs.ErrNotExist
	}
	Run = func(ctx context.Context, name string, args ...string) (string, error) {
		cmd := strings.TrimSpace(name + " " + strings.Join(args, " "))
		h.calls = append(h.calls, cmd)
		for prefix := range h.fail {
			if strings.HasPrefix(cmd, prefix) {
				return "E: something broke\n", errors.New("exit status 100")
			}
		}
		if strings.Contains(cmd, "wireguard-tools") && h.installWorks {
			h.bins["wg"], h.bins["wg-quick"] = true, true
		}
		if cmd == "modprobe wireguard" && h.modprobeWorks {
			h.module = true
		}
		return "", nil
	}
}

func TestInstallWireGuardAptAndModule(t *testing.T) {
	h := &fakeHost{bins: map[string]bool{"apt-get": true}, installWorks: true, modprobeWorks: true}
	h.use(t)
	st, err := InstallWireGuard(context.Background())
	if err != nil || !st.Ready() {
		t.Fatalf("st=%+v err=%v", st, err)
	}
	want := "env DEBIAN_FRONTEND=noninteractive apt-get update -qq|env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends wireguard-tools|modprobe wireguard"
	if got := strings.Join(h.calls, "|"); got != want {
		t.Fatalf("calls:\n%s\nwant:\n%s", got, want)
	}
}

func TestInstallWireGuardAptUpdateFailureIsTolerated(t *testing.T) {
	h := &fakeHost{bins: map[string]bool{"apt-get": true}, module: true, installWorks: true,
		fail: map[string]bool{"env DEBIAN_FRONTEND=noninteractive apt-get update": true}}
	h.use(t)
	if _, err := InstallWireGuard(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestInstallWireGuardAlreadyPresentRunsNothing(t *testing.T) {
	h := &fakeHost{bins: map[string]bool{"wg": true, "wg-quick": true}, module: true, euid: 1000}
	h.use(t)
	if _, err := InstallWireGuard(context.Background()); err != nil || len(h.calls) != 0 {
		t.Fatalf("err=%v calls=%v", err, h.calls)
	}
}

func TestInstallWireGuardFailures(t *testing.T) {
	cases := []struct {
		name string
		h    *fakeHost
		want string
	}{
		{"not root", &fakeHost{bins: map[string]bool{"apt-get": true}, euid: 1000}, "needs root"},
		{"no package manager", &fakeHost{bins: map[string]bool{}}, "no supported package manager"},
		{"install fails", &fakeHost{bins: map[string]bool{"dnf": true}, fail: map[string]bool{"dnf install": true}}, "dnf failed: E: something broke"},
		{"package lacks binaries", &fakeHost{bins: map[string]bool{"apk": true}}, "still missing"},
		{"old kernel", &fakeHost{bins: map[string]bool{"wg": true, "wg-quick": true}}, "no WireGuard module"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.h.use(t)
			_, err := InstallWireGuard(context.Background())
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestInstallWireGuardRefusesConcurrentRun(t *testing.T) {
	wgInstallMu.Lock()
	defer wgInstallMu.Unlock()
	if _, err := InstallWireGuard(context.Background()); !errors.Is(err, ErrWireGuardBusy) {
		t.Fatalf("err = %v", err)
	}
}

func TestUpExplainsMissingWireGuard(t *testing.T) {
	h := &fakeHost{bins: map[string]bool{}, fail: map[string]bool{"systemctl enable --now wg-quick@": true}}
	h.use(t)
	err := Up(context.Background(), "t1")
	if err == nil || !strings.Contains(err.Error(), "dvx spoof install-wg") {
		t.Fatalf("err = %v", err)
	}
}
