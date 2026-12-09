package webpanel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"time"

	"dvx/pkg/spoof"
)

// spoofForm is the panel's Spoof-tab payload. The handlers project it onto a
// full spoof.Config, filling WireGuard addressing and loopback ports by role.
type spoofForm struct {
	Name          string   `json:"name"`
	Role          string   `json:"role"`
	PeerIP        string   `json:"peer_ip"`
	SelfIP        string   `json:"self_ip"`
	ServerPort    int      `json:"server_port"`
	ClientPort    int      `json:"client_port"`
	SpoofPort     int      `json:"spoof_port"`
	SendTransport string   `json:"send_transport"`
	RecvTransport string   `json:"recv_transport"`
	WGPrivate     string   `json:"wg_private"`
	WGPublic      string   `json:"wg_public"`
	WGPeerPublic  string   `json:"wg_peer_public"`
	SpoofIPs      []string `json:"spoof_ips"`
	PeerSpoofIPs  []string `json:"peer_spoof_ips"`
	Candidates    []string `json:"candidates"`
	MaxLoss       float64  `json:"max_loss"`
	TopN          int      `json:"top_n"`
}

func (f spoofForm) toConfig() spoof.Config {
	role := spoof.Role(f.Role)
	c := spoof.Config{
		Name: f.Name, Role: role, PeerIP: f.PeerIP, SelfIP: f.SelfIP,
		ServerPort: f.ServerPort, ClientPort: f.ClientPort, SpoofPort: f.SpoofPort,
		SpoofIPs: f.SpoofIPs, PeerSpoofIPs: f.PeerSpoofIPs,
		SendTransport: spoof.Transport(f.SendTransport), RecvTransport: spoof.Transport(f.RecvTransport),
		WG: spoof.DefaultWG(role, spoof.DefaultForwardPort),
	}
	c.WG.PrivateKey, c.WG.PublicKey, c.WG.PeerPublicKey = f.WGPrivate, f.WGPublic, f.WGPeerPublic
	if role == spoof.RoleLocal {
		c.LocalPort = spoof.DefaultLocalPort
	} else {
		c.ForwardPort = spoof.DefaultForwardPort
	}
	return c
}

func readSpoofForm(r *http.Request) (spoofForm, error) {
	var f spoofForm
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return f, errors.New("invalid request body")
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return f, errors.New("invalid JSON")
	}
	return f, nil
}

// handleSpoofOverview reports preflight state and configured tunnels + status.
func (s *Server) handleSpoofOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	version, installed := spoof.Installed()
	wg := spoof.WireGuardStatus()
	resp := map[string]any{
		"root":           os.Geteuid() == 0,
		"wg_present":     wg.Tools,
		"wg_module":      wg.Module,
		"core_installed": installed,
		"core_version":   version,
		"core_update":    installed && spoof.NeedsInstall(),
		"pinned_version": spoof.PinnedVersion(),
	}
	st, err := spoof.LoadStore()
	tunnels := []map[string]any{}
	if err == nil {
		for _, c := range st.List() {
			status := spoof.GetStatus(ctx, c.Name)
			tunnels = append(tunnels, map[string]any{
				"name": c.Name, "role": c.Role, "peer_ip": c.PeerIP,
				"up": status.Up, "core_active": status.CoreActive, "wg_active": status.WGActive,
				"last_handshake": status.LastHandshake, "rx_bytes": status.RxBytes, "tx_bytes": status.TxBytes,
			})
		}
	}
	resp["tunnels"] = tunnels
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSpoofInstall(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := spoof.Install(ctx); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": spoof.PinnedVersion()})
}

// handleSpoofWireGuardInstall installs wireguard-tools and loads the kernel
// module, on request only (the panel asks for confirmation first).
func (s *Server) handleSpoofWireGuardInstall(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Minute)
	defer cancel()
	st, err := spoof.InstallWireGuard(ctx)
	if errors.Is(err, spoof.ErrWireGuardBusy) {
		writeError(w, http.StatusConflict, err)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tools": st.Tools, "module": st.Module})
}

func (s *Server) handleSpoofKeygen(w http.ResponseWriter, r *http.Request) {
	kp, err := spoof.GenerateKeypair()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"private_key": kp.PrivateKey, "public_key": kp.PublicKey})
}

func (s *Server) handleSpoofReachability(w http.ResponseWriter, r *http.Request) {
	f, err := readSpoofForm(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	rep, err := spoof.Reachability(ctx, spoof.CoreProber{}, f.PeerIP, f.ServerPort)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleSpoofFind(w http.ResponseWriter, r *http.Request) {
	f, err := readSpoofForm(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	rep, err := spoof.Find(ctx, spoof.CoreProber{}, spoof.FinderOptions{
		PeerIP: f.PeerIP, Port: f.ServerPort, Candidates: f.Candidates,
		MaxLossPct: f.MaxLoss, TopN: f.TopN,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleSpoofCreate(w http.ResponseWriter, r *http.Request) {
	f, err := readSpoofForm(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	c := f.toConfig()
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := spoof.LoadStore()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if err := spoof.WriteConfigFiles(c); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := st.Put(c); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "name": c.Name})
}

func (s *Server) handleSpoofUp(w http.ResponseWriter, r *http.Request) { s.spoofLifecycle(w, r, "up") }
func (s *Server) handleSpoofDown(w http.ResponseWriter, r *http.Request) {
	s.spoofLifecycle(w, r, "down")
}
func (s *Server) handleSpoofRestart(w http.ResponseWriter, r *http.Request) {
	s.spoofLifecycle(w, r, "restart")
}

func (s *Server) spoofLifecycle(w http.ResponseWriter, r *http.Request, action string) {
	name := r.PathValue("name")
	if !spoof.ValidName(name) {
		writeError(w, http.StatusBadRequest, errors.New("invalid tunnel name"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	switch action {
	case "up":
		err = spoof.Up(ctx, name)
	case "down":
		err = spoof.Down(ctx, name)
	case "restart":
		err = spoof.Restart(ctx, name)
	default:
		writeError(w, http.StatusNotFound, errors.New("unknown action"))
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSpoofDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !spoof.ValidName(name) {
		writeError(w, http.StatusBadRequest, errors.New("invalid tunnel name"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = spoof.Down(ctx, name)
	st, err := spoof.LoadStore()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if err := st.Delete(name); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	_ = spoof.RemoveConfigFiles(name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleSpoofBundle computes a spf1_ bundle from the form without saving.
func (s *Server) handleSpoofBundle(w http.ResponseWriter, r *http.Request) {
	f, err := readSpoofForm(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	bundle, err := f.toConfig().EncodeBundle()
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"bundle": bundle})
}

// handleSpoofBundleFor returns the bundle for a saved tunnel.
func (s *Server) handleSpoofBundleFor(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	st, err := spoof.LoadStore()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	c, ok := st.Get(name)
	if !ok {
		writeError(w, http.StatusNotFound, errors.New("tunnel not found"))
		return
	}
	bundle, err := c.EncodeBundle()
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"bundle": bundle})
}

// handleSpoofImport decodes a pasted spf1_ bundle into form fields.
func (s *Server) handleSpoofImport(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Bundle string `json:"bundle"`
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err := json.Unmarshal(raw, &body); err != nil {
		writeError(w, http.StatusBadRequest, errors.New("invalid JSON"))
		return
	}
	c, err := spoof.DecodeBundle(body.Bundle)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name": c.Name, "role": c.Role, "peer_ip": c.PeerIP,
		"server_port": c.ServerPort, "client_port": c.ClientPort, "spoof_port": c.SpoofPort,
		"send_transport": c.SendTransport, "recv_transport": c.RecvTransport,
		"wg_peer_public": c.WG.PeerPublicKey, "spoof_ips": c.SpoofIPs,
	})
}
