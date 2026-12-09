package webpanel

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"dvx/pkg/waterwall"
)

// wwForm is the WaterWall tab's create form.
type wwForm struct {
	Name          string           `json:"name"`
	Mode          string           `json:"mode"`
	Role          string           `json:"role"`
	Reverse       bool             `json:"reverse"`
	Mux           bool             `json:"mux"`
	MuxConns      int              `json:"mux_conns"`
	IranIP        string           `json:"iran_ip"`
	KharejIP      string           `json:"kharej_ip"`
	Ports         []waterwall.Port `json:"ports"`
	TargetHost    string           `json:"target_host"`
	TransportPort int              `json:"transport_port"`
	VisitorSNI    string           `json:"visitor_sni"`
	Workers       int              `json:"workers"`
	Start         bool             `json:"start"`
}

func wwTunnelView(ctx context.Context, c waterwall.Config) map[string]any {
	m := c.ModeInfo()
	st := waterwall.GetStatus(ctx, c.Name)
	return map[string]any{
		"name": c.Name, "mode": c.Mode, "mode_name": m.Name, "family": m.Family,
		"role": c.Role, "reverse": c.Reverse, "mux": c.Mux,
		"iran_ip": c.IranIP, "kharej_ip": c.KharejIP, "ports": c.Ports,
		"transport_port": c.TransportPort, "target_host": c.TargetHost,
		"key":    waterwall.VariantKey(c.Mode, c.Reverse, c.Mux),
		"active": st.Active, "enabled": st.Enabled, "state": st.State, "restarts": st.Restarts,
	}
}

// handleWaterwallOverview reports core state, the mode catalog, tunnels and
// both benchmark sides in one poll.
func (s *Server) handleWaterwallOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	version, installed := waterwall.Installed()
	_, tunErr := os.Stat("/dev/net/tun")
	resp := map[string]any{
		"root":           os.Geteuid() == 0,
		"tun":            tunErr == nil,
		"core_installed": installed,
		"core_version":   version,
		"core_update":    installed && waterwall.NeedsInstall(),
		"pinned_version": waterwall.PinnedVersion(),
		"modes":          waterwall.Modes(),
		"variants":       len(waterwall.Variants()),
		"bench_server":   waterwall.BenchServerStatus(),
		"self_ip":        publicIPv4(),
	}
	if job, ok := waterwall.BenchStatus(); ok {
		resp["bench"] = job
	}
	tunnels := []map[string]any{}
	if st, err := waterwall.LoadStore(); err == nil {
		for _, c := range st.List() {
			tunnels = append(tunnels, wwTunnelView(ctx, c))
		}
	} else {
		resp["store_error"] = err.Error()
	}
	resp["tunnels"] = tunnels
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleWaterwallInstall(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := waterwall.Install(ctx); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": waterwall.PinnedVersion()})
}

// saveWaterwall validates, writes and stores c, optionally starting it.
func (s *Server) saveWaterwall(ctx context.Context, c waterwall.Config, start bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := waterwall.LoadStore()
	if err != nil {
		return err
	}
	if _, exists := st.Get(c.Name); exists {
		return errors.New("a WaterWall tunnel with this name already exists; delete it first")
	}
	if c.ModeInfo().Root && c.Net == 0 {
		c.Net = st.FreeNet(c.Name)
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if err := st.Conflicts(&c); err != nil {
		return err
	}
	if err := waterwall.WriteConfigFiles(&c); err != nil {
		return err
	}
	if err := st.Put(c); err != nil {
		_ = waterwall.RemoveConfigFiles(c.Name)
		return err
	}
	if start {
		if _, ok := waterwall.Installed(); !ok {
			return errors.New("saved, but the WaterWall core is not installed yet — install it, then press Start")
		}
		if err := waterwall.Up(ctx, c.Name); err != nil {
			return errors.New("saved, but it did not start: " + err.Error())
		}
	}
	return nil
}

func (s *Server) handleWaterwallCreate(w http.ResponseWriter, r *http.Request) {
	var f wwForm
	if err := decodeJSON(r, &f); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	sec, err := waterwall.NewSecrets(f.Mode)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	c := waterwall.Config{
		Name: strings.TrimSpace(f.Name), Mode: f.Mode, Role: waterwall.Role(f.Role),
		Reverse: f.Reverse, Mux: f.Mux, MuxConns: f.MuxConns,
		IranIP: strings.TrimSpace(f.IranIP), KharejIP: strings.TrimSpace(f.KharejIP),
		Ports: f.Ports, TargetHost: strings.TrimSpace(f.TargetHost), TransportPort: f.TransportPort,
		VisitorSNI: strings.TrimSpace(f.VisitorSNI), Workers: f.Workers, Secrets: sec,
	}
	c.Normalize()
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	if err := s.saveWaterwall(ctx, c, f.Start); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	st, _ := waterwall.LoadStore()
	saved, _ := st.Get(c.Name)
	bundle, _ := saved.EncodeBundle()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "name": c.Name, "bundle": bundle})
}

func (s *Server) handleWaterwallImport(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Bundle string `json:"bundle"`
		Start  bool   `json:"start"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	c, err := waterwall.DecodeBundle(body.Bundle)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	if err := s.saveWaterwall(ctx, c, body.Start); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "name": c.Name, "role": c.Role, "mode": c.Mode})
}

func wwName(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := r.PathValue("name")
	if !waterwall.ValidName(name) {
		writeError(w, http.StatusBadRequest, errors.New("invalid tunnel name"))
		return "", false
	}
	return name, true
}

func (s *Server) handleWaterwallUp(w http.ResponseWriter, r *http.Request) {
	s.waterwallLifecycle(w, r, waterwall.Up)
}
func (s *Server) handleWaterwallDown(w http.ResponseWriter, r *http.Request) {
	s.waterwallLifecycle(w, r, waterwall.Down)
}
func (s *Server) handleWaterwallRestart(w http.ResponseWriter, r *http.Request) {
	s.waterwallLifecycle(w, r, waterwall.Restart)
}

func (s *Server) waterwallLifecycle(w http.ResponseWriter, r *http.Request, fn func(context.Context, string) error) {
	name, ok := wwName(w, r)
	if !ok {
		return
	}
	st, err := waterwall.LoadStore()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if _, found := st.Get(name); !found {
		writeError(w, http.StatusNotFound, errors.New("tunnel not found"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(ctx, name); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleWaterwallDelete(w http.ResponseWriter, r *http.Request) {
	name, ok := wwName(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = waterwall.Down(ctx, name)
	st, err := waterwall.LoadStore()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if err := st.Delete(name); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	_ = waterwall.RemoveConfigFiles(name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleWaterwallBundle(w http.ResponseWriter, r *http.Request) {
	name, ok := wwName(w, r)
	if !ok {
		return
	}
	st, err := waterwall.LoadStore()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	c, found := st.Get(name)
	if !found {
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

func (s *Server) handleWaterwallLogs(w http.ResponseWriter, r *http.Request) {
	name, ok := wwName(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, map[string]string{"logs": waterwall.Logs(ctx, name, 200)})
}

// ---- benchmark ----------------------------------------------------------------

func (s *Server) handleWaterwallBenchServerStart(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host   string `json:"host"`
		IranIP string `json:"iran_ip"`
		Base   int    `json:"base"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	host := strings.TrimSpace(body.Host)
	if host == "" {
		host = publicIPv4()
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	v, err := waterwall.StartBenchServer(ctx, host, strings.TrimSpace(body.IranIP), body.Base)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleWaterwallBenchServerStop(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	waterwall.StopBenchServer(ctx)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleWaterwallBenchStart(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Link  string `json:"link"`
		Quick bool   `json:"quick"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := waterwall.StartBench(body.Link, body.Quick); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleWaterwallBench(w http.ResponseWriter, r *http.Request) {
	job, ok := waterwall.BenchStatus()
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"status": "idle"})
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *Server) handleWaterwallBenchStop(w http.ResponseWriter, r *http.Request) {
	waterwall.StopBench()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
