package webpanel

import (
	"dvx/pkg/catalog"
	"dvx/pkg/conntest"
	"slices"
	"strings"
	"testing"
)

func TestGRETLSPanelPair(t *testing.T) {
	a, sa, ca := setup(t)
	a.login(sa.PanelCode)
	ports := []string{"443", "2052=8080"}
	_, out := a.do("POST", "/api/tunnels", map[string]any{"role": "iran", "method": "gre-tls", "local_ip": "192.0.2.10", "remote_ip": "192.0.2.20", "ports": ports})
	if out["ok"] != true {
		t.Fatal(out["error"])
	}
	if !strings.Contains(strings.Join(*ca, " "), "restart dvx-engine@ir-443.service") {
		t.Fatal("wrong unit")
	}
	b, sb, _ := setup(t)
	b.login(sb.PanelCode)
	_, peer := b.do("POST", "/api/import", map[string]any{"link": out["setup_link"]})
	if peer["ok"] != true {
		t.Fatal(peer["error"])
	}
	for _, s := range []*catalog.Store{sa, sb} {
		st, err := catalog.LoadStore(s.Dir)
		if err != nil {
			t.Fatal(err)
		}
		tc := st.Tunnels[0]
		if tc.Method != catalog.MethodGRETLS || tc.GREKey == 0 || tc.MTU != 1372 || !slices.Equal(tc.Ports, ports) || tc.Reverse || tc.Carrier {
			t.Fatal("incorrect gre-tls configuration")
		}
	}
	if !slices.Contains(conntest.NewMethods, catalog.MethodGRETLS) {
		t.Fatal("missing method")
	}
	if err := conntest.CheckOnly([]string{catalog.MethodGRETLS}); err != nil {
		t.Fatal(err)
	}
}
