package gretls

import (
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"
)

func TestGREMutualAuthentication(t *testing.T) {
	token := strings.Repeat("ab", 32)
	server, err := Config(token, "kharej")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, role, secret string
		want               bool
	}{
		{"pair", "iran", token, true}, {"other", "iran", strings.Repeat("ac", 32), false}, {"same role", "kharej", token, false}, {"no certificate", "iran", token, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, err := Config(test.secret, test.role)
			if err != nil {
				t.Fatal(err)
			}
			if test.name == "no certificate" {
				client.Certificates = nil
			}
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			accepted := make(chan bool, 1)
			go func() {
				raw, e := ln.Accept()
				if e != nil {
					accepted <- false
					return
				}
				defer raw.Close()
				raw.SetDeadline(time.Now().Add(3 * time.Second))
				accepted <- tls.Server(raw, server).Handshake() == nil
			}()
			c, e := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp4", ln.Addr().String(), client)
			if e == nil {
				defer c.Close()
			}
			ok := <-accepted
			if ok != test.want || (test.want && e != nil) {
				t.Fatalf("accepted=%t, error=%v", ok, e)
			}
		})
	}
}
