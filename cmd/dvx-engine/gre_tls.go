package main

import (
	"crypto/tls"
	"dvx/pkg/gretls"
	"dvx/pkg/speedtest"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

func runGRETLS(c config) error {
	if c.reverse || c.carrier || net.ParseIP(c.innerLocal).To4() == nil || net.ParseIP(c.innerRemote).To4() == nil || net.ParseIP(c.localIP).To4() == nil {
		return fmt.Errorf("invalid GRE TLS path")
	}
	cfg, err := gretls.Config(c.secret, c.role)
	if err != nil {
		return err
	}
	bench, err := tls.Listen("tcp4", net.JoinHostPort(c.innerLocal, gretls.BenchPort), cfg)
	if err != nil {
		return err
	}
	_, stop := speedtest.ServeListener(bench)
	defer stop()
	targets := make(map[uint16]bool)
	listeners := make(map[net.Listener]uint16)
	defer func() {
		for ln := range listeners {
			ln.Close()
		}
	}()
	for _, pair := range strings.Fields(c.forwards) {
		src, dst, ok := strings.Cut(pair, "=")
		if !ok {
			dst = src
		}
		target, err := strconv.ParseUint(dst, 10, 16)
		if err != nil || target == 0 {
			return fmt.Errorf("invalid forward %q", pair)
		}
		targets[uint16(target)] = true
		if c.role == "iran" {
			ln, err := net.Listen("tcp4", net.JoinHostPort(c.localIP, src))
			if err != nil {
				return err
			}
			listeners[ln] = uint16(target)
		}
	}
	if c.role == "kharej" {
		ln, err := net.Listen("tcp4", net.JoinHostPort(c.innerLocal, gretls.DataPort))
		if err != nil {
			return err
		}
		listeners[ln] = 0
	}
	failed := make(chan error, len(listeners))
	pending := make(chan struct{}, 512)
	for ln, target := range listeners {
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					failed <- err
					return
				}
				select {
				case pending <- struct{}{}:
				default:
					conn.Close()
					continue
				}
				go func() {
					defer conn.Close()
					a, b, err := greConnect(c, cfg, conn, target, targets)
					<-pending
					if err != nil {
						return
					}
					defer b.Close()
					defer a.Close()
					greRelay(a, b)
				}()
			}
		}()
	}
	return <-failed
}

func greConnect(c config, cfg *tls.Config, raw net.Conn, target uint16, allowed map[uint16]bool) (net.Conn, net.Conn, error) {
	var hdr [2]byte
	if c.role == "iran" {
		d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(c.innerLocal)}}
		wire, err := tls.DialWithDialer(&d, "tcp4", net.JoinHostPort(c.innerRemote, gretls.DataPort), cfg)
		// Retry a timed-out handshake only before any client data is read.
		// Certificate and protocol failures must fail immediately.
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			d.Timeout = 5 * time.Second
			wire, err = tls.DialWithDialer(&d, "tcp4", net.JoinHostPort(c.innerRemote, gretls.DataPort), cfg)
		}
		if err != nil {
			return nil, nil, err
		}
		binary.BigEndian.PutUint16(hdr[:], target)
		wire.SetWriteDeadline(time.Now().Add(8 * time.Second))
		if _, err = wire.Write(hdr[:]); err != nil {
			wire.Close()
			return nil, nil, err
		}
		wire.SetWriteDeadline(time.Time{})
		return raw, wire, nil
	}
	if !raw.RemoteAddr().(*net.TCPAddr).IP.Equal(net.ParseIP(c.innerRemote)) {
		return nil, nil, fmt.Errorf("unexpected peer")
	}
	wire := tls.Server(raw, cfg)
	wire.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(wire, hdr[:]); err != nil {
		return nil, nil, err
	}
	wire.SetDeadline(time.Time{})
	port := binary.BigEndian.Uint16(hdr[:])
	if !allowed[port] {
		return nil, nil, fmt.Errorf("port is not a configured destination")
	}
	dst, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))), 5*time.Second)
	return wire, dst, err
}

func greRelay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyHalf := func(to, from net.Conn) {
		_, err := io.Copy(to, from)
		if w, ok := to.(interface{ CloseWrite() error }); ok && err == nil {
			w.CloseWrite()
		} else {
			to.Close()
		}
		done <- struct{}{}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	<-done
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}
