"""DVX GRE transport with mutually authenticated HAProxy TCP streams."""
import argparse
import ipaddress
import os
from pathlib import Path
import shutil
import subprocess


def run(*args):
    subprocess.run(args, check=True)


def ports(value):
    items = [int(p) for p in value.split(",")]
    if not 1 <= len(items) <= 256 or len(set(items)) != len(items):
        raise ValueError("expected 1..256 unique ports")
    if not all(1 <= p <= 65535 for p in items):
        raise ValueError("invalid port")
    return items


def address(value):
    ip = ipaddress.IPv4Address(value)
    if ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_reserved:
        raise ValueError("expected a unicast IPv4 address")
    return str(ip)


def render(role, local, remote, network, key, mappings, base, mtu, loopback, bbr, window=0):
    local, remote = address(local), address(remote)
    net = ipaddress.IPv4Network(network)
    if net.prefixlen != 30 or not net.subnet_of(ipaddress.IPv4Network("10.0.0.0/8")):
        raise ValueError("choose an unused /30 inside 10.0.0.0/8")
    if local == remote or any(ipaddress.ip_address(h) in net for h in (local, remote)):
        raise ValueError("invalid or overlapping endpoints")
    if role not in ("iran", "kharej") or not 1 <= key <= 999999:
        raise ValueError("invalid role or GRE key")
    if not 1024 <= base <= 65536 - len(mappings) or not 1100 <= mtu <= 1472:
        raise ValueError("invalid internal port range or MTU")
    iran = role == "iran"
    src, dst = (net[1], net[2]) if iran else (net[2], net[1])
    dev = f"dvxg{key}"
    unit = f"dvx-gre-tls-{key}"
    root = f"/etc/{unit}"
    span = f"{base}:{base + len(mappings) - 1}"
    match = f"--sport {span} -m conntrack --ctstate ESTABLISHED" if iran else f"--dport {span}"
    if window and not 2 <= window <= 32:
        raise ValueError("initial window must be 0 or 2..32")
    route = ":"
    if window or bbr:
        route = f"ip route add {dst}/32 dev {dev} src {src}"
        if window:
            route += f" initcwnd {window} initrwnd {window}"
        if bbr:
            route += " congctl bbr"
    hook = f"""#!/bin/bash
set -eu
dev={dev}
owned=/run/{unit}.owned
cleanup() {{
    [ -f "$owned" ] || return 0
    ip link del "$dev" 2>/dev/null || true
    iptables -w -D INPUT -i "$dev" -s {dst} -d {src} -p tcp {match} -j ACCEPT 2>/dev/null || true
    iptables -w -D INPUT -i "$dev" -j DROP 2>/dev/null || true
    iptables -w -D FORWARD -i "$dev" -j DROP 2>/dev/null || true
    rm -f "$owned"
}}
if [ "$1" = down ]; then cleanup; exit 0; fi
if ip link show "$dev" >/dev/null 2>&1; then exit 1; fi
if [ -n "$(ip -4 route show exact {net})" ]; then exit 1; fi
ip tunnel add "$dev" mode gre local {local} remote {remote} key {key} ttl 64
touch "$owned"
trap cleanup ERR
ip addr add {src}/30 dev "$dev"
iptables -w -I FORWARD -i "$dev" -j DROP
iptables -w -I INPUT -i "$dev" -j DROP
iptables -w -I INPUT -i "$dev" -s {dst} -d {src} -p tcp {match} -j ACCEPT
ip link set "$dev" mtu {mtu} up
{route}
"""
    config = f"""global
    user haproxy
    group haproxy
    maxconn 20000
    stats socket /run/{unit}.sock mode 600
defaults
    mode tcp
    timeout connect 5s
    timeout client 1h
    timeout server 1h
    timeout tunnel 1h
    timeout client-fin 30s
    timeout server-fin 30s
    retries 1
    option tcpka
"""
    tls = f"ssl crt {root}/bundle.pem ca-file {root}/peer.pem verify required ssl-min-ver TLSv1.2"
    for offset, port in enumerate(mappings):
        if iran:
            bind = f"{'127.0.0.1' if loopback else local}:{port}"
            backend = f"{dst}:{base + offset} {tls}"
        else:
            bind = f"{src}:{base + offset} {tls}"
            backend = f"127.0.0.1:{port}"
        config += f"listen tcp{port}\n    bind {bind}\n    server peer {backend}\n"
    service = f"""[Unit]
Description=DVX GRE mTLS {key}
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
ExecStartPre=/usr/sbin/haproxy -c -f {root}/hap.cfg
ExecStartPre=/bin/bash {root}/gre up
ExecStart=/usr/sbin/haproxy -db -f {root}/hap.cfg
ExecStopPost=/bin/bash {root}/gre down
Restart=always
RestartSec=5s
LimitNOFILE=100000
[Install]
WantedBy=multi-user.target
"""
    return hook, config, service


def main():
    p = argparse.ArgumentParser(prog="dvx gre-tls")
    p.add_argument("action", choices=["init", "install", "status", "start", "stop", "disable"])
    p.add_argument("--key", type=int, required=True)
    p.add_argument("--role", choices=["iran", "kharej"])
    p.add_argument("--local")
    p.add_argument("--remote")
    p.add_argument("--network", default="10.231.92.0/30")
    p.add_argument("--ports", type=ports)
    p.add_argument("--base", type=int, default=35440)
    p.add_argument("--mtu", type=int, default=1340)
    p.add_argument("--loopback", action="store_true")
    p.add_argument("--window", type=int, default=0)
    p.add_argument("--bbr", action="store_true")
    p.add_argument("--peer", type=Path)
    a = p.parse_args()
    if not 1 <= a.key <= 999999:
        p.error("key must be 1..999999")
    if os.geteuid():
        p.error("run as root")
    os.umask(0o077)
    unit = f"dvx-gre-tls-{a.key}"
    root = Path("/etc") / unit
    cert = root / "public.pem"
    bundle = root / "bundle.pem"
    if a.action == "init":
        root.mkdir(mode=0o700, exist_ok=True)
        if not bundle.exists() and not cert.exists():
            run("openssl", "req", "-x509", "-nodes", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:P-256", "-days", "1095",
                "-subj", f"/CN={unit}-{os.urandom(8).hex()}",
                "-keyout", str(bundle), "-out", str(cert))
            bundle.write_bytes(cert.read_bytes() + bundle.read_bytes())
        run("openssl", "x509", "-in", str(cert), "-noout", "-fingerprint", "-sha256")
        print(cert.read_text())
        return
    if a.action != "install":
        run("systemctl", "--no-pager", a.action, *(["--now"] if a.action == "disable" else []), unit)
        return
    if not all([a.role, a.local, a.remote, a.ports, a.peer]) or not bundle.is_file():
        p.error("run init first and specify --role --local --remote --ports --peer")
    try:
        hook, config, service = render(a.role, a.local, a.remote, a.network, a.key,
                                       a.ports, a.base, a.mtu, a.loopback, a.bbr, a.window)
    except ValueError as err:
        p.error(str(err))
    path = Path("/etc/systemd/system") / (unit + ".service")
    if path.exists():
        p.error("unit already installed, use another key or remove the stopped unit first")
    for tool in ("ip", "iptables", "haproxy", "systemctl", "openssl"):
        if not shutil.which(tool):
            p.error(f"missing {tool}")
    peer = subprocess.check_output(["openssl", "x509", "-in", str(a.peer), "-outform", "PEM"])
    if peer == cert.read_bytes():
        p.error("expected the other server's certificate")
    (root / "peer.pem").write_bytes(peer)
    (root / "gre").write_text(hook)
    (root / "hap.cfg").write_text(config)
    run("haproxy", "-c", "-f", str(root / "hap.cfg"))
    path.write_text(service)
    path.chmod(0o644)
    run("systemctl", "daemon-reload")
    run("systemctl", "start", unit)
    run("systemctl", "enable", unit)


if __name__ == "__main__":
    main()
