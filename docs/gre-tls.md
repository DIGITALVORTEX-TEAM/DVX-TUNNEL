# GRE with mutual TLS

## Native panel method (v2.7.0+)

Update both peers. On Iran select **Tunnels → New tunnel → Direct → gre-tls**, enter the other public IPv4 address and the TCP forwards (for example `443,8080=80`). Each service on Kharej must accept connections from 127.0.0.1. Do not forward localhost-only admin services unless you intend to expose them. Import the private setup link on Kharej. The setup token authorizes both ends and derives distinct TLS identities. Keep it private. Reimport after changing ports.

The kernel requires IPv4 protocol 47. The native method uses dvx-engine and does not need Python or HAProxy. The default inner MTU is capped at 1372. An existing standalone service is not imported automatically. Use unused ports for a parallel test. Select gre-tls in Connection Test for a keyed GRE path probe. With an active matching pair the panel measures the TLS session and throughput. Use Tunnel Benchmark to check the encrypted link directly. A failed or partial test is reported as such.

## Standalone HAProxy alternative

Use `dvx gre-tls` for TCP services on two Linux hosts with public IPv4 addresses. Each incoming connection gets an independent HAProxy TLS session through keyed GRE. The GRE key selects the interface. Authentication and encryption between hosts come from the two pinned certificates. Clients still need application security on the public leg. Backends see localhost as the source, so check any localhost trust rules first.

This is a separate CLI-managed systemd service. It does not register in the web panel or forward UDP. The commands below require a build that includes this feature. From a checkout with the Go toolchain, run `go build -o ./dvx ./cmd/dvx` and substitute `sudo ./dvx` below. You can also run `sudo python3 -I cmd/dvx/gre_tls.py` with the same arguments.

## Prepare both hosts

- On Ubuntu 22.04 or 24.04 install `python3 openssl haproxy iproute2 iptables`. Allow IP protocol 47 between the public addresses. Ensure TCP ports are free on the entry server and the services accept loopback connections on the destination.
- Choose a unique key from 1 to 999999, an unused /30 under 10.0.0.0/8, and identical ordered ports on both ends. Port order determines the mapping. Reserve the internal port range starting at `--base` (default 35440) on the tunnel address only.
- On each host run `sudo dvx gre-tls init --key 913`. Exchange **only** the public.pem files from /etc/dvx-gre-tls-913 using an authenticated channel. Store the other host's file as /root/peer.pem. Compare `openssl x509 -in /root/peer.pem -noout -fingerprint -sha256` against the peer's init output. Keep bundle.pem private.
- Replace the documentation addresses below. Start the destination first.

```sh
sudo dvx gre-tls install --key 913 --role kharej --local 192.0.2.20 --remote 192.0.2.10 --ports 443,8443 --peer /root/peer.pem
sudo dvx gre-tls install --key 913 --role iran --local 192.0.2.10 --remote 192.0.2.20 --ports 443,8443 --peer /root/peer.pem
```

Use `--loopback` on Iran to test only on 127.0.0.1. The default MTU is 1340. Set `--mtu` on both ends to fit the path with 28 bytes of outer IPv4 and keyed GRE overhead. For paths with a verified 1400-byte outer MTU, try `--mtu 1372 --window 16` on both hosts. This sets the initial congestion and receive windows for the peer route only. Omit the window option to keep kernel defaults. Optional `--bbr` requires kernel BBR support and changes only the route to the peer. Compare actual transfer rates under similar load before choosing it.

## Verify and maintain

Run `sudo dvx gre-tls status --key 913` on each host and inspect `ip -s link show dvxg913`. Test each service with its usual client and hostname through the entry IP. A listening socket alone cannot confirm the peer certificate or backend availability. For an isolated throughput check add an unused port to both lists during setup in loopback mode, run iperf3 bound to 127.0.0.1 there on Kharej and test from Iran in both directions. Compare receiver bytes and check for interrupted connections.

Use `stop`, `start` or `disable` with the same key. Disable stops the service and removes boot activation. The service cleans up its interface and filter rules on stop. To reinstall after disabling, remove only the corresponding /etc/systemd/system/dvx-gre-tls-913.service and run `sudo systemctl daemon-reload`. Keep the certificate directory to reuse the same identity. Certificates expire after 1095 days. Before expiry set up a new key and certificates on both hosts, test using separate ports and schedule the switch. Removing the old certificate directory permanently removes that identity.
