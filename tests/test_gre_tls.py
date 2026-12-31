import importlib.util
import pathlib
import unittest

path = pathlib.Path(__file__).resolve().parents[1] / "cmd/dvx/gre_tls.py"
spec = importlib.util.spec_from_file_location("gre_tls", path)
gre = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gre)


class GreTlsTest(unittest.TestCase):
    def render(self, role="iran", **overrides):
        cfg = dict(role=role, local="192.0.2.1", remote="192.0.2.2",
                   network="10.201.1.0/30", key=42, mappings=gre.ports("443,8080"),
                   base=35440, mtu=1340, loopback=False, bbr=True)
        return gre.render(**{**cfg, **overrides})

    def test_pair(self):
        a, client, unit = self.render()
        b, server, _ = self.render("kharej", local="192.0.2.2", remote="192.0.2.1")
        for index, port in enumerate([443, 8080]):
            addr = f"10.201.1.2:{35440+index} ssl"
            self.assertIn("server peer " + addr, client)
            self.assertIn("bind " + addr, server)
            self.assertIn(f"bind 192.0.2.1:{port}", client)
            self.assertIn(f"server peer 127.0.0.1:{port}", server)
        for cfg in (client, server):
            self.assertEqual(cfg.count("verify required"), 2)
            self.assertNotIn("verify none", cfg)
        self.assertIn("--sport 35440:35441", a)
        self.assertIn("--dport 35440:35441", b)
        self.assertIn("congctl bbr", a)
        self.assertIn("ExecStopPost=", unit)
        self.assertIn("Restart=always", unit)

    def test_loopback(self):
        hook, cfg, _ = self.render(loopback=True, bbr=False)
        self.assertIn("bind 127.0.0.1:443", cfg)
        self.assertNotIn("congctl", hook)

    def test_window(self):
        hook, _, _ = self.render(window=16, bbr=False)
        self.assertIn('initcwnd 16 initrwnd 16', hook)
        with self.assertRaises(ValueError):
            self.render(window=33)

    def test_reject(self):
        for val in ["0", "-1", "1,1", "1,", "80;id", "65536"]:
            with self.assertRaises(ValueError):
                gre.ports(val)
        for bad in [dict(key=0), dict(base=65535), dict(mtu=1500),
                    dict(local="192.0.2.1;id"), dict(remote="192.0.2.1"),
                    dict(network="10.0.0.0/8"), dict(network="0.0.0.0/30")]:
            with self.assertRaises(ValueError):
                self.render(**bad)
