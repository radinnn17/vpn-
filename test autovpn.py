import base64
import json
import unittest

from autovpn import (ParseError, decode_subscription, parse_link, parse_many, rename)

UUID = "11111111-2222-3333-4444-555555555555"


def vmess_link(**over):
    j = {"v": "2", "ps": "n", "add": "vm.example.com", "port": "443", "id": UUID, "aid": "0",
         "scy": "auto", "net": "ws", "type": "none", "host": "cdn.example.com", "path": "/ws", "tls": "tls", "sni": "vm.example.com"}
    j.update(over)
    return "vmess://" + base64.b64encode(json.dumps(j).encode()).decode()


class ParseTests(unittest.TestCase):
    def test_vless_ws_tls(self):
        s = parse_link(f"vless://{UUID}@a.example.com:443?type=ws&security=tls&sni=a.example.com&path=%2Fp&host=h.example.com&fp=chrome#My%20Name")
        o = s.outbound
        self.assertEqual((o["type"], o["server"], o["server_port"], o["uuid"]), ("vless", "a.example.com", 443, UUID))
        self.assertEqual(o["transport"], {"type": "ws", "path": "/p", "headers": {"Host": "h.example.com"}})
        self.assertEqual(o["tls"]["server_name"], "a.example.com")
        self.assertEqual(o["tls"]["utls"]["fingerprint"], "chrome")
        self.assertEqual(s.name, "My Name")

    def test_vless_reality_grpc(self):
        s = parse_link(f"vless://{UUID}@1.2.3.4:443?type=grpc&serviceName=svc&security=reality&pbk=KEY&sid=ab&sni=x.com&fp=firefox&flow=xtls-rprx-vision")
        o = s.outbound
        self.assertEqual(o["tls"]["reality"], {"enabled": True, "public_key": "KEY", "short_id": "ab"})
        self.assertEqual(o["transport"], {"type": "grpc", "service_name": "svc"})
        self.assertEqual(o["flow"], "xtls-rprx-vision")

    def test_reality_without_key_rejected(self):
        with self.assertRaises(ParseError):
            parse_link(f"vless://{UUID}@1.2.3.4:443?security=reality&sni=x.com")

    def test_ipv6_host(self):
        s = parse_link(f"vless://{UUID}@[2001:db8::1]:8443?security=none")
        self.assertEqual((s.host, s.port), ("2001:db8::1", 8443))

    def test_vmess(self):
        s = parse_link(vmess_link())
        self.assertEqual(s.outbound["type"], "vmess")
        self.assertEqual(s.outbound["transport"]["headers"], {"Host": "cdn.example.com"})
        self.assertTrue(s.outbound["tls"]["enabled"])
        self.assertEqual(s.name, "n")

    def test_vmess_unsupported_transport(self):
        with self.assertRaises(ParseError):
            parse_link(vmess_link(net="kcp"))

    def test_trojan_defaults_to_tls(self):
        s = parse_link("trojan://pa%40ss@t.example.com:443?sni=t.example.com#t")
        self.assertEqual(s.outbound["password"], "pa@ss")
        self.assertTrue(s.outbound["tls"]["enabled"])

    def test_ss_sip002_and_legacy(self):
        userinfo = base64.urlsafe_b64encode(b"aes-256-gcm:secret").decode().rstrip("=")
        a = parse_link(f"ss://{userinfo}@s.example.com:8388#x")
        legacy = base64.b64encode(b"aes-256-gcm:secret@s.example.com:8388").decode()
        b = parse_link(f"ss://{legacy}#x")
        self.assertEqual(a.outbound, b.outbound)
        self.assertEqual(a.outbound["method"], "aes-256-gcm")

    def test_ss_rejects_plugin_and_old_ciphers(self):
        userinfo = base64.b64encode(b"aes-256-gcm:secret").decode()
        with self.assertRaises(ParseError):
            parse_link(f"ss://{userinfo}@s.example.com:8388?plugin=obfs-local")
        old = base64.b64encode(b"rc4-md5:secret").decode()
        with self.assertRaises(ParseError):
            parse_link(f"ss://{old}@s.example.com:8388")

    def test_insecure_rejected_unless_allowed(self):
        link = f"vless://{UUID}@a.example.com:443?security=tls&allowInsecure=1"
        with self.assertRaises(ParseError):
            parse_link(link)
        self.assertTrue(parse_link(link, allow_insecure=True).outbound["tls"]["insecure"])

    def test_malformed(self):
        for bad in ["vless://nouuid@a.com:443", f"vless://{UUID}@:443", f"vless://{UUID}@a.com:99999",
                    "vmess://!!!notbase64!!!", "trojan://@a.com:443", "hysteria2://x@a.com:1"]:
            with self.assertRaises(ParseError, msg=bad):
                parse_link(bad)

    def test_dedupe_ignores_name(self):
        base = f"vless://{UUID}@a.example.com:443?security=tls&sni=a.example.com"
        servers, stats = parse_many([base + "#one", base + "#two", "vless://bad"])
        self.assertEqual(len(servers), 1)
        self.assertEqual((stats["duplicate"], stats["malformed"]), (1, 1))

    def test_decode_subscription_plain_and_base64(self):
        links = [f"vless://{UUID}@a.example.com:443#a", "trojan://p@b.example.com:443#b"]
        plain = "\n".join(links)
        self.assertEqual(decode_subscription(plain), links)
        self.assertEqual(decode_subscription(base64.b64encode(plain.encode()).decode()), links)
        self.assertEqual(decode_subscription("<html>nothing</html>"), [])

    def test_rename(self):
        s = parse_link(f"vless://{UUID}@a.example.com:443?security=none#old")
        self.assertTrue(rename(s, "🇩🇪 DE · 50ms").startswith(f"vless://{UUID}@a.example.com:443?security=none#"))
        self.assertEqual(parse_link(rename(s, "new name")).name, "new name")
        v = parse_link(vmess_link())
        self.assertEqual(parse_link(rename(v, "renamed")).name, "renamed")
        self.assertEqual(parse_link(rename(v, "renamed")).key, v.key)




import os
import socket
import stat
import tempfile
import unittest

import autovpn
probe = publish = rank = autovpn
from autovpn import parse_link

UUID2 = "11111111-2222-3333-4444-555555555555"

# Stand-in for sing-box: `run` listens on every inbound port (and exits 1 if any outbound
# points at bad.example); `check` always succeeds. Lets us test process handling offline.
FAKE_SING_BOX = """#!/usr/bin/env python3
import json, socket, sys, time
cmd, cfg = sys.argv[1], json.load(open(sys.argv[3]))
if cmd == "check":
    sys.exit(0)
if any(o.get("server") == "bad.example" for o in cfg["outbounds"]):
    sys.exit(1)
socks = []
for ib in cfg["inbounds"]:
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", ib["listen_port"])); s.listen(); socks.append(s)
time.sleep(60)
"""


def result(key, host, req, ok=1.0, dl=10, hist=None, jitter=5):
    r = {"key": key, "host": host, "protocol": "vless", "request_ms": req, "success_rate": ok,
         "download_mbps": dl, "jitter_ms": jitter, "loc": "DE", "handshake_ms": req + 50, "tcp_ms": 20}
    if hist is not None:
        r["hist_rate"] = hist
    return r


class RankTests(unittest.TestCase):
    def setUp(self):
        self.rows = [result("a", "h1", 300, 1.0, 50, hist=1.0), result("b", "h2", 40, 0.75, 5, hist=0.5),
                     result("c", "h3", 100, 1.0, 20, hist=0.95), result("d", "h4", 10, 0.25, 99)]

    def test_failed_servers_excluded(self):
        for mode in publish.MODES:
            self.assertNotIn("d", [r["key"] for r in rank.select(self.rows, mode)])

    def test_fastest(self):
        self.assertEqual([r["key"] for r in rank.select(self.rows, "fastest")], ["b", "c", "a"])

    def test_stable(self):
        self.assertEqual(rank.select(self.rows, "stable")[0]["key"], "a")

    def test_auto_prefers_balanced(self):
        self.assertEqual(rank.select(self.rows, "auto")[0]["key"], "c")

    def test_host_limit(self):
        rows = [result(str(i), "same", 10 + i) for i in range(5)]
        self.assertEqual(len(rank.select(rows, "fastest")), 2)

    def test_history(self):
        h = {}
        for ok in [True, True, False, True]:
            h = rank.update_history(h, {"k": ok}, now=1000)
        self.assertEqual(rank.history_rate(h, "k", 0.0), 0.75)
        self.assertEqual(rank.history_rate(h, "new", 0.4), 0.4)
        self.assertNotIn("k", rank.update_history(h, {}, now=1000 + 15 * 86400))


class ProbeTests(unittest.TestCase):
    def test_build_config_routes_one_to_one(self):
        cfg = probe.build_config([(30000, {"type": "vless"}), (30001, {"type": "trojan"})])
        self.assertEqual([r["outbound"] for r in cfg["route"]["rules"]], ["out-0", "out-1"])
        self.assertEqual(cfg["route"]["final"], "dead")
        self.assertEqual({o["tag"] for o in cfg["outbounds"]}, {"out-0", "out-1", "dead"})

    def test_tcp_ms(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        port = srv.getsockname()[1]
        self.assertIsInstance(probe.tcp_ms("127.0.0.1", port), int)
        srv.close()
        self.assertIsNone(probe.tcp_ms("127.0.0.1", port, timeout=0.5))

    def test_run_batch_isolates_bad_server(self):
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "sing-box")
            with open(fake, "w") as f:
                f.write(FAKE_SING_BOX)
            os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
            names = ["g1.example", "bad.example", "g2.example", "g3.example"]
            servers = [parse_link(f"trojan://p@{n}:443#x") for n in names]
            out = probe.run_batch(fake, servers, port_base=31000, measure_fn=lambda port: {"port": port})
            self.assertEqual(len(out), 4)
            self.assertIsNone(out[1])
            self.assertTrue(all(o is not None for i, o in enumerate(out) if i != 1))
            self.assertTrue(probe.check_outbound(fake, servers[0].outbound))


class PublishTests(unittest.TestCase):
    def test_write_all(self):
        s = parse_link(f"vless://{UUID}@a.example.com:443?security=none#orig")
        r = result(s.key, "a.example.com", 80)
        sel = {m: [r] for m in publish.MODES}
        stats = {"generated": "now", "tested": 1, "working": 1}
        with tempfile.TemporaryDirectory() as d:
            publish.write_all(d, sel, {s.key: s}, [r], stats)
            body = open(os.path.join(d, "auto.txt")).read()
            link = base64.b64decode(body).decode()
            self.assertEqual(parse_link(link).key, s.key)
            self.assertIn("80ms", parse_link(link).name)
            self.assertEqual(json.load(open(os.path.join(d, "results.json")))["servers"][0]["host"], "a.example.com")
            self.assertTrue(os.path.exists(os.path.join(d, "index.html")))

    def test_flag(self):
        self.assertEqual(publish.flag("DE"), "🇩🇪")
        self.assertEqual(publish.flag(None), "🏳️")


if __name__ == "__main__":
    unittest.main()
