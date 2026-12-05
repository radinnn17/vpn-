"""Auto VPN subscription builder: discover, test and rank public V2Ray-compatible servers.

Single-file version. Run: python autovpn.py run
"""
from __future__ import annotations

# ======================================================================
# parse
# ======================================================================
"""Parsers for vless://, vmess://, trojan://, ss:// links and subscription bodies.

Every parsed link becomes a Server holding a ready sing-box outbound dict.
Anything we cannot translate faithfully is rejected with ParseError instead of guessed.
"""

import base64
import binascii
import hashlib
import json
import re
import uuid as uuidlib
from dataclasses import dataclass
from urllib.parse import parse_qs, quote, unquote, urlsplit

LINK_RE = re.compile(r"(?:vless|vmess|trojan|ss)://[^\s\"'<>]+", re.I)
SS_METHODS = {
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}
VMESS_SECURITY = {"auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"}


class ParseError(ValueError):
    pass


@dataclass
class Server:
    protocol: str
    host: str
    port: int
    outbound: dict
    link: str
    name: str

    @property
    def key(self) -> str:
        blob = json.dumps(self.outbound, sort_keys=True, separators=(",", ":"))
        return hashlib.sha1(blob.encode()).hexdigest()[:16]


def b64decode(text: str) -> bytes:
    s = text.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=False)
    except (binascii.Error, ValueError) as exc:
        raise ParseError(f"bad base64: {exc}") from exc


def decode_subscription(body: str) -> list[str]:
    """Return candidate links from plain text or a Base64 subscription body."""
    text = body.strip()
    if not text:
        return []
    if "://" not in text[:200]:
        try:
            decoded = b64decode("".join(text.split())).decode("utf-8", "ignore")
            if "://" in decoded:
                text = decoded
        except ParseError:
            pass
    return LINK_RE.findall(text)


def _first(qs: dict) -> dict:
    return {k: v[0] for k, v in qs.items() if v}


def _port(value) -> int:
    try:
        p = int(value)
    except (TypeError, ValueError) as exc:
        raise ParseError("bad port") from exc
    if not 1 <= p <= 65535:
        raise ParseError("port out of range")
    return p


def _uuid(value: str) -> str:
    try:
        return str(uuidlib.UUID(value))
    except ValueError as exc:
        raise ParseError("bad uuid") from exc


def _tls(security: str, q: dict, allow_insecure: bool):
    security = (security or "none").lower()
    if security in ("", "none"):
        return None
    if security not in ("tls", "reality"):
        raise ParseError(f"unsupported security {security}")
    tls: dict = {"enabled": True}
    sni = q.get("sni") or q.get("peer")
    if sni:
        tls["server_name"] = sni
    alpn = [a for a in unquote(q.get("alpn", "")).split(",") if a]
    if alpn:
        tls["alpn"] = alpn
    fp = q.get("fp", "")
    if fp and fp != "none":
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    if str(q.get("allowInsecure", q.get("insecure", "0"))).lower() in ("1", "true"):
        if not allow_insecure:
            raise ParseError("allowInsecure rejected")
        tls["insecure"] = True
    if security == "reality":
        pbk = q.get("pbk")
        if not pbk:
            raise ParseError("reality without public key")
        tls["reality"] = {"enabled": True, "public_key": pbk, "short_id": q.get("sid", "")}
        tls.setdefault("utls", {"enabled": True, "fingerprint": "chrome"})
    return tls


def _transport(net: str, q: dict):
    net = (net or "tcp").lower()
    path = unquote(q.get("path", "")) or "/"
    host = q.get("host", "")
    if net == "tcp":
        if q.get("headerType", "none") not in ("", "none"):
            raise ParseError("tcp http header obfuscation unsupported")
        return None
    if net == "ws":
        t = {"type": "ws", "path": path}
        if host:
            t["headers"] = {"Host": host}
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": unquote(q.get("serviceName", "")) or q.get("path", "")}
    if net == "httpupgrade":
        t = {"type": "httpupgrade", "path": path}
        if host:
            t["host"] = host
        return t
    if net in ("h2", "http"):
        t = {"type": "http", "path": path}
        if host:
            t["host"] = [h for h in host.split(",") if h]
        return t
    raise ParseError(f"unsupported transport {net}")


def _finish(out: dict, tls, transport) -> dict:
    if tls:
        out["tls"] = tls
    if transport:
        out["transport"] = transport
    return out


def _url(link: str):
    u = urlsplit(link)
    try:
        port = _port(u.port)
    except ValueError as exc:
        raise ParseError("bad port") from exc
    if not u.hostname:
        raise ParseError("no host")
    return u, u.hostname, port


def parse_vless(link: str, allow_insecure: bool = False) -> Server:
    u, host, port = _url(link)
    q = _first(parse_qs(u.query))
    if q.get("encryption", "none") not in ("", "none"):
        raise ParseError("vless encryption unsupported")
    out = {"type": "vless", "server": host, "server_port": port, "uuid": _uuid(unquote(u.username or ""))}
    if q.get("flow"):
        out["flow"] = q["flow"]
    out["packet_encoding"] = "xudp"
    _finish(out, _tls(q.get("security", "none"), q, allow_insecure), _transport(q.get("type", "tcp"), q))
    return Server("vless", host, port, out, link, unquote(u.fragment) or f"{host}:{port}")


def parse_trojan(link: str, allow_insecure: bool = False) -> Server:
    u, host, port = _url(link)
    q = _first(parse_qs(u.query))
    password = unquote(u.username or "")
    if not password:
        raise ParseError("trojan without password")
    out = {"type": "trojan", "server": host, "server_port": port, "password": password}
    _finish(out, _tls(q.get("security", "tls"), q, allow_insecure), _transport(q.get("type", "tcp"), q))
    return Server("trojan", host, port, out, link, unquote(u.fragment) or f"{host}:{port}")


def parse_vmess(link: str, allow_insecure: bool = False) -> Server:
    raw = link[len("vmess://"):].split("#", 1)[0]
    try:
        j = json.loads(b64decode(raw).decode("utf-8", "strict"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ParseError("bad vmess payload") from exc
    if not isinstance(j, dict):
        raise ParseError("bad vmess payload")
    host, port = str(j.get("add", "")).strip(), _port(j.get("port"))
    if not host:
        raise ParseError("no host")
    scy = str(j.get("scy") or "auto")
    try:
        aid = int(j.get("aid") or 0)
    except ValueError as exc:
        raise ParseError("bad alterId") from exc
    out = {"type": "vmess", "server": host, "server_port": port, "uuid": _uuid(str(j.get("id", ""))),
           "security": scy if scy in VMESS_SECURITY else "auto", "alter_id": aid}
    q = {"sni": j.get("sni") or "", "alpn": j.get("alpn") or "", "fp": j.get("fp") or "",
         "allowInsecure": str(j.get("allowInsecure", "0")),
         "path": str(j.get("path") or ""), "host": str(j.get("host") or ""),
         "headerType": str(j.get("type") or "none"), "serviceName": str(j.get("path") or "")}
    q = {k: v for k, v in q.items() if v != ""}
    tls_flag = "tls" if str(j.get("tls", "")).lower() == "tls" else "none"
    _finish(out, _tls(tls_flag, q, allow_insecure), _transport(str(j.get("net") or "tcp"), q))
    return Server("vmess", host, port, out, link, str(j.get("ps") or f"{host}:{port}"))


def parse_ss(link: str, allow_insecure: bool = False) -> Server:
    rest = link[len("ss://"):]
    frag = ""
    if "#" in rest:
        rest, frag = rest.split("#", 1)
    query = ""
    if "?" in rest:
        rest, query = rest.split("?", 1)
    if "plugin" in query.lower():
        raise ParseError("ss plugins unsupported")
    try:
        if "@" in rest:
            userinfo, hostport = rest.rsplit("@", 1)
            ui = unquote(userinfo)
            if ":" not in ui:
                ui = b64decode(ui).decode("utf-8", "strict")
        else:
            decoded = b64decode(rest).decode("utf-8", "strict")
            ui, hostport = decoded.rsplit("@", 1)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ParseError("bad ss payload") from exc
    if ":" not in ui:
        raise ParseError("bad ss credentials")
    method, password = ui.split(":", 1)
    if method.lower() not in SS_METHODS:
        raise ParseError(f"unsupported ss method {method}")
    u = urlsplit("//" + hostport)
    try:
        port = _port(u.port)
    except ValueError as exc:
        raise ParseError("bad port") from exc
    if not u.hostname:
        raise ParseError("no host")
    out = {"type": "shadowsocks", "server": u.hostname, "server_port": port,
           "method": method.lower(), "password": password}
    return Server("ss", u.hostname, port, out, link, unquote(frag) or f"{u.hostname}:{port}")


PARSERS = {"vless": parse_vless, "vmess": parse_vmess, "trojan": parse_trojan, "ss": parse_ss}


def parse_link(link: str, allow_insecure: bool = False) -> Server:
    scheme = link.split("://", 1)[0].lower()
    parser = PARSERS.get(scheme)
    if not parser:
        raise ParseError(f"unsupported scheme {scheme}")
    return parser(link.strip(), allow_insecure)


def rename(server: Server, name: str) -> str:
    """Return the server's link with a new display name."""
    if server.protocol == "vmess":
        j = json.loads(b64decode(server.link[len("vmess://"):].split("#", 1)[0]))
        j["ps"] = name
        blob = json.dumps(j, separators=(",", ":"), ensure_ascii=False).encode()
        return "vmess://" + base64.b64encode(blob).decode()
    return server.link.split("#", 1)[0] + "#" + quote(name, safe="")


def parse_many(links, allow_insecure: bool = False):
    """Parse links, dropping malformed and duplicate servers.

    Returns (servers, stats) where stats counts the reasons for rejection.
    """
    seen, servers = set(), []
    stats = {"input": 0, "ok": 0, "duplicate": 0, "malformed": 0}
    for link in links:
        stats["input"] += 1
        try:
            s = parse_link(link, allow_insecure)
        except ParseError as exc:
            stats["malformed"] += 1
            reason = "rejected:" + str(exc)[:40]
            stats[reason] = stats.get(reason, 0) + 1
            continue
        if s.key in seen:
            stats["duplicate"] += 1
            continue
        seen.add(s.key)
        servers.append(s)
        stats["ok"] += 1
    return servers, stats

# ======================================================================
# sources
# ======================================================================
"""Download public subscription sources. A failing source never stops the run."""

import json
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor


MAX_BYTES = 15 * 1024 * 1024
UA = "AutoVPN-Collector/1.0 (+personal use)"


def load_sources(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return [s for s in data.get("sources", []) if s.get("enabled", True) and s.get("url")]


def fetch_text(url: str, timeout: float = 30, tries: int = 3) -> str:
    last: Exception | None = None
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise ValueError("response too large")
            return data.decode("utf-8", "ignore")
        except Exception as exc:  # noqa: BLE001 - any failure means "try again, then skip"
            last = exc
            time.sleep(2 ** attempt)
    raise RuntimeError(str(last))


def fetch_source(src: dict) -> dict:
    started = time.time()
    try:
        links = decode_subscription(fetch_text(src["url"]))
        return {"name": src["name"], "url": src["url"], "ok": True, "links": links,
                "count": len(links), "seconds": round(time.time() - started, 1)}
    except Exception as exc:  # noqa: BLE001
        return {"name": src["name"], "url": src["url"], "ok": False, "links": [],
                "count": 0, "error": str(exc)[:200], "seconds": round(time.time() - started, 1)}


def fetch_all(sources: list[dict], workers: int = 4) -> list[dict]:
    with ThreadPoolExecutor(workers) as ex:
        return list(ex.map(fetch_source, sources))

# ======================================================================
# probe
# ======================================================================
"""Real measurements: direct TCP time, then end-to-end tests through a sing-box tunnel.

Terms used everywhere in the output:
  tcp_ms        plain TCP connect (incl. DNS) from the test machine to the server, no tunnel
  handshake_ms  total time of the first HTTPS request through the tunnel (includes tunnel setup)
  request_ms    median total time of a fresh HTTPS request through the tunnel
  download_mbps single-stream 1 MB download through the tunnel (rough indicator only)
All numbers are measured from the CI machine, not from the end user's phone.
"""

import json
import os
import re
import socket
import statistics
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
PROBE_URL = "https://www.gstatic.com/generate_204"
DOWNLOAD_URL = "https://speed.cloudflare.com/__down?bytes=1000000"
BASE_PORT = 30000


def tcp_ms(host: str, port: int, timeout: float = 3.0):
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError:
        return None
    return round((time.perf_counter() - start) * 1000)


def tcp_filter(servers, workers: int = 200, timeout: float = 3.0):
    """Return [(server, tcp_ms)] for servers whose port accepts a TCP connection."""
    with ThreadPoolExecutor(workers) as ex:
        times = list(ex.map(lambda s: tcp_ms(s.host, s.port, timeout), servers))
    return [(s, t) for s, t in zip(servers, times) if t is not None]


def build_config(entries) -> dict:
    """entries: list of (listen_port, outbound). One SOCKS inbound per outbound, routed 1:1."""
    inbounds, outbounds, rules = [], [], []
    for i, (port, ob) in enumerate(entries):
        inbounds.append({"type": "socks", "tag": f"in-{i}", "listen": "127.0.0.1", "listen_port": port})
        outbounds.append({**ob, "tag": f"out-{i}"})
        rules.append({"inbound": [f"in-{i}"], "outbound": f"out-{i}"})
    outbounds.append({"type": "socks", "tag": "dead", "server": "127.0.0.1", "server_port": 1})
    return {
        "log": {"level": "error"},
        "dns": {"servers": [{"type": "local", "tag": "local"}]},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": rules, "final": "dead", "default_domain_resolver": "local"},
    }


def _write(cfg: dict) -> str:
    fd, path = tempfile.mkstemp(suffix=".json", prefix="sb-")
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f)
    return path


def check_outbound(sing_box: str, outbound: dict) -> bool:
    """Ask sing-box itself whether it accepts this outbound."""
    path = _write(build_config([(BASE_PORT, outbound)]))
    try:
        r = subprocess.run([sing_box, "check", "-c", path], capture_output=True, timeout=20)
        return r.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False
    finally:
        os.unlink(path)


def check_all(sing_box: str, servers, workers: int = 8):
    with ThreadPoolExecutor(workers) as ex:
        ok = list(ex.map(lambda s: check_outbound(sing_box, s.outbound), servers))
    return [s for s, good in zip(servers, ok) if good]


def _curl(port: int, url: str, timeout: int, discard: bool = True):
    cmd = ["curl", "-s", "--socks5-hostname", f"127.0.0.1:{port}", "-m", str(timeout),
           "--connect-timeout", "6", "-w", "@@%{http_code} %{time_total} %{speed_download}"]
    if discard:
        cmd += ["-o", "/dev/null"]
    cmd.append(url)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 3)
    except (subprocess.TimeoutExpired, OSError):
        return None
    i = p.stdout.rfind("@@")
    if i < 0:
        return None
    try:
        code, total, speed = p.stdout[i + 2:].split()
        return {"code": int(code), "time_ms": float(total) * 1000, "speed": float(speed), "body": p.stdout[:i]}
    except ValueError:
        return None


def measure(port: int, probes: int = 3) -> dict:
    res = {"loc": None, "handshake_ms": None, "request_ms": None, "jitter_ms": None,
           "download_mbps": None, "success_rate": 0.0}
    trace = _curl(port, TRACE_URL, 10, discard=False)
    if not trace or trace["code"] != 200:
        return res
    ok, total = 1, 1 + probes
    res["handshake_ms"] = round(trace["time_ms"])
    m = re.search(r"^loc=([A-Z]{2})\s*$", trace["body"], re.M)
    res["loc"] = m.group(1) if m else None
    times = []
    for _ in range(probes):
        r = _curl(port, PROBE_URL, 8)
        if r and r["code"] == 204:
            ok += 1
            times.append(r["time_ms"])
    if times:
        res["request_ms"] = round(statistics.median(times))
        res["jitter_ms"] = round(statistics.pstdev(times)) if len(times) > 1 else 0
        dl = _curl(port, DOWNLOAD_URL, 15)
        if dl and dl["code"] == 200 and dl["speed"] > 0:
            res["download_mbps"] = round(dl["speed"] * 8 / 1e6, 2)
    res["success_rate"] = round(ok / total, 2)
    return res


def _wait_ready(proc, ports, seconds: float = 20) -> bool:
    deadline = time.time() + seconds
    probe = [ports[0], ports[-1]]
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        try:
            for p in probe:
                socket.create_connection(("127.0.0.1", p), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.3)
    return False


def run_batch(sing_box: str, servers, workers: int = 25, port_base: int = BASE_PORT, measure_fn=measure):
    """Test servers through one sing-box process. Returns a list of measurement dicts (or None).

    If sing-box refuses to start with the whole batch, the batch is split until the
    offending outbound is isolated, so one bad config cannot hide the good ones.
    """
    if not servers:
        return []
    entries = [(port_base + i, s.outbound) for i, s in enumerate(servers)]
    path = _write(build_config(entries))
    errlog = tempfile.TemporaryFile()
    proc = subprocess.Popen([sing_box, "run", "-c", path], stdout=subprocess.DEVNULL, stderr=errlog)
    try:
        if _wait_ready(proc, [p for p, _ in entries]):
            with ThreadPoolExecutor(workers) as ex:
                return list(ex.map(lambda e: measure_fn(e[0]), entries))
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
        errlog.close()
        os.unlink(path)
    if len(servers) == 1:
        return [None]
    mid = len(servers) // 2
    return (run_batch(sing_box, servers[:mid], workers, port_base, measure_fn)
            + run_batch(sing_box, servers[mid:], workers, port_base, measure_fn))

# ======================================================================
# rank
# ======================================================================
"""History tracking and the three selection modes: fastest, stable, auto."""

import json
import os
import time

HISTORY_LEN = 20
MIN_SUCCESS = 0.75  # at least 3 of the 4 requests must succeed in the current run


def load_history(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_history(path: str, history: dict) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(history, f, separators=(",", ":"))


def update_history(history: dict, tested: dict, now: float | None = None, max_age_days: int = 14) -> dict:
    """tested: {key: bool}. Appends one observation per tested server and drops stale entries."""
    now = now or time.time()
    for key, ok in tested.items():
        entry = history.setdefault(key, {"obs": [], "seen": now})
        entry["obs"] = (entry["obs"] + [1 if ok else 0])[-HISTORY_LEN:]
        entry["seen"] = now
    cutoff = now - max_age_days * 86400
    return {k: v for k, v in history.items() if v.get("seen", 0) >= cutoff}


def history_rate(history: dict, key: str, fallback: float) -> float:
    obs = history.get(key, {}).get("obs", [])
    return sum(obs) / len(obs) if len(obs) >= 3 else fallback


def eligible(results: list[dict]) -> list[dict]:
    return [r for r in results if r.get("success_rate", 0) >= MIN_SUCCESS and r.get("request_ms") is not None]


def stability(r: dict) -> float:
    return 0.5 * r["success_rate"] + 0.5 * r.get("hist_rate", r["success_rate"])


def auto_score(r: dict) -> float:
    latency = 1 / (1 + r["request_ms"] / 300)
    throughput = min((r.get("download_mbps") or 0) / 20, 1)
    return 0.40 * latency + 0.35 * stability(r) + 0.25 * throughput


def _limit_per_host(rows: list[dict], n: int, per_host: int = 2) -> list[dict]:
    count: dict[str, int] = {}
    out = []
    for r in rows:
        if count.get(r["host"], 0) >= per_host:
            continue
        count[r["host"]] = count.get(r["host"], 0) + 1
        out.append(r)
        if len(out) >= n:
            break
    return out


def select(results: list[dict], mode: str, n: int = 40) -> list[dict]:
    pool = eligible(results)
    if mode == "fastest":
        rows = sorted(pool, key=lambda r: (r["request_ms"], -(r.get("download_mbps") or 0)))
    elif mode == "stable":
        rows = sorted(pool, key=lambda r: (-stability(r), r.get("jitter_ms") or 0, r["request_ms"]))
    elif mode == "auto":
        rows = sorted(pool, key=lambda r: -auto_score(r))
    else:
        raise ValueError(f"unknown mode {mode}")
    return _limit_per_host(rows, n)

# ======================================================================
# publish
# ======================================================================
"""Write subscription files (Base64, one per mode), results.json, stats.json and a small index page."""

import base64
import html
import json
import os
import time


MODES = ("auto", "fastest", "stable")


def flag(loc: str | None) -> str:
    if loc and len(loc) == 2 and loc.isalpha():
        return "".join(chr(0x1F1E6 + ord(c) - 65) for c in loc.upper())
    return "🏳️"


def label(r: dict, mode: str) -> str:
    parts = [f"{flag(r.get('loc'))} {r.get('loc') or '??'}", r["protocol"].upper(), f"{r['request_ms']}ms"]
    if r.get("download_mbps"):
        parts.append(f"{r['download_mbps']}Mbps")
    return " · ".join(parts) + f" · {mode}"


def encode_sub(links: list[str]) -> str:
    return base64.b64encode("\n".join(links).encode()).decode()


def write_all(out_dir: str, selections: dict, servers_by_key: dict, results: list[dict], stats: dict) -> None:
    os.makedirs(out_dir, exist_ok=True)
    for mode in MODES:
        links = [rename(servers_by_key[r["key"]], label(r, mode)) for r in selections[mode]]
        with open(os.path.join(out_dir, f"{mode}.txt"), "w", encoding="utf-8") as f:
            f.write(encode_sub(links))
    public = [{k: v for k, v in r.items() if k != "link"} for r in results]
    with open(os.path.join(out_dir, "results.json"), "w", encoding="utf-8") as f:
        json.dump({"generated": stats["generated"], "servers": public}, f, ensure_ascii=False, indent=1)
    with open(os.path.join(out_dir, "stats.json"), "w", encoding="utf-8") as f:
        json.dump(stats, f, ensure_ascii=False, indent=1)
    with open(os.path.join(out_dir, "index.html"), "w", encoding="utf-8") as f:
        f.write(index_html(selections, stats))


def index_html(selections: dict, stats: dict) -> str:
    rows = "".join(
        f"<tr><td>{html.escape(str(r.get('loc')))}</td><td>{html.escape(r['protocol'])}</td>"
        f"<td>{r.get('tcp_ms')}</td><td>{r.get('handshake_ms')}</td><td>{r['request_ms']}</td>"
        f"<td>{round(r['success_rate'] * 100)}%</td><td>{r.get('download_mbps') or '-'}</td></tr>"
        for r in selections["auto"][:20])
    return f"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Auto VPN subscriptions</title>
<style>body{{font:16px system-ui;max-width:720px;margin:2rem auto;padding:0 1rem}}td,th{{padding:.3rem .6rem;text-align:left}}
code{{background:#eee;padding:.1rem .3rem;border-radius:4px}}</style>
<h1>Auto VPN subscriptions</h1>
<p>Updated: {html.escape(stats['generated'])}. Tested: {stats['tested']} servers, working: {stats['working']}.</p>
<ul><li><a href="auto.txt">auto.txt</a> (balanced)</li><li><a href="fastest.txt">fastest.txt</a></li>
<li><a href="stable.txt">stable.txt</a></li><li><a href="results.json">results.json</a> · <a href="stats.json">stats.json</a></li></ul>
<p>Warning: free public servers can read your unencrypted traffic. All times are measured from a GitHub data center, not from your phone.</p>
<table><tr><th>Country</th><th>Proto</th><th>TCP ms</th><th>Handshake ms</th><th>Request ms</th><th>Success</th><th>Mbps</th></tr>{rows}</table>"""


def utc_now() -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())

# ======================================================================
# cli
# ======================================================================
"""Pipeline: fetch -> parse/dedupe -> TCP filter -> sing-box check -> real test -> rank -> """

import argparse
import os
import random
import shutil
import sys
import time



def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def per_host(pairs, limit: int):
    seen: dict[str, int] = {}
    out = []
    for s, t in pairs:
        if seen.get(s.host, 0) < limit:
            seen[s.host] = seen.get(s.host, 0) + 1
            out.append((s, t))
    return out


def run(args) -> int:
    sing_box = shutil.which(args.sing_box) or args.sing_box
    if not shutil.which(sing_box):
        log(f"sing-box not found: {args.sing_box}")
        return 2

    sources = load_sources(args.sources)
    fetched = fetch_all(sources)
    for f in fetched:
        log(f"source {f['name']}: {'ok' if f['ok'] else 'FAILED ' + f.get('error', '')} ({f['count']} links)")
    all_links = [l for f in fetched for l in f["links"]]
    if not all_links:
        log("no links from any source; keeping previous output untouched")
        return 1

    servers, parse_stats = parse_many(all_links, allow_insecure=args.allow_insecure)
    log(f"parsed: {parse_stats['ok']} usable of {parse_stats['input']}")
    random.Random(time.strftime("%Y%m%d%H")).shuffle(servers)
    servers = servers[: args.max_parse]

    reachable = per_host(sorted(tcp_filter(servers), key=lambda p: p[1]), 3)
    log(f"tcp reachable: {len(reachable)}")
    reachable = reachable[: args.max_candidates]
    tcp = {s.key: t for s, t in reachable}

    valid = check_all(sing_box, [s for s, _ in reachable])
    log(f"accepted by sing-box check: {len(valid)}")

    results, by_key = [], {}
    for i in range(0, len(valid), args.batch):
        batch = valid[i: i + args.batch]
        log(f"testing batch {i // args.batch + 1} ({len(batch)} servers)")
        for s, m in zip(batch, run_batch(sing_box, batch)):
            by_key[s.key] = s
            m = m or {"success_rate": 0.0}
            results.append({"key": s.key, "name": s.name, "protocol": s.protocol, "host": s.host,
                            "port": s.port, "tcp_ms": tcp[s.key], "tested_at": utc_now(), **m})

    history = load_history(os.path.join(args.state, "history.json"))
    history = update_history(history, {r["key"]: r["success_rate"] >= MIN_SUCCESS for r in results})
    for r in results:
        r["hist_rate"] = history_rate(history, r["key"], r["success_rate"])
    save_history(os.path.join(args.state, "history.json"), history)

    working = eligible(results)
    if not working:
        log("no working server found in this run; keeping previous output untouched")
        return 1
    selections = {m: select(results, m, args.keep) for m in MODES}
    stats = {"generated": utc_now(), "sources": [{k: v for k, v in f.items() if k != "links"} for f in fetched],
             "parse": parse_stats, "tcp_reachable": len(reachable), "tested": len(results), "working": len(working)}
    write_all(args.out, selections, by_key, results, stats)
    log(f"done: {len(working)} working servers; wrote {args.out}/")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="autovpn")
    p.add_argument("command", choices=["run"])
    p.add_argument("--sources", default="sources.json")
    p.add_argument("--out", default="public")
    p.add_argument("--state", default="state")
    p.add_argument("--sing-box", default="sing-box")
    p.add_argument("--max-parse", type=int, default=15000, help="cap on parsed servers before TCP filtering")
    p.add_argument("--max-candidates", type=int, default=600, help="cap on servers tested through sing-box")
    p.add_argument("--batch", type=int, default=100)
    p.add_argument("--keep", type=int, default=40, help="servers per subscription file")
    p.add_argument("--allow-insecure", action="store_true", help="accept configs with allowInsecure TLS (not recommended)")
    return run(p.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
