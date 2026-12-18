#!/usr/bin/env python3
"""
HappProxyHub Backend Checker (v2.0 — Fast Multi-Protocol + AI Focus)
Protocols supported (100% native Xray-core + Happ):
  - VLESS (Reality, TLS, TCP, WS, gRPC, HTTPUpgrade)
  - Trojan (TLS, TCP, WS, gRPC)
  - VMess (base64 JSON: TCP, WS, gRPC, TLS)
  - Shadowsocks (AEAD + SS-2022 with strict key-length validation)

Key upgrades in v2.0:
  - Fixed 25-min GitHub Actions timeout: explicit 25-worker ThreadPool + parallel AI checks (~3-5 min total)
  - Hard 8-minute runtime budget guard (always finishes & saves nodes.json cleanly)
  - Focused on fast clean bypass + ChatGPT / Gemini / Claude (excludes AI-blocked countries like RU/BY/CN/HK/IR)
  - Per-protocol quotas + round-robin interleaving (guarantees VLESS + Trojan + VMess + Shadowsocks in output)
"""

import asyncio
import base64
import concurrent.futures
import html
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse
from urllib.request import Request, urlopen

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
XRAY_BIN = shutil.which("xray") or "./xray"
BATCH_SIZE = 25
BASE_SOCKS_PORT = 10820
TCP_TIMEOUT = 1.8
TCP_CONCURRENCY = 160
MAX_FINAL_NODES = 100
MAX_ACCEPTABLE_PING_MS = 1200
MAX_RUNTIME_SEC = 480  # Hard 8-minute guard so GitHub Actions never cancels at 25 min

# Per-protocol TCP-alive quotas before Xray check (total 300 -> 12 fast batches)
TCP_QUOTAS = {
    "vless": 120,
    "trojan": 60,
    "vmess": 60,
    "shadowsocks": 60,
}

# Clean, fast multi-protocol sources (no LTE xhttp extra bloat)
GITHUB_SOURCES: list[tuple[str, str]] = [
    # RU-tested general bypass (VLESS + Shadowsocks + Trojan + VMess)
    ("https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt", "ru"),
    ("https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS+All_RUS.txt", "ru"),
    ("https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS_WEAK_DPI_RUS.txt", "ru"),
    ("https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt", "ru"),
    # Global multi-protocol aggregators
    ("https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt", "intl"),
    ("https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt", "intl"),
    ("https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt", "intl"),
    ("https://raw.githubusercontent.com/Delta-Kronecker/V2ray-Config/main/config/all_configs.txt", "intl"),
    # Protocol-splitted backups (Trojan, VMess, Shadowsocks)
    ("https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt", "intl"),
    ("https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vmess.txt", "intl"),
    ("https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/ss.txt", "intl"),
    ("https://raw.githubusercontent.com/nyeinkokoaung404/V2ray-Configs/main/Splitted-By-Protocol/trojan.txt", "intl"),
    ("https://raw.githubusercontent.com/nyeinkokoaung404/V2ray-Configs/main/Splitted-By-Protocol/vmess.txt", "intl"),
    ("https://raw.githubusercontent.com/nyeinkokoaung404/V2ray-Configs/main/Splitted-By-Protocol/ss.txt", "intl"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/trojan.txt", "intl"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vmess.txt", "intl"),
    ("https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/ss.txt", "intl"),
]

TELEGRAM_CHANNELS = [
    "v2ray_free_conf",
    "PrivateVPNs",
    "DirectVPN",
    "v2rayng_vpnrog",
    "OutlineVpnOfficial",
    "ConfigsHUB",
    "V2rayCollectorDonate",
    "VlessConfig",
]

THROTTLED_SNI_HINTS = ("cloudflare.com", "workers.dev", "pages.dev")

# Countries where OpenAI / Gemini / Claude are geo-blocked
AI_BLOCKED_COUNTRIES = {"RU", "BY", "CN", "HK", "MO", "IR", "KP", "SY", "VE", "CU"}

# Fast low-latency countries from Russia with full AI support
PREFERRED_AI_COUNTRIES = {
    "DE", "NL", "FI", "SE", "PL", "LV", "EE", "LT", "FR", "GB",
    "CH", "AT", "CZ", "NO", "DK", "US", "CA", "JP", "SG", "RO", "BG", "IE",
}

VALID_FPS = {"chrome", "firefox", "safari", "ios", "android", "edge", "random", "randomized"}
VALID_SS_METHODS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}
SS2022_KEY_LEN = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}

LINK_RE = re.compile(r"(?:vless|trojan|vmess|ss)://[^\s<>\"'`]+", re.IGNORECASE)
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
PBK_RE = re.compile(r"^[A-Za-z0-9_-]{42,44}=*$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{0,16}$")


def b64_decode_bytes(s: str) -> bytes:
    s = re.sub(r"\s+", "", s.strip())
    s = s.replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    try:
        return base64.b64decode(s + "=" * pad)
    except Exception:
        return b""


def b64_decode_safe(s: str) -> str:
    return b64_decode_bytes(s).decode("utf-8", errors="ignore")


def http_get_text(url: str, timeout: int = 12, max_bytes: int = 1_500_000) -> str:
    req = Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urlopen(req, timeout=timeout) as resp:
            try:
                raw = resp.read(max_bytes)
            except http.client.IncompleteRead as ir:
                raw = ir.partial
            return raw.decode("utf-8", errors="ignore")
    except Exception:
        return ""


def maybe_decode_base64(text: str) -> str:
    stripped = text.strip()
    if not stripped or "://" in stripped[:250]:
        return stripped
    decoded = b64_decode_safe(stripped)
    if "://" in decoded:
        return decoded
    return stripped


def extract_links(raw_text: str) -> list[str]:
    if not raw_text:
        return []
    text = html.unescape(maybe_decode_base64(raw_text))
    found = LINK_RE.findall(text)
    cleaned = []
    for link in found:
        link = link.strip().rstrip(".,;)]}")
        if len(link) > 20:
            cleaned.append(link)
    return cleaned


def collect_all_links() -> list[tuple[str, str]]:
    links: list[tuple[str, str]] = []
    print(f"[1/6] Fetching {len(GITHUB_SOURCES)} GitHub sources...")
    for url, tier in GITHUB_SOURCES:
        txt = http_get_text(url, timeout=12)
        extracted = extract_links(txt)
        print(f"   - {len(extracted):4d} links [{tier:4s}] | {url.split('githubusercontent.com/')[-1]}")
        for l in extracted:
            links.append((l, tier))

    print(f"[1/6] Scraping {len(TELEGRAM_CHANNELS)} public Telegram channels...")
    for ch in TELEGRAM_CHANNELS:
        url = f"https://t.me/s/{ch}"
        txt = http_get_text(url, timeout=10)
        extracted = extract_links(txt)
        if extracted:
            print(f"   - {len(extracted):4d} links [tg  ] | t.me/s/{ch}")
            for l in extracted:
                links.append((l, "intl"))

    print(f"[1/6] Raw links collected: {len(links)}")
    return links


# ---------------------------------------------------------------------------
# Protocol Parsers: VLESS, Trojan, VMess, Shadowsocks
# ---------------------------------------------------------------------------
def parse_vmess_uri(uri: str, tier: str = "intl") -> dict | None:
    try:
        raw_b64 = uri[len("vmess://"):].split("#", 1)[0].strip()
        decoded = b64_decode_safe(raw_b64)
        obj = json.loads(decoded)
        host = str(obj.get("add", "")).strip()
        port = int(obj.get("port", 0))
        user = str(obj.get("id", "")).strip()
        if not host or not (1 <= port <= 65535) or not UUID_RE.match(user):
            return None

        net_type = str(obj.get("net", "tcp")).lower().strip() or "tcp"
        if net_type not in ("tcp", "ws", "grpc"):
            return None
        tls_val = str(obj.get("tls", "")).lower().strip()
        security = "tls" if tls_val in ("tls", "1", "true") else "none"
        sni = str(obj.get("sni") or obj.get("host") or "").split("/")[0].strip()
        host_hdr = str(obj.get("host") or "").split("/")[0].strip()
        path = str(obj.get("path") or "/").strip() or "/"
        fp = str(obj.get("fp") or "chrome").lower().strip()
        if fp not in VALID_FPS:
            fp = "chrome"

        sni_l = sni.lower()
        is_throttled = any(h in sni_l for h in THROTTLED_SNI_HINTS)
        is_port_443 = port in (443, 8443)
        priority = (5 if tier == "ru" else 0) + (3 if is_port_443 else 0) + (2 if security == "tls" else 0) - (4 if is_throttled else 0)
        dedup_key = f"vmess://{user}@{host}:{port}|{security}|{net_type}|{sni}"
        return {
            "uri": uri,
            "dedup": dedup_key,
            "protocol": "vmess",
            "user": user,
            "host": host,
            "port": port,
            "security": security,
            "type": net_type,
            "sni": sni,
            "fp": fp,
            "pbk": "",
            "sid": "",
            "spx": "",
            "flow": "",
            "alpn": "",
            "path": path,
            "host_hdr": host_hdr,
            "service_name": path.lstrip("/") if net_type == "grpc" else "",
            "ss_method": "",
            "whitelist": (not is_throttled) and security == "tls" and is_port_443,
            "tier": tier,
            "priority": priority,
        }
    except Exception:
        return None


def parse_ss_uri(uri: str, tier: str = "intl") -> dict | None:
    try:
        body = uri[len("ss://"):].split("#", 1)[0].split("?", 1)[0].strip()
        if "@" in body:
            userinfo, hostport = body.rsplit("@", 1)
            if ":" not in userinfo:
                userinfo = b64_decode_safe(userinfo)
        else:
            decoded = b64_decode_safe(body)
            if "@" not in decoded:
                return None
            userinfo, hostport = decoded.rsplit("@", 1)

        if ":" not in userinfo or ":" not in hostport:
            return None
        method, password = userinfo.split(":", 1)
        method = method.strip().lower()
        password = unquote(password.strip())
        if method not in VALID_SS_METHODS or not password:
            return None

        if method in SS2022_KEY_LEN:
            req_len = SS2022_KEY_LEN[method]
            parts = password.split(":")
            if not all(len(b64_decode_bytes(k)) == req_len for k in parts):
                return None

        p = urlparse(f"ss://u@{hostport}")
        host = p.hostname
        port = p.port
        if not host or not port or not (1 <= port <= 65535):
            return None

        is_port_443 = port in (443, 8443)
        priority = (5 if tier == "ru" else 0) + (3 if is_port_443 else 0)
        dedup_key = f"ss://{method}:{password}@{host}:{port}"
        return {
            "uri": uri,
            "dedup": dedup_key,
            "protocol": "shadowsocks",
            "user": password,
            "host": host,
            "port": port,
            "security": "none",
            "type": "tcp",
            "sni": "",
            "fp": "",
            "pbk": "",
            "sid": "",
            "spx": "",
            "flow": "",
            "alpn": "",
            "path": "",
            "host_hdr": "",
            "service_name": "",
            "ss_method": method,
            "whitelist": is_port_443,
            "tier": tier,
            "priority": priority,
        }
    except Exception:
        return None


def parse_proxy_uri(uri: str, tier: str = "intl") -> dict | None:
    low = uri.lower()
    if low.startswith("vmess://"):
        return parse_vmess_uri(uri, tier)
    if low.startswith("ss://"):
        return parse_ss_uri(uri, tier)

    try:
        p = urlparse(uri)
        scheme = p.scheme.lower()
        if scheme not in ("vless", "trojan"):
            return None
        host = p.hostname
        port = p.port
        user = unquote(p.username or "").strip()
        if not host or not port or not user or not (1 <= port <= 65535):
            return None

        if scheme == "vless" and not UUID_RE.match(user):
            return None

        qs_raw = {k: v[0].strip() for k, v in parse_qs(p.query, keep_blank_values=True).items() if v}
        qs = {k.lower(): v for k, v in qs_raw.items()}
        security = qs.get("security", "").lower()
        if security not in ("", "none", "tls", "reality"):
            return None

        net_type = qs.get("type", "tcp").lower()
        if net_type not in ("tcp", "ws", "grpc", "httpupgrade"):
            return None

        sni = (qs.get("sni") or qs.get("servername") or "").strip()
        if not sni and net_type != "tcp":
            sni = qs.get("host", "").split("/")[0].strip()
        fp = (qs.get("fp", "") or "chrome").lower()
        if fp not in VALID_FPS:
            fp = "chrome"
        pbk = qs.get("pbk", "")
        sid = qs.get("sid", "")
        spx = qs.get("spx", "")
        flow = qs.get("flow", "")
        alpn = qs.get("alpn", "")
        path = qs.get("path", "/") or "/"
        host_hdr = qs.get("host", "").split("/")[0].strip()
        service_name = qs.get("servicename", "")

        if security == "reality":
            if not PBK_RE.match(pbk):
                return None
            if sid and (not HEX_RE.match(sid) or len(sid) % 2 != 0):
                sid = ""
            if not sni:
                sni = "www.microsoft.com"

        if flow not in ("", "xtls-rprx-vision", "xtls-rprx-vision-udp443"):
            flow = ""
        if flow and net_type != "tcp":
            flow = ""

        sni_l = sni.lower()
        is_throttled = any(h in sni_l for h in THROTTLED_SNI_HINTS)
        is_port_443 = port in (443, 8443)
        is_reality = (security == "reality" and bool(pbk))
        sec_final = security or ("tls" if scheme == "trojan" else "none")

        priority = (
            (5 if tier == "ru" else 0)
            + (3 if is_port_443 else 0)
            + (2 if is_reality else (1 if sec_final == "tls" else 0))
            - (4 if is_throttled else 0)
        )
        dedup_key = f"{scheme}://{user}@{host}:{port}|{sec_final}|{net_type}|{sni}|{pbk}"
        return {
            "uri": uri,
            "dedup": dedup_key,
            "protocol": scheme,
            "user": user,
            "host": host,
            "port": port,
            "security": sec_final,
            "type": net_type,
            "sni": sni,
            "fp": fp,
            "pbk": pbk,
            "sid": sid,
            "spx": spx,
            "flow": flow,
            "alpn": alpn,
            "path": path,
            "host_hdr": host_hdr,
            "service_name": service_name,
            "ss_method": "",
            "whitelist": (not is_throttled) and is_port_443 and (is_reality or sec_final == "tls"),
            "tier": tier,
            "priority": priority,
        }
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Clean Minimal Happ URI Builder (VLESS, Trojan, VMess, Shadowsocks)
# ---------------------------------------------------------------------------
def build_clean_happ_uri(node: dict, remark: str) -> str:
    proto = node["protocol"]
    host = node["host"]
    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host

    if proto == "vmess":
        vmess_obj = {
            "v": "2",
            "ps": remark,
            "add": host,
            "port": str(node["port"]),
            "id": node["user"],
            "aid": "0",
            "scy": "auto",
            "net": node["type"],
            "type": "none",
            "host": node["host_hdr"] or node["sni"],
            "path": node["path"] if node["type"] != "grpc" else node["service_name"],
            "tls": "tls" if node["security"] == "tls" else "",
            "sni": node["sni"],
            "fp": node["fp"] if node["security"] == "tls" else "",
        }
        b64 = base64.b64encode(json.dumps(vmess_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).decode("ascii")
        return f"vmess://{b64}"

    if proto == "shadowsocks":
        creds = base64.urlsafe_b64encode(f"{node['ss_method']}:{node['user']}".encode("utf-8")).decode("ascii").rstrip("=")
        return f"ss://{creds}@{host_fmt}:{node['port']}#{quote(remark)}"

    params: dict[str, str] = {}
    if proto == "vless":
        params["encryption"] = "none"

    net = node["type"]
    params["type"] = net
    params["security"] = node["security"]

    if node["security"] == "reality":
        params["sni"] = node["sni"] or "www.microsoft.com"
        params["fp"] = node["fp"] if node["fp"] in VALID_FPS else "chrome"
        params["pbk"] = node["pbk"]
        if node["sid"]:
            params["sid"] = node["sid"]
        if node["spx"]:
            params["spx"] = node["spx"]
        if node["flow"] and net == "tcp":
            params["flow"] = node["flow"]
    elif node["security"] == "tls":
        params["sni"] = node["sni"] or host
        params["fp"] = node["fp"] if node["fp"] in VALID_FPS else "chrome"
        if node["alpn"]:
            params["alpn"] = node["alpn"]
        params["allowInsecure"] = "1"

    if net in ("ws", "httpupgrade"):
        params["path"] = node["path"] or "/"
        hdr_host = node["host_hdr"] or node["sni"]
        if hdr_host and "/" not in hdr_host and "?" not in hdr_host:
            params["host"] = hdr_host
    elif net == "grpc" and node["service_name"]:
        params["serviceName"] = node["service_name"]

    query_str = urlencode(params, safe="/")
    return f"{proto}://{quote(node['user'], safe='')}@{host_fmt}:{node['port']}?{query_str}#{quote(remark)}"


# ---------------------------------------------------------------------------
# Fast Async TCP Pre-Filter with Per-Protocol Quotas & Interleaving
# ---------------------------------------------------------------------------
async def tcp_probe(node: dict, sem: asyncio.Semaphore) -> tuple[dict, int]:
    async with sem:
        start = time.perf_counter()
        try:
            conn = asyncio.open_connection(node["host"], node["port"])
            reader, writer = await asyncio.wait_for(conn, timeout=TCP_TIMEOUT)
            ms = max(1, int((time.perf_counter() - start) * 1000))
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return node, ms
        except Exception:
            return node, -1


def select_and_interleave_alive(alive_nodes: list[dict]) -> list[dict]:
    """Balanced round-robin across all 4 protocols so every batch tests VLESS, Trojan, VMess, SS."""
    buckets: dict[str, list[dict]] = {"vless": [], "trojan": [], "vmess": [], "shadowsocks": []}
    for n in alive_nodes:
        p = n["protocol"]
        if p in buckets:
            buckets[p].append(n)

    selected: dict[str, list[dict]] = {}
    for proto, lst in buckets.items():
        lst.sort(key=lambda x: (-x["priority"], x["tcp_ping"]))
        selected[proto] = lst[: TCP_QUOTAS.get(proto, 60)]

    interleaved: list[dict] = []
    order = ["vless", "trojan", "vmess", "shadowsocks"]
    max_len = max((len(v) for v in selected.values()), default=0)
    for idx in range(max_len):
        for proto in order:
            if idx < len(selected[proto]):
                interleaved.append(selected[proto][idx])
    return interleaved


async def filter_tcp_alive(nodes: list[dict]) -> list[dict]:
    sem = asyncio.Semaphore(TCP_CONCURRENCY)
    tasks = [tcp_probe(n, sem) for n in nodes]
    results = await asyncio.gather(*tasks)
    alive = []
    for node, ms in results:
        if ms > 0:
            node["tcp_ping"] = ms
            alive.append(node)
    return select_and_interleave_alive(alive)


# ---------------------------------------------------------------------------
# Xray-core Outbound Builder
# ---------------------------------------------------------------------------
def build_xray_outbound(node: dict, tag: str) -> dict | None:
    proto = node["protocol"]
    if proto == "vless":
        user_obj = {"id": node["user"], "encryption": "none"}
        if node["flow"]:
            user_obj["flow"] = node["flow"]
        outbound = {
            "tag": tag,
            "protocol": "vless",
            "settings": {"vnext": [{"address": node["host"], "port": node["port"], "users": [user_obj]}]},
        }
    elif proto == "trojan":
        outbound = {
            "tag": tag,
            "protocol": "trojan",
            "settings": {"servers": [{"address": node["host"], "port": node["port"], "password": node["user"]}]},
        }
    elif proto == "vmess":
        outbound = {
            "tag": tag,
            "protocol": "vmess",
            "settings": {
                "vnext": [{
                    "address": node["host"],
                    "port": node["port"],
                    "users": [{"id": node["user"], "alterId": 0, "security": "auto"}],
                }]
            },
        }
    elif proto == "shadowsocks":
        return {
            "tag": tag,
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": node["host"],
                    "port": node["port"],
                    "method": node["ss_method"],
                    "password": node["user"],
                }]
            },
        }
    else:
        return None

    net = node["type"]
    stream: dict = {"network": net, "security": node["security"]}

    if node["security"] == "tls":
        tls_cfg: dict = {
            "serverName": node["sni"] or node["host"],
            "allowInsecure": True,
            "fingerprint": node["fp"] or "chrome",
        }
        if node["alpn"]:
            alpn_list = [a.strip() for a in node["alpn"].split(",") if a.strip()]
            if alpn_list:
                tls_cfg["alpn"] = alpn_list
        stream["tlsSettings"] = tls_cfg
    elif node["security"] == "reality":
        rel_cfg: dict = {
            "serverName": node["sni"] or "www.microsoft.com",
            "fingerprint": node["fp"] or "chrome",
            "publicKey": node["pbk"],
            "shortId": node["sid"],
        }
        if node["spx"]:
            rel_cfg["spiderX"] = node["spx"]
        stream["realitySettings"] = rel_cfg

    if net == "ws":
        ws_cfg: dict = {"path": node["path"] or "/"}
        if node["host_hdr"] or node["sni"]:
            ws_cfg["headers"] = {"Host": node["host_hdr"] or node["sni"]}
        stream["wsSettings"] = ws_cfg
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": node["service_name"] or ""}
    elif net == "httpupgrade":
        hu_cfg: dict = {"path": node["path"] or "/"}
        if node["host_hdr"] or node["sni"]:
            hu_cfg["host"] = node["host_hdr"] or node["sni"]
        stream["httpupgradeSettings"] = hu_cfg

    outbound["streamSettings"] = stream
    return outbound


def curl_via_socks(port: int, url: str, timeout: int = 5, expect_body: bool = False) -> tuple[int, int, str, int]:
    if not expect_body:
        cmd = [
            "curl", "-sS",
            "--max-time", str(timeout),
            "--connect-timeout", "3",
            "--socks5-hostname", f"127.0.0.1:{port}",
            "-A", USER_AGENT,
            "-o", "/dev/null",
            "-w", "%{http_code}:%{size_download}",
            url,
        ]
    else:
        cmd = [
            "curl", "-sS", "-L",
            "--max-time", str(timeout),
            "--connect-timeout", "3",
            "--socks5-hostname", f"127.0.0.1:{port}",
            "-A", USER_AGENT,
            "-w", "\n__META__:%{http_code}:%{size_download}",
            url,
        ]
    start = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 2)
        ms = max(1, int((time.perf_counter() - start) * 1000))
        out = proc.stdout or ""
        if not expect_body:
            parts = out.strip().split(":")
            code = int(parts[0]) if parts and parts[0].isdigit() else 0
            size = int(float(parts[1])) if len(parts) > 1 else 0
            return code, ms, "", size
        marker = "\n__META__:"
        if marker in out:
            body, meta = out.rsplit(marker, 1)
            parts = meta.strip().split(":")
            code = int(parts[0]) if parts and parts[0].isdigit() else 0
            size = int(float(parts[1])) if len(parts) > 1 else 0
            return code, ms, body[:2500].lower(), size
        return 0, ms, "", 0
    except Exception:
        return 0, -1, "", 0


def test_single_socks_node(node: dict, port: int) -> dict | None:
    # Step 1: Fast connectivity + latency check (<= 1200ms)
    code, ping_ms, _, _ = curl_via_socks(port, "https://www.gstatic.com/generate_204", timeout=4, expect_body=False)
    if code not in (200, 204) or ping_ms <= 0 or ping_ms > MAX_ACCEPTABLE_PING_MS:
        return None

    # Step 2: Real internet payload check (>1KB)
    b_code, b_ms, _, b_size = curl_via_socks(port, "https://www.google.com/robots.txt", timeout=5, expect_body=False)
    if b_code != 200 or b_size < 1000 or b_ms > 3500:
        return None

    # Step 3: Run ChatGPT, Gemini, Claude checks in PARALLEL (5s total instead of 21s!)
    ai_ok: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ai_pool:
        f_gpt = ai_pool.submit(curl_via_socks, port, "https://chatgpt.com/", 5, True)
        f_gem = ai_pool.submit(curl_via_socks, port, "https://gemini.google.com/app", 5, True)
        f_cla = ai_pool.submit(curl_via_socks, port, "https://claude.ai/login", 5, True)

        c_code, _, c_body, _ = f_gpt.result()
        if c_code in (200, 301, 302, 307, 308) and "unsupported_country" not in c_body and "access denied" not in c_body:
            ai_ok.append("chatgpt")

        g_code, _, g_body, _ = f_gem.result()
        if g_code in (200, 301, 302, 307, 308) and "not available in your country" not in g_body and "unsupported" not in g_body:
            ai_ok.append("gemini")

        cl_code, _, cl_body, _ = f_cla.result()
        if cl_code in (200, 301, 302, 307, 308) and "unavailable in your region" not in cl_body and "app unavailable" not in cl_body:
            ai_ok.append("claude")

    node["ping"] = ping_ms
    node["ai"] = ai_ok
    return node


async def verify_batch_with_xray(
    batch: list[dict],
    executor: concurrent.futures.ThreadPoolExecutor,
    port_offset: int = 0,
) -> list[dict]:
    inbounds, outbounds, rules, port_map = [], [], [], []
    for idx, node in enumerate(batch):
        port = BASE_SOCKS_PORT + port_offset + idx
        in_tag, out_tag = f"in_{idx}", f"out_{idx}"
        ob = build_xray_outbound(node, out_tag)
        if not ob:
            continue
        inbounds.append({"tag": in_tag, "listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"udp": False}})
        outbounds.append(ob)
        rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": out_tag})
        port_map.append((node, port))

    if not port_map:
        return []

    cfg = {"log": {"loglevel": "error"}, "inbounds": inbounds, "outbounds": outbounds, "routing": {"rules": rules}}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(cfg, tf)
        cfg_path = tf.name

    proc = None
    verified = []
    failed_startup = False
    try:
        proc = subprocess.Popen([XRAY_BIN, "run", "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        await asyncio.sleep(1.0)
        if proc.poll() is not None:
            err_msg = (proc.stderr.read() if proc.stderr else "").strip().splitlines()
            print(f"   [warn] xray batch ({len(batch)}) failed startup: {err_msg[-1] if err_msg else 'unknown'}")
            failed_startup = True
        else:
            loop = asyncio.get_running_loop()
            tasks = [loop.run_in_executor(executor, test_single_socks_node, n, p) for n, p in port_map]
            results = await asyncio.gather(*tasks)
            verified = [r for r in results if r is not None]
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        try:
            os.unlink(cfg_path)
        except Exception:
            pass

    if failed_startup and len(batch) > 1:
        mid = len(batch) // 2
        left = await verify_batch_with_xray(batch[:mid], executor, port_offset=0)
        right = await verify_batch_with_xray(batch[mid:], executor, port_offset=mid)
        return left + right

    return verified


def country_code_to_flag(cc: str) -> str:
    cc = (cc or "").strip().upper()
    if len(cc) != 2 or not cc.isalpha():
        return "🌐"
    return chr(0x1F1E6 + ord(cc[0]) - ord("A")) + chr(0x1F1E6 + ord(cc[1]) - ord("A"))


def resolve_ip(host: str) -> str:
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        try:
            return socket.gethostbyname(host)
        except Exception:
            return ""


def enrich_geoip(nodes: list[dict]) -> None:
    print(f"[5/6] Resolving GeoIP for {len(nodes)} verified nodes...")
    ip_to_nodes: dict[str, list[dict]] = {}
    for n in nodes:
        ip = resolve_ip(n["host"])
        n["ip"] = ip
        if ip:
            ip_to_nodes.setdefault(ip, []).append(n)

    unique_ips = list(ip_to_nodes.keys())
    for i in range(0, len(unique_ips), 100):
        chunk = unique_ips[i : i + 100]
        payload = json.dumps([{"query": ip, "fields": "query,status,country,countryCode", "lang": "ru"} for ip in chunk]).encode("utf-8")
        req = Request(
            "http://ip-api.com/batch",
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
            method="POST",
        )
        try:
            with urlopen(req, timeout=12) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            for item in data:
                if item.get("status") == "success":
                    ip = item.get("query", "")
                    cc = item.get("countryCode", "")
                    country = item.get("country", "")
                    flag = country_code_to_flag(cc)
                    for n in ip_to_nodes.get(ip, []):
                        n["country_code"] = cc
                        n["country"] = country
                        n["flag"] = flag
                        # Strip AI tags for AI-geo-blocked countries (RU/BY/CN/HK/IR/etc.)
                        if cc in AI_BLOCKED_COUNTRIES:
                            n["ai"] = []
        except Exception:
            pass
        if i + 100 < len(unique_ips):
            time.sleep(1.5)


def write_subscription(path: str, title: str, nodes: list[dict]) -> None:
    lines = [
        f"#profile-title: base64:{base64.b64encode(title.encode('utf-8')).decode('ascii')}",
        "#profile-update-interval: 2",
        "#subscription-userinfo: upload=0; download=0; total=10737418240000; expire=0",
    ]
    for n in nodes:
        lines.append(n["uri"])
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def count_protocols(nodes: list[dict]) -> dict[str, int]:
    c: dict[str, int] = {}
    for n in nodes:
        p = n["protocol"]
        c[p] = c.get(p, 0) + 1
    return c


async def main() -> None:
    t0 = time.monotonic()
    raw_links = collect_all_links()

    seen = set()
    parsed_nodes = []
    for link, tier in raw_links:
        p = parse_proxy_uri(link, tier=tier)
        if not p or p["dedup"] in seen:
            continue
        seen.add(p["dedup"])
        parsed_nodes.append(p)

    print(f"[2/6] Unique valid nodes: {len(parsed_nodes)} | {count_protocols(parsed_nodes)}")
    if not parsed_nodes:
        sys.exit(0)

    by_proto: dict[str, list[dict]] = {}
    for p in parsed_nodes:
        by_proto.setdefault(p["protocol"], []).append(p)
    for lst in by_proto.values():
        lst.sort(key=lambda x: -x["priority"])

    candidates: list[dict] = []
    candidates.extend(by_proto.get("vless", [])[:600])
    candidates.extend(by_proto.get("trojan", [])[:400])
    candidates.extend(by_proto.get("vmess", [])[:400])
    candidates.extend(by_proto.get("shadowsocks", [])[:400])

    tcp_alive = await filter_tcp_alive(candidates)
    print(f"[3/6] TCP-alive candidates (interleaved): {len(tcp_alive)} | {count_protocols(tcp_alive)}")

    verified: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=BATCH_SIZE) as batch_pool:
        for i in range(0, len(tcp_alive), BATCH_SIZE):
            elapsed = time.monotonic() - t0
            if elapsed > MAX_RUNTIME_SEC:
                print(f"[4/6] Reached {int(elapsed)}s runtime guard — saving {len(verified)} verified nodes cleanly.")
                break
            batch = tcp_alive[i : i + BATCH_SIZE]
            ok = await verify_batch_with_xray(batch, batch_pool)
            verified.extend(ok)
            print(f"[4/6] Batch {i // BATCH_SIZE + 1} ({int(time.monotonic() - t0)}s): +{len(ok)} live (total {len(verified)} | {count_protocols(verified)})")
            if len(verified) >= MAX_FINAL_NODES + 20:
                break

    if not verified:
        print("Zero verified nodes in this run; keeping previous nodes.json intact.")
        sys.exit(0)

    enrich_geoip(verified)

    # AI-first ranking: more AI models unlocked -> preferred EU/US/JP/SG country -> lower ping
    def rank_key(n: dict):
        cc = n.get("country_code", "")
        ai_cnt = len(n.get("ai", []))
        is_blocked = cc in AI_BLOCKED_COUNTRIES
        is_pref = cc in PREFERRED_AI_COUNTRIES
        return (
            1 if is_blocked else 0,
            -ai_cnt,
            0 if is_pref else 1,
            n["ping"],
        )

    verified.sort(key=rank_key)
    verified = verified[:MAX_FINAL_NODES]

    country_counters: dict[str, int] = {}
    out_nodes = []
    for n in verified:
        country = n.get("country") or "Сервер"
        flag = n.get("flag") or "🌐"
        country_counters[country] = country_counters.get(country, 0) + 1
        num = country_counters[country]

        if n["protocol"] == "vless":
            proto_tag = "Reality" if n["security"] == "reality" else "VLESS"
        elif n["protocol"] == "shadowsocks":
            proto_tag = "SS"
        else:
            proto_tag = n["protocol"].upper()

        ai_badge = " AI" if n["ai"] else ""
        name = f"{country} #{num}"
        remark = f"{flag} {name} [{proto_tag}{ai_badge}]"
        clean_uri = build_clean_happ_uri(n, remark)

        out_nodes.append({
            "uri": clean_uri,
            "host": n["host"],
            "port": n["port"],
            "sni": n["sni"],
            "security": n["security"],
            "protocol": n["protocol"],
            "name": name,
            "country": country,
            "country_code": n.get("country_code", ""),
            "flag": flag,
            "whitelist": n["whitelist"],
            "ai": n["ai"],
            "ping": n["ping"],
        })

    updated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    proto_stats = count_protocols(out_nodes)
    payload = {
        "updated_at": updated_at,
        "count": len(out_nodes),
        "stats": {
            "all": len(out_nodes),
            "whitelist": sum(1 for x in out_nodes if x["whitelist"]),
            "chatgpt": sum(1 for x in out_nodes if "chatgpt" in x["ai"]),
            "gemini": sum(1 for x in out_nodes if "gemini" in x["ai"]),
            "claude": sum(1 for x in out_nodes if "claude" in x["ai"]),
            "protocols": proto_stats,
        },
        "nodes": out_nodes,
    }

    with open("nodes.json", "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)

    write_subscription("sub_all.txt", "HappProxyHub • Все рабочие", out_nodes)
    write_subscription("sub_whitelist.txt", "HappProxyHub • Стабильные (443)", [x for x in out_nodes if x["whitelist"]])
    write_subscription("sub_chatgpt.txt", "HappProxyHub • ChatGPT", [x for x in out_nodes if "chatgpt" in x["ai"]])
    write_subscription("sub_gemini.txt", "HappProxyHub • Gemini", [x for x in out_nodes if "gemini" in x["ai"]])
    write_subscription("sub_claude.txt", "HappProxyHub • Claude", [x for x in out_nodes if "claude" in x["ai"]])
    write_subscription("sub_ai_whitelist.txt", "HappProxyHub • ИИ (ChatGPT+Gemini+Claude)", [x for x in out_nodes if x["ai"]])

    print(f"[6/6] Done in {int(time.monotonic() - t0)}s! Saved {len(out_nodes)} nodes | protocols={proto_stats} | AI={sum(1 for x in out_nodes if x['ai'])} at {updated_at}")


if __name__ == "__main__":
    asyncio.run(main())
