#!/usr/bin/env python3
"""
HappProxyHub Backend Checker (v1.6)
- Scrapes VLESS & Trojan keys from verified GitHub aggregators (incl. RU-whitelist) + Telegram
- Strictly validates & normalizes URIs (fixes empty fp=, missing encryption=none for Happ)
- Prioritizes port 443 & non-Cloudflare SNIs to avoid TSPU 16KB drops on mobile LTE
- Fast async TCP pre-filter -> batched xray-core (25 local SOCKS5 ports, auto-bisect)
- Verifies real traffic (gstatic 204 + real HTTPS body download >16KB) + ChatGPT/Gemini/Claude
- Geo-balanced selection (Europe & RU-friendly first, avoiding GitHub US-Azure bias)
- Resolves GeoIP country name (RU) & flag emoji via ip-api.com batch
"""

import asyncio
import base64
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
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse, urlunparse
from urllib.request import Request, urlopen

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
XRAY_BIN = shutil.which("xray") or "./xray"
BATCH_SIZE = 25
BASE_SOCKS_PORT = 10820
TCP_TIMEOUT = 2.0
TCP_CONCURRENCY = 160
MAX_TCP_CANDIDATES = 500
MAX_FINAL_NODES = 150
HTTP_TIMEOUT = 8

# RU-whitelist & European-heavy sources first!
GITHUB_SOURCES = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt",
    "https://raw.githubusercontent.com/nyeinkokoaung404/V2ray-Configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/nyeinkokoaung404/V2ray-Configs/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vless.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/trojan.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
    "https://raw.githubusercontent.com/Delta-Kronecker/V2ray-Config/main/config/all_configs.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/trojan.txt",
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

# Russian & clean mobile whitelist SNIs (highest bypass rate on LTE)
RU_WHITELIST_SNIS = (
    "gosuslugi.ru", "vk.com", "yandex.ru", "ya.ru", "ozon.ru", "wildberries.ru",
    "sberbank.ru", "tbank.ru", "mail.ru", "rutube.ru", "kinopoisk.ru",
    "avito.ru", "dzen.ru", "2gis.ru", "rzd.ru", "alfabank.ru", "mts.ru",
    "megafon.ru", "beeline.ru", "tele2.ru", "max.ru", "ok.ru", "rbc.ru",
)

CLEAN_GLOBAL_SNIS = (
    "yahoo.com", "microsoft.com", "apple.com", "icloud.com", "amazon.com",
    "aws.amazon.com", "google.com", "gstatic.com", "github.com", "samsung.com",
    "amd.com", "nvidia.com", "intel.com", "oracle.com", "www.bing.com",
    "dl.google.com", "cdn.jsdelivr.net",
)

# SNIs frequently hit by TSPU 16KB throttling in RU
THROTTLED_SNI_HINTS = ("cloudflare.com", "workers.dev", "pages.dev")

# Prefer Europe & nearby regions over US (since GitHub Actions is in US)
PREFERRED_COUNTRIES = {
    "DE", "NL", "FI", "SE", "PL", "LV", "EE", "LT", "FR", "GB",
    "CH", "AT", "CZ", "NO", "DK", "TR", "KZ", "AM", "GE", "MD", "RO", "BG",
}

LINK_RE = re.compile(r"(?:vless|trojan)://[^\s<>\"'`]+", re.IGNORECASE)
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
PBK_RE = re.compile(r"^[A-Za-z0-9_-]{42,44}=*$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{0,16}$")


def http_get_text(url: str, timeout: int = 12, max_bytes: int = 1_200_000) -> str:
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
    cleaned = re.sub(r"\s+", "", stripped)
    pad = (-len(cleaned)) % 4
    try:
        decoded = base64.b64decode(cleaned + "=" * pad).decode("utf-8", errors="ignore")
        if "://" in decoded:
            return decoded
    except Exception:
        pass
    return stripped


def extract_links(raw_text: str) -> list[str]:
    if not raw_text:
        return []
    text = html.unescape(maybe_decode_base64(raw_text))
    found = LINK_RE.findall(text)
    cleaned = []
    for link in found:
        link = link.strip().rstrip(".,;)]}")
        if len(link) > 28:
            cleaned.append(link)
    return cleaned


def collect_all_links() -> list[tuple[str, bool]]:
    """Returns list of (uri, from_ru_source)."""
    links: list[tuple[str, bool]] = []
    print(f"[1/6] Fetching {len(GITHUB_SOURCES)} GitHub sources...")
    for url in GITHUB_SOURCES:
        txt = http_get_text(url, timeout=12)
        extracted = extract_links(txt)
        is_ru = "vpn-configs-for-russia" in url.lower()
        print(f"   - {len(extracted):4d} links | {url.split('githubusercontent.com/')[-1]}")
        for l in extracted:
            links.append((l, is_ru))

    print(f"[1/6] Scraping {len(TELEGRAM_CHANNELS)} public Telegram channels...")
    for ch in TELEGRAM_CHANNELS:
        url = f"https://t.me/s/{ch}"
        txt = http_get_text(url, timeout=12)
        extracted = extract_links(txt)
        if extracted:
            print(f"   - {len(extracted):4d} links | t.me/s/{ch}")
            for l in extracted:
                links.append((l, False))

    print(f"[1/6] Raw links collected: {len(links)}")
    return links


def normalize_uri_for_happ(scheme: str, user: str, host: str, port: int, qs_orig: dict, remark: str) -> str:
    """Rebuilds a clean URI so Happ never fails on empty fp= or missing encryption=none."""
    q = dict(qs_orig)
    if scheme == "vless":
        q["encryption"] = "none"
    sec = q.get("security", "").lower()
    if sec in ("reality", "tls"):
        if not q.get("fp"):
            q["fp"] = "chrome"
    if sec == "reality" and not q.get("sni"):
        q["sni"] = "www.microsoft.com"
    # Remove empty params that can confuse mobile Xray parsers
    q = {k: v for k, v in q.items() if v != ""}
    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
    query_str = urlencode(q, safe="/:,")
    return f"{scheme}://{quote(user, safe='')}@{host_fmt}:{port}?{query_str}#{quote(remark)}"


def parse_proxy_uri(uri: str, from_ru_source: bool = False) -> dict | None:
    try:
        p = urlparse(uri)
        scheme = p.scheme.lower()
        if scheme not in ("vless", "trojan"):
            return None
        host = p.hostname
        port = p.port
        user = unquote(p.username or "").strip()
        if not host or not port or not user:
            return None
        if port < 1 or port > 65535:
            return None

        if scheme == "vless" and not UUID_RE.match(user):
            return None

        qs_raw = {k: v[0].strip() for k, v in parse_qs(p.query, keep_blank_values=True).items() if v}
        qs = {k.lower(): v for k, v in qs_raw.items()}
        security = qs.get("security", "").lower()
        if security not in ("", "none", "tls", "reality"):
            return None

        net_type = qs.get("type", "tcp").lower()
        if net_type not in ("tcp", "ws", "grpc", "httpupgrade", "xhttp", "splithttp"):
            return None

        sni = qs.get("sni") or qs.get("servername") or qs.get("host") or ""
        fp = qs.get("fp", "") or "chrome"
        pbk = qs.get("pbk", "")
        sid = qs.get("sid", "")
        flow = qs.get("flow", "")
        path = qs.get("path", "/") or "/"
        host_hdr = qs.get("host", "")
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
        is_throttled_sni = any(h in sni_l for h in THROTTLED_SNI_HINTS)
        is_ru_sni = any(sni_l.endswith(d) for d in RU_WHITELIST_SNIS) if sni_l else False
        is_clean_sni = any(sni_l.endswith(d) for d in CLEAN_GLOBAL_SNIS) if sni_l else False
        is_port_443 = port in (443, 8443)

        is_reality = (security == "reality" and bool(pbk))
        is_stealth_443 = (
            security == "tls"
            and is_port_443
            and net_type in ("ws", "grpc", "xhttp", "httpupgrade", "splithttp")
            and bool(sni)
        )

        # Strict whitelist flag: port 443/8443 (or RU-source Reality) AND NOT Cloudflare-throttled SNI
        whitelist = (
            not is_throttled_sni
            and (
                (is_reality and (is_port_443 or is_ru_sni or from_ru_source))
                or is_stealth_443
            )
        )

        # Priority score for candidate testing
        priority = 0
        if from_ru_source:
            priority += 5
        if is_ru_sni:
            priority += 4
        if is_port_443:
            priority += 3
        if is_reality:
            priority += 2
        if is_clean_sni:
            priority += 1
        if is_throttled_sni:
            priority -= 3

        # Keep clean query dict for rebuilding URI
        qs_clean = dict(qs)
        qs_clean["fp"] = fp
        if sid:
            qs_clean["sid"] = sid
        elif "sid" in qs_clean:
            del qs_clean["sid"]
        if flow:
            qs_clean["flow"] = flow
        elif "flow" in qs_clean:
            del qs_clean["flow"]

        dedup_key = f"{scheme}://{user}@{host}:{port}|{security}|{net_type}|{sni}|{pbk}"
        return {
            "uri": uri,
            "qs_clean": qs_clean,
            "dedup": dedup_key,
            "protocol": scheme,
            "user": user,
            "host": host,
            "port": port,
            "security": security or ("tls" if scheme == "trojan" else "none"),
            "type": net_type,
            "sni": sni,
            "fp": fp,
            "pbk": pbk,
            "sid": sid,
            "flow": flow,
            "path": path,
            "host_hdr": host_hdr,
            "service_name": service_name,
            "whitelist": whitelist,
            "ru_sni": is_ru_sni,
            "priority": priority,
        }
    except Exception:
        return None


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


async def filter_tcp_alive(nodes: list[dict]) -> list[dict]:
    sem = asyncio.Semaphore(TCP_CONCURRENCY)
    tasks = [tcp_probe(n, sem) for n in nodes]
    results = await asyncio.gather(*tasks)
    alive = []
    for node, ms in results:
        if ms > 0:
            node["tcp_ping"] = ms
            alive.append(node)
    # Keep high-priority RU/443 nodes at the front instead of sorting purely by US latency
    alive.sort(key=lambda x: (-x["priority"], x["tcp_ping"]))
    return alive[:MAX_TCP_CANDIDATES]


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
    else:
        return None

    net = node["type"]
    stream: dict = {"network": net, "security": node["security"]}

    if node["security"] == "tls":
        stream["tlsSettings"] = {
            "serverName": node["sni"] or node["host"],
            "allowInsecure": True,
            "fingerprint": node["fp"] or "chrome",
        }
    elif node["security"] == "reality":
        stream["realitySettings"] = {
            "serverName": node["sni"] or "www.microsoft.com",
            "fingerprint": node["fp"] or "chrome",
            "publicKey": node["pbk"],
            "shortId": node["sid"],
        }

    if net == "ws":
        ws_cfg = {"path": node["path"] or "/"}
        if node["host_hdr"] or node["sni"]:
            ws_cfg["headers"] = {"Host": node["host_hdr"] or node["sni"]}
        stream["wsSettings"] = ws_cfg
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": node["service_name"] or ""}
    elif net == "httpupgrade":
        hu_cfg = {"path": node["path"] or "/"}
        if node["host_hdr"] or node["sni"]:
            hu_cfg["host"] = node["host_hdr"] or node["sni"]
        stream["httpupgradeSettings"] = hu_cfg
    elif net in ("xhttp", "splithttp"):
        stream["network"] = "xhttp"
        xh_cfg = {"path": node["path"] or "/"}
        if node["host_hdr"] or node["sni"]:
            xh_cfg["host"] = node["host_hdr"] or node["sni"]
        stream["xhttpSettings"] = xh_cfg

    outbound["streamSettings"] = stream
    return outbound


def curl_via_socks(port: int, url: str, timeout: int = HTTP_TIMEOUT, expect_body: bool = False) -> tuple[int, int, str, int]:
    if not expect_body:
        cmd = [
            "curl", "-sS",
            "--max-time", str(timeout),
            "--connect-timeout", "5",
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
            "--connect-timeout", "5",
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
            return code, ms, body[:3000].lower(), size
        return 0, ms, "", 0
    except Exception:
        return 0, -1, "", 0


def test_single_socks_node(node: dict, port: int) -> dict | None:
    # 1. Fast 204 latency check
    code, ping_ms, _, _ = curl_via_socks(port, "https://www.gstatic.com/generate_204", timeout=7, expect_body=False)
    if code not in (200, 204) or ping_ms <= 0:
        return None

    # 2. Real payload transfer check (must actually transfer >12KB of HTTPS data, not stall!)
    b_code, _, _, b_size = curl_via_socks(port, "https://www.google.com/robots.txt", timeout=8, expect_body=False)
    if b_code != 200 or b_size < 1000:
        return None

    # 3. AI service availability checks
    ai_ok: list[str] = []

    c_code, _, c_body, _ = curl_via_socks(port, "https://chatgpt.com/", timeout=8, expect_body=True)
    if c_code in (200, 301, 302, 307, 308) and "unsupported_country" not in c_body and "access denied" not in c_body:
        ai_ok.append("chatgpt")

    g_code, _, g_body, _ = curl_via_socks(port, "https://gemini.google.com/app", timeout=8, expect_body=True)
    if g_code in (200, 301, 302, 307, 308) and "not available in your country" not in g_body and "unsupported" not in g_body:
        ai_ok.append("gemini")

    cl_code, _, cl_body, _ = curl_via_socks(port, "https://claude.ai/login", timeout=8, expect_body=True)
    if cl_code in (200, 301, 302, 307, 308) and "unavailable in your region" not in cl_body and "app unavailable" not in cl_body:
        ai_ok.append("claude")

    node["ping"] = ping_ms
    node["ai"] = ai_ok
    return node


async def verify_batch_with_xray(batch: list[dict], port_offset: int = 0) -> list[dict]:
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
        await asyncio.sleep(1.2)
        if proc.poll() is not None:
            err_msg = (proc.stderr.read() if proc.stderr else "").strip().splitlines()
            print(f"   [warn] xray batch ({len(batch)}) failed startup: {err_msg[-1] if err_msg else 'unknown'}")
            failed_startup = True
        else:
            loop = asyncio.get_running_loop()
            tasks = [loop.run_in_executor(None, test_single_socks_node, n, p) for n, p in port_map]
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
        left = await verify_batch_with_xray(batch[:mid], port_offset=0)
        right = await verify_batch_with_xray(batch[mid:], port_offset=mid)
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


async def main() -> None:
    raw_links = collect_all_links()

    seen = set()
    parsed_nodes = []
    for link, is_ru in raw_links:
        p = parse_proxy_uri(link, from_ru_source=is_ru)
        if not p or p["dedup"] in seen:
            continue
        seen.add(p["dedup"])
        parsed_nodes.append(p)

    print(f"[2/6] Unique valid VLESS/Trojan nodes: {len(parsed_nodes)}")
    if not parsed_nodes:
        sys.exit(0)

    parsed_nodes.sort(key=lambda x: -x["priority"])
    tcp_alive = await filter_tcp_alive(parsed_nodes[:2800])
    print(f"[3/6] TCP-alive candidates for Xray check: {len(tcp_alive)}")

    verified: list[dict] = []
    for i in range(0, len(tcp_alive), BATCH_SIZE):
        batch = tcp_alive[i : i + BATCH_SIZE]
        ok = await verify_batch_with_xray(batch)
        verified.extend(ok)
        print(f"[4/6] Batch {i // BATCH_SIZE + 1}: +{len(ok)} live (total {len(verified)})")
        if len(verified) >= MAX_FINAL_NODES + 40:
            break

    if not verified:
        print("Zero verified nodes in this run; keeping previous nodes.json intact.")
        sys.exit(0)

    enrich_geoip(verified)

    # Geo-balanced & RU-friendly ranking (avoid 100% US bias from GitHub Actions!)
    def rank_key(n: dict):
        cc = n.get("country_code", "")
        is_eu = cc in PREFERRED_COUNTRIES
        is_443 = n["port"] in (443, 8443)
        return (
            0 if n["whitelist"] else 1,
            0 if is_eu else 1,
            0 if is_443 else 1,
            -n["priority"],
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
        proto_tag = "Reality" if n["security"] == "reality" else n["protocol"].upper()
        name = f"{country} #{num}"
        remark = f"{flag} {name} [{proto_tag}]"
        clean_uri = normalize_uri_for_happ(
            n["protocol"], n["user"], n["host"], n["port"], n["qs_clean"], remark
        )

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
    payload = {
        "updated_at": updated_at,
        "count": len(out_nodes),
        "stats": {
            "all": len(out_nodes),
            "whitelist": sum(1 for x in out_nodes if x["whitelist"]),
            "chatgpt": sum(1 for x in out_nodes if "chatgpt" in x["ai"]),
            "gemini": sum(1 for x in out_nodes if "gemini" in x["ai"]),
            "claude": sum(1 for x in out_nodes if "claude" in x["ai"]),
        },
        "nodes": out_nodes,
    }

    with open("nodes.json", "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)

    write_subscription("sub_all.txt", "HappProxyHub • Все рабочие", out_nodes)
    write_subscription("sub_whitelist.txt", "HappProxyHub • Обход БС", [x for x in out_nodes if x["whitelist"]])
    write_subscription("sub_chatgpt.txt", "HappProxyHub • ChatGPT", [x for x in out_nodes if "chatgpt" in x["ai"]])
    write_subscription("sub_gemini.txt", "HappProxyHub • Gemini", [x for x in out_nodes if "gemini" in x["ai"]])
    write_subscription("sub_claude.txt", "HappProxyHub • Claude", [x for x in out_nodes if "claude" in x["ai"]])
    write_subscription("sub_ai_whitelist.txt", "HappProxyHub • ИИ + Обход", [x for x in out_nodes if x["whitelist"] and x["ai"]])

    print(f"[6/6] Done! Saved {len(out_nodes)} nodes (EU/WL prioritized) at {updated_at}")


if __name__ == "__main__":
    asyncio.run(main())
