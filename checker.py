#!/usr/bin/env python3
"""
HappProxyHub Backend Checker (v1.5)
- Scrapes VLESS & Trojan keys from GitHub aggregators + public Telegram channels (t.me/s/...)
- Deduplicates & classifies whitelist-bypass candidates (Reality / TLS 443 WS/gRPC/XHTTP)
- Fast async TCP pre-filter -> batched xray-core (25 local SOCKS5 ports)
- Verifies real traffic (gstatic 204) + ChatGPT, Gemini, Claude availability
- Resolves GeoIP country name (RU) & flag emoji via ip-api.com batch
- Outputs nodes.json and 6 Happ-ready subscriptions (sub_*.txt)
"""

import asyncio
import base64
import html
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
from urllib.parse import parse_qs, quote, unquote, urlparse
from urllib.request import Request, urlopen

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
XRAY_BIN = shutil.which("xray") or "./xray"
BATCH_SIZE = 25
BASE_SOCKS_PORT = 10820
TCP_TIMEOUT = 2.0
TCP_CONCURRENCY = 160
MAX_TCP_CANDIDATES = 450
MAX_FINAL_NODES = 150
HTTP_TIMEOUT = 8

# GitHub open proxy aggregators (plain or base64 subscriptions)
GITHUB_SOURCES = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vless.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/trojan.txt",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/vless",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/trojan",
    "https://raw.githubusercontent.com/AvenCores/goida-vpn-configs/main/githubmirror/1.txt",
    "https://raw.githubusercontent.com/AvenCores/goida-vpn-configs/main/githubmirror/2.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/trojan.txt",
]

# Public Telegram channels scraped via https://t.me/s/<channel> (no API key needed)
TELEGRAM_CHANNELS = [
    "vless_v2ray_free",
    "v2ray_free_conf",
    "PrivateVPNs",
    "DirectVPN",
    "v2rayng_vpnrog",
    "OutlineVpnOfficial",
    "ConfigsHUB",
    "V2rayCollectorDonate",
    "VlessConfig",
    "vpn_tehran",
]

# Common clean masking SNI domains favored for whitelist bypass
GOOD_MASK_SNIS = (
    "yahoo.com", "microsoft.com", "apple.com", "icloud.com", "cloudflare.com",
    "amazon.com", "aws.amazon.com", "google.com", "gstatic.com", "github.com",
    "samsung.com", "amd.com", "nvidia.com", "intel.com", "oracle.com",
    "dl.google.com", "www.bing.com", "www.cloudflare.com", "cdn.jsdelivr.net",
    "gosuslugi.ru", "vk.com", "yandex.ru", "ozon.ru", "wildberries.ru",
    "sberbank.ru", "tbank.ru", "mail.ru", "rutube.ru", "kinopoisk.ru",
)

LINK_RE = re.compile(r"(?:vless|trojan)://[^\s<>\"'`]+", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Helpers: Fetching & Parsing
# ---------------------------------------------------------------------------
def http_get_text(url: str, timeout: int = 12) -> str:
    req = Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return raw.decode("utf-8", errors="ignore")
    except Exception:
        return ""


def maybe_decode_base64(text: str) -> str:
    stripped = text.strip()
    if not stripped or "://" in stripped[:200]:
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


def collect_all_links() -> list[str]:
    links: list[str] = []
    print(f"[1/6] Fetching {len(GITHUB_SOURCES)} GitHub sources...")
    for url in GITHUB_SOURCES:
        txt = http_get_text(url, timeout=12)
        extracted = extract_links(txt)
        if extracted:
            links.extend(extracted)

    print(f"[1/6] Scraping {len(TELEGRAM_CHANNELS)} public Telegram channels...")
    for ch in TELEGRAM_CHANNELS:
        url = f"https://t.me/s/{ch}"
        txt = http_get_text(url, timeout=12)
        extracted = extract_links(txt)
        if extracted:
            links.extend(extracted)

    print(f"[1/6] Raw links collected: {len(links)}")
    return links


def parse_proxy_uri(uri: str) -> dict | None:
    try:
        p = urlparse(uri)
        scheme = p.scheme.lower()
        if scheme not in ("vless", "trojan"):
            return None
        host = p.hostname
        port = p.port
        user = unquote(p.username or "")
        if not host or not port or not user:
            return None
        if port < 1 or port > 65535:
            return None

        qs = {k.lower(): v[0] for k, v in parse_qs(p.query, keep_blank_values=True).items() if v}
        security = qs.get("security", "").lower()
        net_type = qs.get("type", "tcp").lower()
        sni = qs.get("sni") or qs.get("servername") or qs.get("host") or ""
        fp = qs.get("fp", "chrome")
        pbk = qs.get("pbk", "")
        sid = qs.get("sid", "")
        flow = qs.get("flow", "")
        path = qs.get("path", "/")
        host_hdr = qs.get("host", "")
        service_name = qs.get("servicename", "")

        if security == "reality" and not pbk:
            return None

        # Structural whitelist-bypass heuristic:
        # 1) VLESS Reality (strongest camouflage)
        # 2) TLS on port 443 over WS/gRPC/XHTTP/HTTPUpgrade with valid SNI
        is_reality = (security == "reality" and bool(pbk))
        is_stealth_443 = (
            security == "tls"
            and port == 443
            and net_type in ("ws", "grpc", "xhttp", "httpupgrade", "splithttp")
            and bool(sni)
        )
        has_mask_sni = any(sni.lower().endswith(d) for d in GOOD_MASK_SNIS) if sni else False
        whitelist = is_reality or is_stealth_443

        dedup_key = f"{scheme}://{user}@{host}:{port}|{security}|{net_type}|{sni}|{pbk}"
        return {
            "uri": uri,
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
            "priority": (2 if is_reality else 0) + (1 if whitelist else 0) + (1 if has_mask_sni else 0),
        }
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Fast Async TCP Pre-Filter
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


async def filter_tcp_alive(nodes: list[dict]) -> list[dict]:
    sem = asyncio.Semaphore(TCP_CONCURRENCY)
    tasks = [tcp_probe(n, sem) for n in nodes]
    results = await asyncio.gather(*tasks)
    alive = []
    for node, ms in results:
        if ms > 0:
            node["tcp_ping"] = ms
            alive.append(node)
    # Prioritize whitelist candidates and lowest TCP latency
    alive.sort(key=lambda x: (-x["priority"], x["tcp_ping"]))
    return alive[:MAX_TCP_CANDIDATES]


# ---------------------------------------------------------------------------
# Xray-core Batch Builder & Real Traffic + AI Verification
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
            "settings": {
                "vnext": [{
                    "address": node["host"],
                    "port": node["port"],
                    "users": [user_obj],
                }]
            },
        }
    elif proto == "trojan":
        outbound = {
            "tag": tag,
            "protocol": "trojan",
            "settings": {
                "servers": [{
                    "address": node["host"],
                    "port": node["port"],
                    "password": node["user"],
                }]
            },
        }
    else:
        return None

    net = node["type"]
    if net not in ("tcp", "ws", "grpc", "httpupgrade", "xhttp", "splithttp"):
        net = "tcp"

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


def curl_via_socks(port: int, url: str, timeout: int = HTTP_TIMEOUT, expect_body: bool = False) -> tuple[int, int, str]:
    cmd = [
        "curl", "-sS", "-L",
        "--max-time", str(timeout),
        "--connect-timeout", "5",
        "--socks5-hostname", f"127.0.0.1:{port}",
        "-A", USER_AGENT,
        "-w", "\n__CODE__:%{http_code}",
        url,
    ]
    if not expect_body:
        cmd.extend(["-o", "/dev/null", "-w", "%{http_code}"])
        # Remove duplicate -w
        cmd = [
            "curl", "-sS",
            "--max-time", str(timeout),
            "--connect-timeout", "5",
            "--socks5-hostname", f"127.0.0.1:{port}",
            "-A", USER_AGENT,
            "-o", "/dev/null",
            "-w", "%{http_code}",
            url,
        ]
    start = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 2)
        ms = max(1, int((time.perf_counter() - start) * 1000))
        out = proc.stdout or ""
        if not expect_body:
            code = int(out.strip()) if out.strip().isdigit() else 0
            return code, ms, ""
        marker = "\n__CODE__:"
        if marker in out:
            body, code_s = out.rsplit(marker, 1)
            code = int(code_s.strip()) if code_s.strip().isdigit() else 0
            return code, ms, body[:3000].lower()
        return 0, ms, ""
    except Exception:
        return 0, -1, ""


def test_single_socks_node(node: dict, port: int) -> dict | None:
    # 1. Real connectivity check
    code, ping_ms, _ = curl_via_socks(port, "https://www.gstatic.com/generate_204", timeout=7, expect_body=False)
    if code not in (200, 204) or ping_ms <= 0:
        return None

    # 2. AI service checks (ChatGPT, Gemini, Claude)
    ai_ok: list[str] = []

    c_code, _, c_body = curl_via_socks(port, "https://chatgpt.com/", timeout=8, expect_body=True)
    if c_code in (200, 301, 302, 307, 308) and "unsupported_country" not in c_body and "access denied" not in c_body:
        ai_ok.append("chatgpt")

    g_code, _, g_body = curl_via_socks(port, "https://gemini.google.com/app", timeout=8, expect_body=True)
    if g_code in (200, 301, 302, 307, 308) and "not available in your country" not in g_body and "unsupported" not in g_body:
        ai_ok.append("gemini")

    cl_code, _, cl_body = curl_via_socks(port, "https://claude.ai/login", timeout=8, expect_body=True)
    if cl_code in (200, 301, 302, 307, 308) and "unavailable in your region" not in cl_body and "app unavailable" not in cl_body:
        ai_ok.append("claude")

    node["ping"] = ping_ms
    node["ai"] = ai_ok
    return node


async def verify_batch_with_xray(batch: list[dict]) -> list[dict]:
    inbounds = []
    outbounds = []
    rules = []
    port_map: list[tuple[dict, int]] = []

    for idx, node in enumerate(batch):
        port = BASE_SOCKS_PORT + idx
        in_tag = f"in_{idx}"
        out_tag = f"out_{idx}"
        ob = build_xray_outbound(node, out_tag)
        if not ob:
            continue
        inbounds.append({
            "tag": in_tag,
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {"udp": False},
        })
        outbounds.append(ob)
        rules.append({
            "type": "field",
            "inboundTag": [in_tag],
            "outboundTag": out_tag,
        })
        port_map.append((node, port))

    if not port_map:
        return []

    cfg = {
        "log": {"loglevel": "none"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules},
    }

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(cfg, tf)
        cfg_path = tf.name

    proc = None
    verified = []
    try:
        proc = subprocess.Popen(
            [XRAY_BIN, "run", "-c", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        await asyncio.sleep(1.2)
        if proc.poll() is not None:
            return []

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

    return verified


# ---------------------------------------------------------------------------
# GeoIP Enrichment (ip-api.com batch, Russian country names + Flag Emoji)
# ---------------------------------------------------------------------------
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


def rewrite_uri_remark(uri: str, remark: str) -> str:
    base = uri.split("#", 1)[0]
    return f"{base}#{quote(remark)}"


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


# ---------------------------------------------------------------------------
# Main Pipeline
# ---------------------------------------------------------------------------
async def main() -> None:
    raw_links = collect_all_links()

    seen = set()
    parsed_nodes = []
    for link in raw_links:
        p = parse_proxy_uri(link)
        if not p or p["dedup"] in seen:
            continue
        seen.add(p["dedup"])
        parsed_nodes.append(p)

    print(f"[2/6] Unique parsed VLESS/Trojan nodes: {len(parsed_nodes)}")
    if not parsed_nodes:
        print("No nodes parsed, aborting write to preserve previous good files.")
        sys.exit(0)

    # Pre-sort so whitelist & Reality candidates are tested first
    parsed_nodes.sort(key=lambda x: -x["priority"])
    tcp_alive = await filter_tcp_alive(parsed_nodes[:2500])
    print(f"[3/6] TCP-alive candidates for Xray check: {len(tcp_alive)}")

    verified: list[dict] = []
    for i in range(0, len(tcp_alive), BATCH_SIZE):
        batch = tcp_alive[i : i + BATCH_SIZE]
        ok = await verify_batch_with_xray(batch)
        verified.extend(ok)
        print(f"[4/6] Batch {i // BATCH_SIZE + 1}: +{len(ok)} live (total {len(verified)})")
        if len(verified) >= MAX_FINAL_NODES:
            break

    if not verified:
        print("Zero verified nodes in this run; keeping previous nodes.json intact.")
        sys.exit(0)

    verified.sort(key=lambda x: x["ping"])
    verified = verified[:MAX_FINAL_NODES]

    enrich_geoip(verified)

    # Build clean human-readable names & rewrite URI remarks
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
        clean_uri = rewrite_uri_remark(n["uri"], remark)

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

    print(f"[6/6] Done! Saved {len(out_nodes)} nodes and 6 Happ subscriptions at {updated_at}")


if __name__ == "__main__":
    asyncio.run(main())
