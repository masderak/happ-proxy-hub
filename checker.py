import asyncio
import aiohttp
from aiohttp_socks import ProxyConnector
import base64
import json
import subprocess
import time
from urllib.parse import urlparse, parse_qs, unquote

SOURCES = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub2.txt",
    "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/main/all_extracted_configs.txt",
]

WHITELIST_SNI_KEYWORDS = [
    "google", "yandex", "vk.com", "mail.ru", "sber", "tinkoff",
    "ozon", "wildberries", "apple", "microsoft", "cloudflare", "github"
]

def is_whitelist_friendly(link: str) -> tuple[bool, str]:
    try:
        parsed = urlparse(link)
        params = parse_qs(parsed.query)
        security = params.get("security", [""])[0].lower()
        sni = params.get("sni", [""])[0].lower()
        net_type = params.get("type", ["tcp"])[0].lower()
        port = parsed.port or 443

        if security == "reality":
            return True, sni
        if security == "tls" and port == 443 and net_type in ("ws", "grpc", "xhttp", "httpupgrade"):
            return True, sni
        if any(k in sni for k in WHITELIST_SNI_KEYWORDS):
            return True, sni
    except Exception:
        pass
    return False, ""

def build_xray_outbound(link: str, tag: str) -> dict | None:
    """Конвертирует VLESS / Trojan ссылку в outbound-конфиг для Xray."""
    try:
        parsed = urlparse(link)
        scheme = parsed.scheme.lower()
        if scheme not in ("vless", "trojan"):
            return None

        host = parsed.hostname
        port = parsed.port or 443
        user_id = unquote(parsed.username or "")
        if not host or not user_id:
            return None

        params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        security = params.get("security", "none").lower()
        net_type = params.get("type", "tcp").lower()
        sni = params.get("sni", host)
        fp = params.get("fp", "chrome")

        stream_settings = {"network": net_type, "security": security}

        if security == "tls":
            stream_settings["tlsSettings"] = {
                "serverName": sni,
                "allowInsecure": True,
                "fingerprint": fp
            }
        elif security == "reality":
            stream_settings["realitySettings"] = {
                "serverName": sni,
                "fingerprint": fp,
                "publicKey": params.get("pbk", ""),
                "shortId": params.get("sid", ""),
                "spiderX": params.get("spx", "/")
            }

        if net_type == "ws":
            stream_settings["wsSettings"] = {
                "path": params.get("path", "/"),
                "headers": {"Host": params.get("host", sni)}
            }
        elif net_type == "grpc":
            stream_settings["grpcSettings"] = {
                "serviceName": params.get("serviceName", "")
            }

        if scheme == "vless":
            outbound = {
                "tag": tag,
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": host,
                        "port": port,
                        "users": [{
                            "id": user_id,
                            "encryption": params.get("encryption", "none"),
                            "flow": params.get("flow", "")
                        }]
                    }]
                },
                "streamSettings": stream_settings
            }
        else:  # trojan
            outbound = {
                "tag": tag,
                "protocol": "trojan",
                "settings": {
                    "servers": [{
                        "address": host,
                        "port": port,
                        "password": user_id
                    }]
                },
                "streamSettings": stream_settings
            }
        return outbound
    except Exception:
        return None

async def fetch_sources() -> list[str]:
    links = set()
    async with aiohttp.ClientSession() as session:
        for url in SOURCES:
            try:
                async with session.get(url, timeout=15) as resp:
                    text = await resp.text()
                    if "://" not in text[:100]:
                        try:
                            text = base64.b64decode(text).decode("utf-8", errors="ignore")
                        except Exception:
                            pass
                    for line in text.splitlines():
                        line = line.strip()
                        if line.startswith(("vless://", "trojan://")):
                            links.add(line)
            except Exception as e:
                print(f"Ошибка загрузки {url}: {e}")
    return list(links)

async def tcp_ping(host: str, port: int, timeout: float = 1.8) -> int:
    start = time.monotonic()
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return int((time.monotonic() - start) * 1000)
    except Exception:
        return -1

async def test_proxy_services(port: int) -> tuple[int, list[str]]:
    """Проверяет реальный интернет и доступ к ChatGPT, Gemini, Claude через локальный SOCKS5."""
    connector = ProxyConnector.from_url(f"socks5://127.0.0.1:{port}")
    timeout = aiohttp.ClientTimeout(total=6)
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"}
    ai_ok = []

    try:
        async with aiohttp.ClientSession(connector=connector, timeout=timeout, headers=headers) as session:
            # 1. Базовая проверка реального трафика
            t0 = time.monotonic()
            async with session.get("https://www.gstatic.com/generate_204") as r:
                if r.status not in (200, 204):
                    return -1, []
            real_ping = int((time.monotonic() - t0) * 1000)

            # 2. ChatGPT
            try:
                async with session.get("https://chatgpt.com", allow_redirects=True) as r:
                    if r.status == 200:
                        ai_ok.append("chatgpt")
            except Exception:
                pass

            # 3. Gemini
            try:
                async with session.get("https://gemini.google.com/app", allow_redirects=True) as r:
                    if r.status == 200 and "unsupported" not in str(r.url).lower():
                        ai_ok.append("gemini")
            except Exception:
                pass

            # 4. Claude
            try:
                async with session.get("https://claude.ai", allow_redirects=True) as r:
                    if r.status in (200, 302, 307):
                        ai_ok.append("claude")
            except Exception:
                pass

            return real_ping, ai_ok
    except Exception:
        return -1, []

async def check_batch_with_xray(batch: list[dict]) -> list[dict]:
    inbounds, outbounds, rules = [], [], []
    valid_items = []
    base_port = 10800

    for idx, node in enumerate(batch):
        in_tag = f"in_{idx}"
        out_tag = f"out_{idx}"
        ob = build_xray_outbound(node["link"], out_tag)
        if not ob:
            continue
        port = base_port + idx
        inbounds.append({
            "tag": in_tag,
            "port": port,
            "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": {"udp": False}
        })
        outbounds.append(ob)
        rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": out_tag})
        valid_items.append((port, node))

    if not valid_items:
        return []

    config = {
        "log": {"loglevel": "none"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules}
    }

    with open("xray_batch.json", "w", encoding="utf-8") as f:
        json.dump(config, f)

    proc = subprocess.Popen(["./xray/xray", "-c", "xray_batch.json"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    await asyncio.sleep(1.5)

    results = []
    try:
        tasks = [test_proxy_services(port) for port, _ in valid_items]
        outcomes = await asyncio.gather(*tasks)
        for (_, node), (real_ping, ai_list) in zip(valid_items, outcomes):
            if real_ping > 0:
                node["ping_gh"] = real_ping
                node["ai"] = ai_list
                results.append(node)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()

    return results

async def main():
    print("Загрузка источников...")
    raw_links = await fetch_sources()
    print(f"Найдено VLESS/Trojan ключей: {len(raw_links)}")

    # 1. Быстрый TCP-отбор
    sem = asyncio.Semaphore(100)
    tcp_alive = []

    async def quick_check(link):
        async with sem:
            try:
                parsed = urlparse(link)
                host, port = parsed.hostname, parsed.port or 443
                if not host:
                    return
                ping = await tcp_ping(host, port)
                if ping > 0:
                    wl_ok, sni = is_whitelist_friendly(link)
                    tcp_alive.append({
                        "link": link,
                        "protocol": parsed.scheme,
                        "host": host,
                        "port": port,
                        "sni": sni,
                        "ping_gh": ping,
                        "whitelist": wl_ok,
                        "ai": []
                    })
            except Exception:
                pass

    await asyncio.gather(*(quick_check(l) for l in raw_links[:1200]))
    tcp_alive.sort(key=lambda x: x["ping_gh"])
    print(f"Прошли TCP-пинг: {len(tcp_alive)}")

    # 2. Глубокая проверка топ-150 узлов через Xray (пачками по 25)
    candidates = tcp_alive[:150]
    verified = []
    batch_size = 25
    for i in range(0, len(candidates), batch_size):
        batch = candidates[i:i + batch_size]
        res = await check_batch_with_xray(batch)
        verified.extend(res)
        print(f"Проверено {min(i + batch_size, len(candidates))}/{len(candidates)} | Рабочих: {len(verified)}")

    verified.sort(key=lambda x: x["ping_gh"])

    # 3. Сохраняем базу для Android-приложения
    with open("nodes.json", "w", encoding="utf-8") as f:
        json.dump({
            "updated_at": int(time.time()),
            "count": len(verified),
            "nodes": verified
        }, f, ensure_ascii=False, indent=2)

    # 4. Генерируем готовые подписки для Happ
    def save_sub(filename, items):
        with open(filename, "w", encoding="utf-8") as f:
            f.write("\n".join(n["link"] for n in items))

    save_sub("sub_all.txt", verified)
    save_sub("sub_whitelist.txt", [n for n in verified if n["whitelist"]])
    save_sub("sub_chatgpt.txt", [n for n in verified if "chatgpt" in n["ai"]])
    save_sub("sub_gemini.txt", [n for n in verified if "gemini" in n["ai"]])
    save_sub("sub_claude.txt", [n for n in verified if "claude" in n["ai"]])
    save_sub("sub_ai_whitelist.txt", [n for n in verified if n["whitelist"] and len(n["ai"]) > 0])

    print("Готово! Все подписки и nodes.json обновлены.")

if __name__ == "__main__":
    asyncio.run(main())
