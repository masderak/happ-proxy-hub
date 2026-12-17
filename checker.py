import asyncio
import aiohttp
import base64
import json
import re
import subprocess
import time
from urllib.parse import urlparse, parse_qs

# Источники бесплатных конфигов (можно добавлять свои)
SOURCES = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub2.txt",
    "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/main/all_extracted_configs.txt",
]

# Домены/SNI, которые хорошо маскируют трафик под белые списки
WHITELIST_SNI_KEYWORDS = [
    "google", "yandex", "vk.com", "mail.ru", "sber", "tinkoff",
    "ozon", "wildberries", "apple", "microsoft", "cloudflare", "github"
]

def is_whitelist_friendly(link: str) -> tuple[bool, str]:
    """Проверяет, подходит ли конфиг структурно под обход белых списков."""
    try:
        parsed = urlparse(link)
        params = parse_qs(parsed.query)
        security = params.get("security", [""])[0].lower()
        sni = params.get("sni", [""])[0].lower()
        net_type = params.get("type", ["tcp"])[0].lower()
        port = parsed.port or 443

        # VLESS + Reality или TLS на 443 порту через WS/gRPC/XHTTP
        if security == "reality":
            return True, sni
        if security == "tls" and port == 443 and net_type in ("ws", "grpc", "xhttp", "httpupgrade"):
            return True, sni
        if any(k in sni for k in WHITELIST_SNI_KEYWORDS):
            return True, sni
    except Exception:
        pass
    return False, ""

async def fetch_sources() -> list[str]:
    links = set()
    async with aiohttp.ClientSession() as session:
        for url in SOURCES:
            try:
                async with session.get(url, timeout=15) as resp:
                    text = await resp.text()
                    # Если файл в Base64 — декодируем
                    if "://" not in text[:100]:
                        try:
                            text = base64.b64decode(text).decode("utf-8", errors="ignore")
                        except Exception:
                            pass
                    for line in text.splitlines():
                        line = line.strip()
                        if line.startswith(("vless://", "trojan://", "vmess://", "ss://")):
                            links.add(line)
            except Exception as e:
                print(f"Ошибка загрузки {url}: {e}")
    return list(links)

async def tcp_ping(host: str, port: int, timeout: float = 2.0) -> int:
    """Быстрый отсев мертвых IP до запуска Xray."""
    start = time.monotonic()
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return int((time.monotonic() - start) * 1000)
    except Exception:
        return -1

async def main():
    print("Загрузка источников...")
    raw_links = await fetch_sources()
    print(f"Найдено уникальных ключей: {len(raw_links)}")

    # Быстрый первичный отбор (TCP-пинг)
    sem = asyncio.Semaphore(100)
    alive_nodes = []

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
                    alive_nodes.append({
                        "link": link,
                        "protocol": parsed.scheme,
                        "host": host,
                        "port": port,
                        "sni": sni,
                        "ping_gh": ping,
                        "whitelist": wl_ok,
                        "ai": [] # Заполним на следующем шаге через Xray
                    })
            except Exception:
                pass

    await asyncio.gather(*(quick_check(l) for l in raw_links[:1500]))
    alive_nodes.sort(key=lambda x: x["ping_gh"])
    print(f"Живых по TCP: {len(alive_nodes)}")

    # Сохраняем базу для Android-приложения (топ-200 быстрых)
    top_nodes = alive_nodes[:200]
    with open("nodes.json", "w", encoding="utf-8") as f:
        json.dump({
            "updated_at": int(time.time()),
            "count": len(top_nodes),
            "nodes": top_nodes
        }, f, ensure_ascii=False, indent=2)

    # Сохраняем готовые подписки для Happ
    with open("sub_all.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(n["link"] for n in top_nodes))

    wl_links = [n["link"] for n in top_nodes if n["whitelist"]]
    with open("sub_whitelist.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(wl_links))

    print("Готово! Файлы обновлены.")

if __name__ == "__main__":
    asyncio.run(main())
