from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import time
from typing import Tuple

import requests

from .models import ShardXMeta

# Служби визначення зовнішнього IP через проксі (у порядку пріоритету)
IP_ECHO_URLS = (
    "https://api.ipify.org",
    "https://icanhazip.com",
    "https://checkip.amazonaws.com",
)

HTTP_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/133.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "en-US,en;q=0.9",
}


def resolve_exit_ip(proxy_url: str, timeout: float) -> Tuple[str, int]:
    """
    Підключається через проксі та повертає (exit_ip, latency_ms).
    Використовує ізольовану Session на один виклик, щоб не залишати відкритих сокетів.
    """
    proxies = {"http": proxy_url, "https": proxy_url}
    last_err = "невідома помилка"

    with requests.Session() as sess:
        sess.trust_env = False
        for url in IP_ECHO_URLS:
            start = time.perf_counter()
            try:
                resp = sess.get(url, proxies=proxies, timeout=timeout, headers=HTTP_HEADERS)
                if resp.status_code == 200:
                    candidate = resp.text.strip()
                    ipaddress.ip_address(candidate)
                    latency_ms = int((time.perf_counter() - start) * 1000)
                    return candidate, latency_ms
                last_err = f"HTTP {resp.status_code} від {url}"
            except Exception as exc:
                last_err = str(exc)

    raise ConnectionError(last_err)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("SOCKS5 закрив з'єднання завчасно")
        buf.extend(chunk)
    return bytes(buf)


def _build_dns_query(tx_id: bytes, domain: str = "cloudflare.com") -> bytes:
    """Формує мінімальний DNS A-запит (~32 байти) для перевірки UDP relay."""
    header = tx_id + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    qname = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in domain.split(".")
    ) + b"\x00"
    qtail = b"\x00\x01\x00\x01"  # QTYPE=A, QCLASS=IN
    return header + qname + qtail


def test_socks5_udp(meta: ShardXMeta, timeout: float = 5.0) -> Tuple[bool, str]:
    """
    Перевіряє підтримку SOCKS5 UDP ASSOCIATE (RFC 1928 §7) — критично для WebRTC і QUIC у ShardBrowser.
    Надсилає мінімальний DNS-запит до 1.1.1.1:53 через UDP relay проксі.
    """
    if meta.protocol not in ("socks5", "socks5h", "socks"):
        return False, f"протокол {meta.protocol} не підтримує SOCKS5 UDP"

    tcp_sock: socket.socket | None = None
    udp_sock: socket.socket | None = None
    try:
        tcp_sock = socket.create_connection((meta.host, meta.port), timeout=timeout)
        tcp_sock.settimeout(timeout)

        # 1. SOCKS5 greeting
        if meta.username or meta.password:
            tcp_sock.sendall(b"\x05\x02\x00\x02")
        else:
            tcp_sock.sendall(b"\x05\x01\x00")

        ver, method = _recv_exact(tcp_sock, 2)
        if ver != 5:
            return False, f"некоректна версія SOCKS ({ver})"
        if method == 0xFF:
            return False, "немає сумісного методу авторизації"

        # 2. RFC 1929 username/password auth
        if method == 0x02:
            u_bytes = meta.username.encode("utf-8")
            p_bytes = meta.password.encode("utf-8")
            if len(u_bytes) > 255 or len(p_bytes) > 255:
                return False, "занадто довгий логін/пароль для RFC 1929"
            tcp_sock.sendall(
                b"\x01" + bytes([len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes
            )
            auth_ver, auth_status = _recv_exact(tcp_sock, 2)
            if auth_ver != 1 or auth_status != 0:
                return False, f"помилка авторизації SOCKS5 (code={auth_status})"

        # 3. UDP ASSOCIATE (CMD = 0x03)
        tcp_sock.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        rep_hdr = _recv_exact(tcp_sock, 4)
        if rep_hdr[0] != 5 or rep_hdr[1] != 0:
            return False, f"UDP ASSOCIATE відхилено (rep={rep_hdr[1]})"

        atyp = rep_hdr[3]
        if atyp == 1:  # IPv4
            bnd_addr = socket.inet_ntoa(_recv_exact(tcp_sock, 4))
            family = socket.AF_INET
        elif atyp == 3:  # Domain
            dlen = _recv_exact(tcp_sock, 1)[0]
            bnd_addr = _recv_exact(tcp_sock, dlen).decode("utf-8", errors="ignore")
            family = socket.AF_INET
        elif atyp == 4:  # IPv6
            bnd_addr = socket.inet_ntop(socket.AF_INET6, _recv_exact(tcp_sock, 16))
            family = socket.AF_INET6
        else:
            return False, f"невідомий ATYP={atyp}"

        bnd_port = struct.unpack("!H", _recv_exact(tcp_sock, 2))[0]
        if bnd_port == 0:
            return False, "проксі повернув нульовий UDP-порт"

        if bnd_addr in ("0.0.0.0", "::", ""):
            bnd_addr = socket.gethostbyname(meta.host)

        # 4. Надсилаємо тестовий DNS-пакет через SOCKS5 UDP relay на 1.1.1.1:53
        udp_sock = socket.socket(family, socket.SOCK_DGRAM)
        udp_sock.settimeout(timeout)

        tx_id = secrets.token_bytes(2)
        dns_payload = _build_dns_query(tx_id, "cloudflare.com")
        socks_udp_hdr = b"\x00\x00\x00\x01" + socket.inet_aton("1.1.1.1") + struct.pack("!H", 53)
        udp_sock.sendto(socks_udp_hdr + dns_payload, (bnd_addr, bnd_port))

        data, _ = udp_sock.recvfrom(1500)
        if len(data) < 12:
            return False, "занадто коротка UDP-відповідь"

        # Парсимо заголовок SOCKS5 UDP у відповіді
        r_atyp = data[3]
        if r_atyp == 1:
            hdr_len = 10
        elif r_atyp == 4:
            hdr_len = 22
        elif r_atyp == 3:
            hdr_len = 7 + data[4]
        else:
            return False, f"невідомий ATYP у UDP-відповіді ({r_atyp})"

        dns_resp = data[hdr_len:]
        if len(dns_resp) >= 2 and dns_resp[:2] == tx_id:
            return True, "OK"
        return False, "некоректна DNS-відповідь через UDP"
    except socket.timeout:
        return False, "таймаут UDP-відповіді"
    except Exception as exc:
        return False, str(exc)
    finally:
        if udp_sock is not None:
            try:
                udp_sock.close()
            except Exception:
                pass
        if tcp_sock is not None:
            try:
                tcp_sock.close()
            except Exception:
                pass
