from __future__ import annotations

import csv
import json
import re
import secrets
import string
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote, unquote

from .models import ProxyResult, ShardXMeta

_SID_ALPHABET = string.ascii_lowercase + string.digits
_SHARDX_KEYS = (
    "plan",
    "country",
    "region",
    "state",
    "city",
    "isp",
    "asn",
    "zip",
    "sid",
    "session",
    "ttl",
    "os",
)
_SHARDX_KEY_RE = re.compile(
    r"(?:^|-)(" + "|".join(_SHARDX_KEYS) + r")-",
    re.IGNORECASE,
)


def parse_shardx_username_fields(username: str) -> Dict[str, str]:
    """Витягує параметри з username формату ShardX (plan-...-country-pl-city-lublin-sid-...)."""
    if not username:
        return {}
    matches = list(_SHARDX_KEY_RE.finditer(username))
    if not matches:
        return {}

    fields: Dict[str, str] = {}
    for idx, m in enumerate(matches):
        key = m.group(1).lower()
        val_start = m.end()
        val_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(username)
        val = username[val_start:val_end].strip("-")
        if val:
            fields[key] = val
    return fields


def parse_proxy_meta(line: str) -> Optional[ShardXMeta]:
    """
    Підтримує популярні формати проксі:
      - host:port:user:pass
      - socks5://host:port:user:pass / socks5h://... / http://...
      - user:pass@host:port
      - socks5://user:pass@host:port / http://user:pass@host:port
      - host:port
    """
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None

    protocol = "socks5"
    lower = raw.lower()
    for prefix, proto in (
        ("socks5h://", "socks5"),
        ("socks5://", "socks5"),
        ("socks://", "socks5"),
        ("https://", "https"),
        ("http://", "http"),
    ):
        if lower.startswith(prefix):
            protocol = proto
            raw = raw[len(prefix):]
            break

    # Прибираємо хвостовий '/' якщо є
    raw = raw.rstrip("/")

    host = ""
    port_str = ""
    username = ""
    password = ""

    if "@" in raw:
        auth, addr = raw.rsplit("@", 1)
        if ":" not in addr:
            return None
        host, port_str = addr.rsplit(":", 1)
        if ":" in auth:
            u, p = auth.split(":", 1)
            username, password = unquote(u), unquote(p)
        else:
            username = unquote(auth)
    else:
        parts = raw.split(":")
        if len(parts) == 2:
            host, port_str = parts
        elif len(parts) >= 4:
            host, port_str, username = parts[0], parts[1], parts[2]
            password = ":".join(parts[3:])
        else:
            return None

    if not host or not port_str.isdigit():
        return None
    port = int(port_str)
    if not (1 <= port <= 65535):
        return None

    sx = parse_shardx_username_fields(username)
    return ShardXMeta(
        host=host,
        port=port,
        username=username,
        password=password,
        protocol=protocol,
        plan=sx.get("plan", ""),
        country=sx.get("country", "").upper(),
        region=sx.get("region", "") or sx.get("state", ""),
        city=sx.get("city", ""),
        isp=sx.get("isp", ""),
        sid=sx.get("sid", "") or sx.get("session", ""),
        ttl=sx.get("ttl", ""),
        os_profile=sx.get("os", ""),
    )


def to_requests_url(meta: ShardXMeta) -> str:
    """Повертає URL для requests (socks5h:// щоб DNS резолвився через проксі без витоків)."""
    scheme = meta.protocol if meta.protocol in ("http", "https") else "socks5h"
    if meta.username or meta.password:
        u = quote(meta.username, safe="")
        p = quote(meta.password, safe="")
        return f"{scheme}://{u}:{p}@{meta.host}:{meta.port}"
    return f"{scheme}://{meta.host}:{meta.port}"


def parse_socks5_line(line: str) -> Optional[str]:
    """Зворотна сумісність: повертає URL проксі або None."""
    meta = parse_proxy_meta(line)
    return to_requests_url(meta) if meta else None


def format_proxy_for_export(raw_line: str, export_format: str = "raw") -> str:
    """Форматує проксі для збереження у файл (raw, socks5, userpass_at_host, host_port_user_pass)."""
    if export_format == "raw":
        return raw_line.strip()

    meta = parse_proxy_meta(raw_line)
    if not meta:
        return raw_line.strip()

    if export_format == "socks5":
        scheme = meta.protocol if meta.protocol in ("http", "https") else "socks5"
        if meta.username or meta.password:
            return f"{scheme}://{meta.username}:{meta.password}@{meta.host}:{meta.port}"
        return f"{scheme}://{meta.host}:{meta.port}"

    if export_format == "userpass_at_host":
        if meta.username or meta.password:
            return f"{meta.username}:{meta.password}@{meta.host}:{meta.port}"
        return f"{meta.host}:{meta.port}"

    if export_format == "host_port_user_pass":
        if meta.username or meta.password:
            return f"{meta.host}:{meta.port}:{meta.username}:{meta.password}"
        return f"{meta.host}:{meta.port}"

    return raw_line.strip()


def random_shardx_sid(length: int = 12) -> str:
    return "".join(secrets.choice(_SID_ALPHABET) for _ in range(length))


def generate_shardx_session_line(
    template_line: str,
    new_sid: Optional[str] = None,
    new_ttl: str = "",
) -> str:
    """
    Генерує новий проксі-рядок із шаблону ShardX, замінюючи або вставляючи -sid-<random>.
    Зберігає початковий формат рядка (host:port:user:pass, socks5://..., user:pass@host:port).
    """
    meta = parse_proxy_meta(template_line)
    if not meta or not meta.username:
        raise ValueError("Шаблон ShardX має містити username (наприклад plan-premium-...-sid-...)")

    sid = new_sid or random_shardx_sid(12)
    username = meta.username

    # Замінюємо існуючий -sid-<val> або -session-<val>
    if re.search(r"(?:^|-)(?:sid|session)-[^-]+", username, re.IGNORECASE):
        username = re.sub(
            r"((?:^|-)(?:sid|session)-)[^-]+",
            rf"\g<1>{sid}",
            username,
            count=1,
            flags=re.IGNORECASE,
        )
    else:
        # Вставляємо -sid-<sid> перед -ttl- або -os-, або в кінець username
        m_tail = re.search(r"-(?:ttl|os)-", username, re.IGNORECASE)
        if m_tail:
            pos = m_tail.start()
            username = f"{username[:pos]}-sid-{sid}{username[pos:]}"
        else:
            username = f"{username}-sid-{sid}"

    if new_ttl:
        if re.search(r"(?:^|-)ttl-[^-]+", username, re.IGNORECASE):
            username = re.sub(
                r"((?:^|-)ttl-)[^-]+",
                rf"\g<1>{new_ttl}",
                username,
                count=1,
                flags=re.IGNORECASE,
            )
        else:
            m_os = re.search(r"-os-", username, re.IGNORECASE)
            if m_os:
                pos = m_os.start()
                username = f"{username[:pos]}-ttl-{new_ttl}{username[pos:]}"
            else:
                username = f"{username}-ttl-{new_ttl}"

    # Відтворюємо формат вхідного шаблону
    raw = template_line.strip()
    prefix = ""
    for p in ("socks5h://", "socks5://", "socks://", "https://", "http://"):
        if raw.lower().startswith(p):
            prefix = raw[: len(p)]
            body = raw[len(p):]
            break
    else:
        body = raw

    if "@" in body:
        auth_part = f"{username}:{meta.password}" if meta.password else username
        return f"{prefix}{auth_part}@{meta.host}:{meta.port}"

    return f"{prefix}{meta.host}:{meta.port}:{username}:{meta.password}"


def load_proxies(path: Path) -> List[str]:
    if not path.exists():
        raise FileNotFoundError(f"Файл не знайдено: {path}")

    seen = set()
    lines: List[str] = []
    with path.open("r", encoding="utf-8-sig") as f:
        for raw in f:
            cleaned = raw.strip()
            if not cleaned or cleaned.startswith("#"):
                continue
            if cleaned not in seen:
                seen.add(cleaned)
                lines.append(cleaned)
    return lines


def load_json_config(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8-sig") as f:
        data = json.load(f)
    return data if isinstance(data, dict) else {}


def save_outputs(
    results: List[ProxyResult],
    output_path: Path,
    csv_path: Optional[Path],
    export_format: str = "raw",
    top_n: Optional[int] = None,
) -> List[ProxyResult]:
    """Сортує відібрані проксі від найкращого до гіршого та зберігає у txt + csv."""
    good = [r for r in results if r.status == "OK"]
    good.sort(key=lambda r: r.sort_key())

    selected = good[:top_n] if (top_n is not None and top_n > 0) else good

    with output_path.open("w", encoding="utf-8") as f:
        for r in selected:
            f.write(format_proxy_for_export(r.raw_line, export_format) + "\n")

    if csv_path is not None:
        # У CSV спершу йдуть OK (від найкращого), потім решта у порядку перевірки
        good_ids = {id(r) for r in good}
        others = sorted((r for r in results if id(r) not in good_ids), key=lambda r: r.index)
        ordered = good + others

        with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(
                [
                    "rank",
                    "status",
                    "total_score",
                    "base_score",
                    "fraud_score",
                    "res_proxy_score",
                    "is_res_proxy",
                    "proxy_provider",
                    "proxycheck_risk",
                    "ipqs_score",
                    "abuseipdb_score",
                    "scam_blacklists",
                    "scam_flags",
                    "dnsbl_severe",
                    "dnsbl_soft",
                    "dnsbl_pbl",
                    "ipapi_flags",
                    "udp_ok",
                    "udp_ip_changed",
                    "geo_consensus",
                    "target_geo_match",
                    "exit_ip",
                    "country",
                    "region",
                    "city",
                    "ipapi_city",
                    "timezone",
                    "isp",
                    "connection_type",
                    "latency_ms",
                    "source",
                    "proxy",
                    "reject_reasons",
                    "notes",
                    "error",
                ]
            )
            for idx, r in enumerate(ordered, start=1):
                info = r.score_info
                rank = idx if r.status == "OK" else ""
                res_flag = (
                    ""
                    if (info is None or info.is_res_proxy is None)
                    else ("Yes" if info.is_res_proxy else "No")
                )
                ipapi_flags = []
                if info:
                    if info.ipapi_proxy:
                        ipapi_flags.append("proxy")
                    if info.ipapi_hosting:
                        ipapi_flags.append("hosting")
                    if info.ipapi_mobile:
                        ipapi_flags.append("mobile")

                writer.writerow(
                    [
                        rank,
                        r.status,
                        "" if r.total_score is None else r.total_score,
                        "" if (info is None) else info.score,
                        "" if (info is None or info.fraud_score is None) else info.fraud_score,
                        "" if (info is None or info.res_proxy_score is None) else info.res_proxy_score,
                        res_flag,
                        info.proxy_provider if info else "",
                        "" if (info is None or info.proxycheck_risk is None) else info.proxycheck_risk,
                        "" if (info is None or info.ipqs_score is None) else info.ipqs_score,
                        "" if (info is None or info.abuseipdb_score is None) else info.abuseipdb_score,
                        ";".join(info.scamalytics_blacklists) if info else "",
                        ";".join(info.scamalytics_flags) if info else "",
                        ";".join(info.dnsbl_severe) if info else "",
                        ";".join(info.dnsbl_soft) if info else "",
                        ("Yes" if info.dnsbl_pbl else "No") if info else "",
                        ";".join(ipapi_flags),
                        "" if r.udp_ok is None else ("Yes" if r.udp_ok else "No"),
                        "" if r.udp_ip_changed is None else ("Yes" if r.udp_ip_changed else "No"),
                        "" if r.geo_consensus is None else ("Yes" if r.geo_consensus else "No"),
                        "" if r.target_geo_match is None else ("Yes" if r.target_geo_match else "No"),
                        r.exit_ip,
                        info.country if info else "",
                        info.region if info else "",
                        info.city if info else "",
                        info.ipapi_city if info else "",
                        info.ipapi_timezone if info else "",
                        info.isp if info else "",
                        info.connection_type if info else "",
                        "" if r.latency_ms is None else r.latency_ms,
                        info.source if info else "",
                        format_proxy_for_export(r.raw_line, export_format),
                        "; ".join(r.reject_reasons),
                        "; ".join(r.notes),
                        r.error,
                    ]
                )

    return selected
