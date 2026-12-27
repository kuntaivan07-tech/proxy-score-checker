from __future__ import annotations

import html
import ipaddress
import re
import socket
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote

import requests
from requests.adapters import HTTPAdapter

from .models import ProxyConfig, ProxyResult, ScoreInfo, ShardXMeta
from .network import HTTP_HEADERS


class ProviderBlockedError(Exception):
    """Сервіс повернув обмеження швидкості (429/403) або перевірку."""


SCAMALYTICS_BLACKLIST_FIELDS = (
    "Firehol",
    "IP2ProxyLite",
    "IPsum",
    "Spamhaus",
    "X4Bnet Spambot",
)

SCAMALYTICS_PROXY_FLAG_FIELDS = (
    "Anonymizing VPN",
    "Tor Exit Node",
    "Server",
    "Public Proxy",
    "Web Proxy",
    "Search Engine Robot",
    "Datacenter",
    "VPN",
    "Apple iCloud Private Relay",
    "AWS IP Address",
    "Google IP Address",
)


def risk_label(score: int) -> str:
    if score < 20:
        return "low"
    if score < 50:
        return "medium"
    if score < 75:
        return "high"
    return "very high"


def normalize_text(val: str) -> str:
    """Нормалізує назви міст/регіонів/ISP (прибирає діакритику на кшталт ł, ś, ę, підкреслення)."""
    if not val:
        return ""
    # Окремо замінюємо польську ł/Ł, бо NFKD її не розкладає
    s = val.replace("ł", "l").replace("Ł", "L")
    s = unicodedata.normalize("NFKD", s)
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    s = re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()
    return s


def _extract_all_table_values(page_html: str, field_name: str) -> List[str]:
    """Повертає всі значення <td> для рядків <tr><th>field_name</th><td>...</td></tr>."""
    pattern = (
        rf"<tr[^>]*>\s*<th[^>]*>\s*{re.escape(field_name)}\s*</th>"
        rf"\s*<td[^>]*>(.*?)</td>\s*</tr>"
    )
    values: List[str] = []
    for match in re.finditer(pattern, page_html, re.IGNORECASE | re.DOTALL):
        cleaned = re.sub(r"<[^>]+>", "", match.group(1))
        cleaned = html.unescape(cleaned).strip()
        if cleaned and cleaned.lower() not in {"n/a", "unknown", "-"}:
            values.append(cleaned)
    return values


def _extract_table_field(page_html: str, field_name: str) -> str:
    vals = _extract_all_table_values(page_html, field_name)
    return vals[0] if vals else ""


def _extract_residential_proxy_info(page_html: str) -> Tuple[Optional[bool], Optional[int], str]:
    """Витягує дані із секції 'Residential Proxy' на сторінці Scamalytics."""
    sec_match = re.search(
        r"(?:<!--\s*Residential\s+Proxy\s*-->|<th[^>]*class=\"title\"[^>]*>\s*Residential\s+Proxy\s*</th>)(.*?)</table>",
        page_html,
        re.IGNORECASE | re.DOTALL,
    )
    if not sec_match:
        return None, None, ""

    sec = sec_match.group(1)

    is_res_proxy: Optional[bool] = None
    res_val = _extract_table_field(sec, "Residential Proxy")
    if res_val.lower() == "yes":
        is_res_proxy = True
    elif res_val.lower() == "no":
        is_res_proxy = False

    res_score: Optional[int] = None
    score_val = _extract_table_field(sec, "Score")
    if score_val.isdigit():
        res_score = int(score_val)

    provider = _extract_table_field(sec, "Last Proxy Provider")
    return is_res_proxy, res_score, provider


def query_scamalytics(ip: str, timeout: float, session: requests.Session) -> ScoreInfo:
    url = f"https://scamalytics.com/ip/{ip}"
    resp = session.get(url, headers=HTTP_HEADERS, timeout=timeout)

    if resp.status_code in (403, 429):
        raise ProviderBlockedError(f"Scamalytics HTTP {resp.status_code}")
    if resp.status_code != 200:
        raise RuntimeError(f"Scamalytics HTTP {resp.status_code}")

    text = resp.text
    fraud_score: Optional[int] = None
    risk = ""

    # 1. Основний JSON-блок у <pre>
    pre_match = re.search(r"<pre[^>]*>(.*?)</pre>", text, re.IGNORECASE | re.DOTALL)
    if pre_match:
        pre_body = pre_match.group(1)
        m_score = re.search(r'"score"\s*:\s*"?(\d+)"?', pre_body)
        if m_score:
            fraud_score = int(m_score.group(1))
        m_risk = re.search(r'"risk"\s*:\s*"([^"]+)"', pre_body)
        if m_risk:
            risk = m_risk.group(1).strip()

    # 2. Запасний варіант — заголовок Fraud Score
    if fraud_score is None:
        m_div = re.search(
            r'<div[^>]*class="[^"]*\bscore\b[^"]*"[^>]*>\s*Fraud\s+Score:\s*(\d+)\s*</div>',
            text,
            re.IGNORECASE | re.DOTALL,
        )
        if m_div:
            fraud_score = int(m_div.group(1))

    if fraud_score is None:
        lower = text.lower()
        if any(
            k in lower
            for k in ("captcha", "cloudflare", "rate limit", "too many requests", "access denied")
        ):
            raise ProviderBlockedError("Scamalytics повернув обмеження або перевірку")
        raise RuntimeError("Не вдалося розпарсити скор зі сторінки Scamalytics")

    # 3. Секція Residential Proxy
    is_res_proxy, res_proxy_score, proxy_provider = _extract_residential_proxy_info(text)

    # 4. Зовнішні чорні списки на Scamalytics
    scam_blacklists: List[str] = []
    for bl_name in SCAMALYTICS_BLACKLIST_FIELDS:
        vals = _extract_all_table_values(text, bl_name)
        if any(v.lower() == "yes" for v in vals):
            scam_blacklists.append(bl_name)

    # 5. Ознаки проксі / VPN / серверів / датацентрів на Scamalytics
    scam_flags: List[str] = []
    for fl_name in SCAMALYTICS_PROXY_FLAG_FIELDS:
        vals = _extract_all_table_values(text, fl_name)
        if any(v.lower() == "yes" for v in vals):
            scam_flags.append(fl_name)

    effective_score = max(fraud_score, res_proxy_score) if res_proxy_score is not None else fraud_score
    effective_risk = (
        risk_label(effective_score)
        if effective_score != fraud_score
        else (risk or risk_label(effective_score))
    )

    country = _extract_table_field(text, "Country Code") or _extract_table_field(text, "Country Name")
    region = _extract_table_field(text, "State / Province")
    city = _extract_table_field(text, "City")
    isp = _extract_table_field(text, "ISP Name") or _extract_table_field(text, "Organization Name")
    conn_type = _extract_table_field(text, "Connection type")
    hostname = _extract_table_field(text, "Hostname")

    return ScoreInfo(
        ip=ip,
        score=effective_score,
        fraud_score=fraud_score,
        res_proxy_score=res_proxy_score,
        is_res_proxy=is_res_proxy,
        proxy_provider=proxy_provider,
        scamalytics_blacklists=scam_blacklists,
        scamalytics_flags=scam_flags,
        risk=effective_risk,
        source="scamalytics",
        country=country,
        region=region,
        city=city,
        isp=isp,
        connection_type=conn_type,
        hostname=hostname,
    )


def query_proxycheck(
    ip: str,
    timeout: float,
    session: requests.Session,
    api_key: str = "",
) -> ScoreInfo:
    url = f"https://proxycheck.io/v2/{ip}?vpn=1&risk=1&asn=1"
    if api_key:
        url += f"&key={quote(api_key, safe='')}"

    resp = session.get(url, headers=HTTP_HEADERS, timeout=timeout)
    if resp.status_code in (403, 429):
        raise ProviderBlockedError(f"proxycheck.io HTTP {resp.status_code}")
    if resp.status_code != 200:
        raise RuntimeError(f"proxycheck.io HTTP {resp.status_code}")

    data = resp.json()
    status = str(data.get("status", "")).lower()
    if status in ("denied", "error"):
        msg = data.get("message", "запит відхилено")
        raise ProviderBlockedError(f"proxycheck.io: {msg}")

    ip_data = data.get(ip)
    if not isinstance(ip_data, dict) or "risk" not in ip_data:
        raise RuntimeError("proxycheck.io не повернув поле risk")

    score = int(ip_data["risk"])
    proxy_flag = str(ip_data.get("proxy", "no")).lower() == "yes"
    ptype = str(ip_data.get("type") or "")
    risk = f"{risk_label(score)}" + (" (proxy)" if proxy_flag else "")

    return ScoreInfo(
        ip=ip,
        score=score,
        fraud_score=score,
        is_res_proxy=proxy_flag if proxy_flag else None,
        proxycheck_risk=score,
        proxycheck_proxy=proxy_flag,
        proxycheck_type=ptype,
        risk=risk,
        source="proxycheck",
        country=str(ip_data.get("isocode") or ip_data.get("country") or ""),
        region=str(ip_data.get("region") or ""),
        city=str(ip_data.get("city") or ""),
        isp=str(ip_data.get("provider") or ip_data.get("organisation") or ""),
        connection_type=ptype.lower(),
        hostname=str(ip_data.get("hostname") or ""),
    )


def check_dnsbl(ip: str) -> Tuple[List[str], List[str], bool]:
    """
    Перевіряє IPv4 у DNSBL-списках.
    Повертає (severe_hits, soft_hits, is_spamhaus_pbl).
    Spamhaus PBL (127.0.0.10-11) — це нормальний динамічний домашній IP, не штраф.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return [], [], False

    if addr.version != 4:
        return [], [], False

    rev = ".".join(reversed(ip.split(".")))
    zones = (
        ("zen.spamhaus.org", "spamhaus"),
        ("bl.spamcop.net", "spamcop"),
        ("dnsbl.dronebl.org", "dronebl"),
        ("all.s5h.net", "s5h"),
        ("b.barracudacentral.org", "barracuda"),
    )

    severe: List[str] = []
    soft: List[str] = []
    is_pbl = False

    def _lookup(zone: str, label: str) -> Tuple[str, List[str]]:
        try:
            _, _, addrs = socket.gethostbyname_ex(f"{rev}.{zone}")
            return label, addrs
        except OSError:
            return label, []

    with ThreadPoolExecutor(max_workers=len(zones)) as pool:
        results = list(pool.map(lambda z: _lookup(z[0], z[1]), zones))

    for label, addrs in results:
        valid_addrs = [a for a in addrs if a.startswith("127.") and not a.startswith("127.255.")]
        if not valid_addrs:
            continue

        if label == "spamhaus":
            for a in valid_addrs:
                last_oct = int(a.rsplit(".", 1)[-1])
                if last_oct in (2, 3, 9):
                    if "spamhaus-sbl" not in severe:
                        severe.append("spamhaus-sbl")
                elif 4 <= last_oct <= 7:
                    if "spamhaus-xbl" not in severe:
                        severe.append("spamhaus-xbl")
                elif last_oct in (10, 11):
                    is_pbl = True
        elif label == "barracuda":
            soft.append("barracuda")
        else:
            severe.append(label)

    return severe, soft, is_pbl


def enrich_with_ipapi_batch(
    infos_by_ip: Dict[str, ScoreInfo],
    timeout: float = 10.0,
) -> Optional[str]:
    """
    Крос-перевірка до 100 унікальних IP за один HTTP-запит через ip-api.com/batch.
    Дає незалежні прапорці proxy/hosting/mobile + city/region/timezone.
    Повертає текст попередження у разі збою, або None якщо все успішно.
    """
    ips = [ip for ip, info in infos_by_ip.items() if info.ipapi_proxy is None]
    if not ips:
        return None

    fields = "status,query,countryCode,regionName,city,timezone,isp,mobile,proxy,hosting"
    url = f"http://ip-api.com/batch?fields={fields}"
    last_warning: Optional[str] = None

    with requests.Session() as sess:
        for i in range(0, len(ips), 100):
            chunk = ips[i : i + 100]
            try:
                resp = sess.post(url, json=chunk, headers=HTTP_HEADERS, timeout=timeout)
                if resp.status_code != 200:
                    last_warning = f"ip-api.com batch HTTP {resp.status_code}"
                    continue
                payload = resp.json()
                if not isinstance(payload, list):
                    last_warning = "ip-api.com повернув неочікуваний формат відповіді"
                    continue
                for item in payload:
                    if not isinstance(item, dict) or item.get("status") != "success":
                        continue
                    q_ip = str(item.get("query") or "")
                    info = infos_by_ip.get(q_ip)
                    if not info:
                        continue
                    info.ipapi_proxy = bool(item.get("proxy", False))
                    info.ipapi_hosting = bool(item.get("hosting", False))
                    info.ipapi_mobile = bool(item.get("mobile", False))
                    info.ipapi_country = str(item.get("countryCode") or "")
                    info.ipapi_region = str(item.get("regionName") or "")
                    info.ipapi_city = str(item.get("city") or "")
                    info.ipapi_timezone = str(item.get("timezone") or "")
                    if "ip-api" not in info.source:
                        info.source = f"{info.source}+ip-api"
            except Exception as exc:
                last_warning = f"ip-api.com batch помилка: {exc}"
                continue

    return last_warning


def query_ipqs(ip: str, api_key: str, timeout: float, session: requests.Session) -> Tuple[int, List[str]]:
    url = (
        f"https://ipqualityscore.com/api/json/ip/{quote(api_key, safe='')}/{ip}"
        "?strictness=1&allow_public_access_points=true&lighter_penalties=false"
    )
    resp = session.get(url, headers=HTTP_HEADERS, timeout=timeout)
    if resp.status_code in (403, 429):
        raise ProviderBlockedError(f"IPQS HTTP {resp.status_code}")
    if resp.status_code != 200:
        raise RuntimeError(f"IPQS HTTP {resp.status_code}")
    data = resp.json()
    if not data.get("success", False):
        raise ProviderBlockedError(f"IPQS: {data.get('message', 'error')}")

    score = int(data.get("fraud_score", 0))
    flags: List[str] = []
    for k in ("proxy", "vpn", "tor", "bot_status", "recent_abuse", "active_vpn", "active_tor"):
        if data.get(k):
            flags.append(k)
    return score, flags


def query_abuseipdb(ip: str, api_key: str, timeout: float, session: requests.Session) -> Tuple[int, int]:
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={quote(ip, safe='')}&maxAgeInDays=90"
    headers = {**HTTP_HEADERS, "Key": api_key, "Accept": "application/json"}
    resp = session.get(url, headers=headers, timeout=timeout)
    if resp.status_code in (403, 429):
        raise ProviderBlockedError(f"AbuseIPDB HTTP {resp.status_code}")
    if resp.status_code != 200:
        raise RuntimeError(f"AbuseIPDB HTTP {resp.status_code}")
    data = resp.json().get("data", {})
    return int(data.get("abuseConfidenceScore", 0)), int(data.get("totalReports", 0))


def query_ipapi_is(ip: str, api_key: str, timeout: float, session: requests.Session) -> Tuple[List[str], str]:
    url = f"https://api.ipapi.is/?q={quote(ip, safe='')}&key={quote(api_key, safe='')}"
    resp = session.get(url, headers=HTTP_HEADERS, timeout=timeout)
    if resp.status_code in (403, 429):
        raise ProviderBlockedError(f"ipapi.is HTTP {resp.status_code}")
    if resp.status_code != 200:
        raise RuntimeError(f"ipapi.is HTTP {resp.status_code}")
    data = resp.json()
    if "error" in data:
        raise ProviderBlockedError(f"ipapi.is: {data['error']}")

    flags: List[str] = []
    for k in ("is_proxy", "is_vpn", "is_tor", "is_datacenter", "is_abuser", "is_crawler"):
        if data.get(k):
            flags.append(k.removeprefix("is_"))
    comp = data.get("company")
    abuser_score = ""
    if isinstance(comp, dict) and comp.get("abuser_score"):
        abuser_score = str(comp["abuser_score"])
    return flags, abuser_score


class ScoreChecker:
    """
    Потокобезпечний клієнт перевірки репутації IP з кешем, per-thread Session,
    обмеженням частоти запитів та опціональним глибоким збагаченням фіналістів.
    """

    def __init__(self, config: ProxyConfig) -> None:
        self.config = config
        self.timeout = max(config.timeout, 10.0)

        self._cache: Dict[str, ScoreInfo] = {}
        self._ip_locks: Dict[str, threading.Lock] = {}
        self._meta_lock = threading.Lock()
        self._rate_lock = threading.Lock()
        self._last_scamalytics_ts = 0.0
        self._scamalytics_blocked = False
        self._proxycheck_blocked = False
        self._ipqs_blocked = False
        self._abuseipdb_blocked = False
        self._ipapi_is_blocked = False
        self._api_warnings: Dict[str, str] = {}
        self._tls = threading.local()

    def _record_warning(self, provider: str, message: str) -> None:
        with self._meta_lock:
            if provider not in self._api_warnings:
                self._api_warnings[provider] = message

    def get_warnings(self) -> Dict[str, str]:
        with self._meta_lock:
            return dict(self._api_warnings)

    def _get_session(self) -> requests.Session:
        sess = getattr(self._tls, "session", None)
        if sess is None:
            sess = requests.Session()
            adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16)
            sess.mount("https://", adapter)
            sess.mount("http://", adapter)
            self._tls.session = sess
        return sess

    def _get_ip_lock(self, ip: str) -> threading.Lock:
        with self._meta_lock:
            if ip not in self._ip_locks:
                self._ip_locks[ip] = threading.Lock()
            return self._ip_locks[ip]

    def _throttle_scamalytics(self) -> None:
        if self.config.delay <= 0:
            return
        with self._rate_lock:
            now = time.monotonic()
            wait = self.config.delay - (now - self._last_scamalytics_ts)
            if wait > 0:
                time.sleep(wait)
            self._last_scamalytics_ts = time.monotonic()

    def get_cached(self, ip: str) -> Optional[ScoreInfo]:
        with self._meta_lock:
            return self._cache.get(ip)

    def get_score(self, ip: str) -> ScoreInfo:
        cached = self.get_cached(ip)
        if cached is not None:
            return cached

        ip_lock = self._get_ip_lock(ip)
        with ip_lock:
            cached = self.get_cached(ip)
            if cached is not None:
                return cached

            info = self._fetch_primary_score(ip)
            if self.config.check_dnsbl:
                severe, soft, is_pbl = check_dnsbl(ip)
                info.dnsbl_severe = severe
                info.dnsbl_soft = soft
                info.dnsbl_pbl = is_pbl
                if "dnsbl" not in info.source:
                    info.source = f"{info.source}+dnsbl"

            with self._meta_lock:
                self._cache[ip] = info
            return info

    def _fetch_primary_score(self, ip: str) -> ScoreInfo:
        sess = self._get_session()
        provider = self.config.provider

        if provider == "proxycheck":
            return query_proxycheck(ip, self.timeout, sess, self.config.proxycheck_key)

        use_scamalytics = not (provider == "auto" and self._scamalytics_blocked)
        if use_scamalytics:
            for attempt in range(2):
                self._throttle_scamalytics()
                try:
                    return query_scamalytics(ip, self.timeout, sess)
                except ProviderBlockedError:
                    if attempt == 0:
                        time.sleep(2.0)
                        continue
                    self._scamalytics_blocked = True
                    if provider == "auto":
                        return query_proxycheck(ip, self.timeout, sess, self.config.proxycheck_key)
                    raise
                except Exception:
                    if attempt == 0:
                        time.sleep(1.0)
                        continue
                    if provider == "auto":
                        return query_proxycheck(ip, self.timeout, sess, self.config.proxycheck_key)
                    raise

        return query_proxycheck(ip, self.timeout, sess, self.config.proxycheck_key)

    def enrich_finalists(self, ips: Iterable[str]) -> None:
        """
        Додаткова крос-перевірка лише для відібраних чистих унікальних IP:
        1) ip-api.com batch (1 запит на 100 IP)
        2) proxycheck.io (якщо не перевищено денний ліміт)
        3) Опціональні IPQS / AbuseIPDB / ipapi.is (якщо задані ключі)
        """
        unique_ips = []
        seen = set()
        for ip in ips:
            if ip and ip not in seen:
                seen.add(ip)
                unique_ips.append(ip)

        if not unique_ips:
            return

        with self._meta_lock:
            target_map = {ip: self._cache[ip] for ip in unique_ips if ip in self._cache}

        if not target_map:
            return

        # 1. Batch ip-api.com
        if self.config.check_ipapi_batch:
            ipapi_warn = enrich_with_ipapi_batch(target_map, timeout=self.timeout)
            if ipapi_warn:
                self._record_warning("ip-api", ipapi_warn)

        # 2. Персональні глибокі перевірки для кожного фіналіста
        def _deep_one(ip: str) -> None:
            info = target_map[ip]
            sess = self._get_session()

            # proxycheck.io cross-check
            if (
                self.config.check_proxycheck_finalists
                and info.proxycheck_risk is None
                and not self._proxycheck_blocked
            ):
                try:
                    pc = query_proxycheck(ip, self.timeout, sess, self.config.proxycheck_key)
                    info.proxycheck_risk = pc.proxycheck_risk
                    info.proxycheck_proxy = pc.proxycheck_proxy
                    info.proxycheck_type = pc.proxycheck_type
                    if "proxycheck" not in info.source:
                        info.source = f"{info.source}+proxycheck"
                except ProviderBlockedError as exc:
                    self._proxycheck_blocked = True
                    self._record_warning("proxycheck", str(exc))
                except Exception as exc:
                    self._record_warning("proxycheck", str(exc))

            # IPQualityScore (optional)
            if self.config.ipqs_key and info.ipqs_score is None and not self._ipqs_blocked:
                try:
                    sc, fl = query_ipqs(ip, self.config.ipqs_key, self.timeout, sess)
                    info.ipqs_score = sc
                    info.ipqs_flags = fl
                    if "ipqs" not in info.source:
                        info.source = f"{info.source}+ipqs"
                except ProviderBlockedError as exc:
                    self._ipqs_blocked = True
                    self._record_warning("IPQS", str(exc))
                except Exception as exc:
                    self._record_warning("IPQS", str(exc))

            # AbuseIPDB (optional)
            if self.config.abuseipdb_key and info.abuseipdb_score is None and not self._abuseipdb_blocked:
                try:
                    sc, reps = query_abuseipdb(ip, self.config.abuseipdb_key, self.timeout, sess)
                    info.abuseipdb_score = sc
                    info.abuseipdb_reports = reps
                    if "abuseipdb" not in info.source:
                        info.source = f"{info.source}+abuseipdb"
                except ProviderBlockedError as exc:
                    self._abuseipdb_blocked = True
                    self._record_warning("AbuseIPDB", str(exc))
                except Exception as exc:
                    self._record_warning("AbuseIPDB", str(exc))

            # ipapi.is (optional)
            if self.config.ipapi_is_key and not info.ipapi_is_flags and not info.ipapi_is_abuser_score and not self._ipapi_is_blocked:
                try:
                    fl, ab = query_ipapi_is(ip, self.config.ipapi_is_key, self.timeout, sess)
                    info.ipapi_is_flags = fl
                    info.ipapi_is_abuser_score = ab
                    if "ipapi.is" not in info.source:
                        info.source = f"{info.source}+ipapi.is"
                except ProviderBlockedError as exc:
                    self._ipapi_is_blocked = True
                    self._record_warning("ipapi.is", str(exc))
                except Exception as exc:
                    self._record_warning("ipapi.is", str(exc))

        need_deep = (
            self.config.check_proxycheck_finalists
            or bool(self.config.ipqs_key)
            or bool(self.config.abuseipdb_key)
            or bool(self.config.ipapi_is_key)
        )
        if need_deep:
            workers = max(1, min(6, len(target_map)))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                list(pool.map(_deep_one, list(target_map.keys())))


def _check_geo_consensus(info: ScoreInfo) -> Optional[bool]:
    """Перевіряє, чи збігаються країна та регіон/місто між Scamalytics і ip-api.com."""
    if not info.ipapi_country:
        return None
    if info.country and normalize_text(info.country) != normalize_text(info.ipapi_country):
        return False
    # Якщо обидві бази знають регіон — перевіряємо збіг регіону або міста
    sc_reg = normalize_text(info.region)
    ia_reg = normalize_text(info.ipapi_region)
    sc_city = normalize_text(info.city)
    ia_city = normalize_text(info.ipapi_city)
    if sc_city and ia_city and (sc_city == ia_city or sc_city in ia_city or ia_city in sc_city):
        return True
    if sc_reg and ia_reg:
        if sc_reg == ia_reg or sc_reg in ia_reg or ia_reg in sc_reg:
            return True
        return False
    return True


def _check_target_geo(
    info: ScoreInfo,
    meta: Optional[ShardXMeta],
    config: ProxyConfig,
) -> Tuple[Optional[bool], List[str], List[str]]:
    """
    Перевіряє відповідність вихідного IP очікуваному гео (з CLI або з шаблону ShardX).
    Повертає (matched, hard_rejects, soft_notes).
    """
    exp_country = (config.expected_country or (meta.country if meta else "")).strip().upper()
    exp_city = normalize_text(config.expected_city or (meta.city if meta else ""))
    exp_isp = normalize_text(config.expected_isp)

    hard_rejects: List[str] = []
    soft_notes: List[str] = []
    matched: Optional[bool] = None

    if exp_country:
        actual_countries = {
            c.upper() for c in (info.country, info.ipapi_country) if c
        }
        if actual_countries and exp_country not in actual_countries:
            hard_rejects.append(f"країна {'/'.join(sorted(actual_countries))} != {exp_country}")
            matched = False
        elif actual_countries:
            matched = True

    if exp_city:
        actual_cities = [normalize_text(c) for c in (info.city, info.ipapi_city) if c]
        city_ok = any(exp_city == c or exp_city in c or c in exp_city for c in actual_cities)
        if actual_cities and not city_ok:
            shown = info.city or info.ipapi_city
            if config.strict_city:
                hard_rejects.append(f"місто '{shown}' != '{config.expected_city or (meta.city if meta else '')}'")
            else:
                soft_notes.append(f"місто '{shown}' відрізняється від запитаного")
            matched = False
        elif city_ok and matched is None:
            matched = True

    if exp_isp:
        actual_isp = normalize_text(info.isp)
        if actual_isp and exp_isp not in actual_isp:
            hard_rejects.append(f"ISP '{info.isp}' не містить '{config.expected_isp}'")
            matched = False

    return matched, hard_rejects, soft_notes


def evaluate_proxy_result(
    res: ProxyResult,
    meta: Optional[ShardXMeta],
    config: ProxyConfig,
) -> None:
    """
    Розраховує композитний total_score (0..100, менше = краще) та статус проксі.
    Модифікує ProxyResult на місці.
    """
    if res.status in ("DEAD", "INVALID", "SCORE_ERROR", "UNSTABLE", "DUPLICATE_IP"):
        return
    info = res.score_info
    if info is None:
        res.status = "SCORE_ERROR"
        return

    reject_reasons: List[str] = []
    notes: List[str] = []

    # 1. Базовий скор — максимум з усіх доступних скор-провайдерів
    score_candidates = [info.score]
    if info.proxycheck_risk is not None:
        score_candidates.append(info.proxycheck_risk)
    if info.ipqs_score is not None:
        score_candidates.append(info.ipqs_score)
    if info.abuseipdb_score is not None and info.abuseipdb_score > 0:
        score_candidates.append(info.abuseipdb_score)

    base_risk = max(score_candidates)
    hard_penalty = 0
    soft_penalty = 0

    # 2. Жорсткі ознаки проксі / чорних списків
    if info.is_res_proxy and not config.allow_res_proxy:
        prov = f" ({info.proxy_provider})" if info.proxy_provider else ""
        reject_reasons.append(f"Residential Proxy=Yes{prov}")
    elif info.is_res_proxy:
        notes.append(f"res_proxy=Yes ({info.proxy_provider})")

    if info.scamalytics_blacklists:
        reject_reasons.append("Scamalytics BL: " + ", ".join(info.scamalytics_blacklists))
        hard_penalty += 25

    if info.scamalytics_flags:
        reject_reasons.append("Scamalytics flags: " + ", ".join(info.scamalytics_flags))
        hard_penalty += 25

    if info.dnsbl_severe:
        reject_reasons.append("DNSBL: " + ", ".join(info.dnsbl_severe))
        hard_penalty += 20 * len(info.dnsbl_severe)

    if info.dnsbl_soft:
        if config.strict_dnsbl:
            reject_reasons.append("DNSBL(soft): " + ", ".join(info.dnsbl_soft))
        else:
            notes.append("SMTP-BL: " + ", ".join(info.dnsbl_soft))
        soft_penalty += 3 * len(info.dnsbl_soft)

    if info.ipapi_proxy:
        reject_reasons.append("ip-api: proxy=True")
        hard_penalty += 25
    if info.ipapi_hosting:
        reject_reasons.append("ip-api: hosting=True")
        hard_penalty += 25

    if info.proxycheck_proxy:
        reject_reasons.append("proxycheck: proxy=yes")
        hard_penalty += 25

    if info.ipqs_flags:
        reject_reasons.append("IPQS: " + ", ".join(info.ipqs_flags))
        hard_penalty += 20

    if info.ipapi_is_flags:
        reject_reasons.append("ipapi.is: " + ", ".join(info.ipapi_is_flags))
        hard_penalty += 20

    # 3. Гео-консенсус і відповідність цільовому гео
    geo_consensus = _check_geo_consensus(info)
    res.geo_consensus = geo_consensus
    if geo_consensus is False:
        geo_msg = f"гео-розбіжність ({info.region}/{info.city} vs {info.ipapi_region}/{info.ipapi_city})"
        if config.strict_geo_consensus:
            reject_reasons.append(geo_msg)
        else:
            notes.append(geo_msg)
        soft_penalty += 4

    target_match, geo_rejects, geo_notes = _check_target_geo(info, meta, config)
    res.target_geo_match = target_match
    notes.extend(geo_notes)
    if target_match is False and not geo_rejects:
        soft_penalty += 2

    # 4. Перевірка UDP (для WebRTC/QUIC у ShardBrowser)
    if res.udp_ok is False:
        if config.require_udp:
            reject_reasons.append("SOCKS5 UDP недоступний")
        else:
            notes.append("UDP недоступний")
            soft_penalty += 3

    if res.udp_ip_changed:
        notes.append("UDP змінив вихідний IP")

    # 5. Перевірка максимальної затримки (latency)
    if config.max_latency_ms > 0 and res.latency_ms is not None and res.latency_ms > config.max_latency_ms:
        reject_reasons.append(f"високий пінг ({res.latency_ms}ms > {config.max_latency_ms}ms)")

    risk_score = min(100, base_risk + hard_penalty)
    res.total_score = min(100, risk_score + soft_penalty)
    res.reject_reasons = reject_reasons + geo_rejects
    res.notes = notes

    # Визначаємо фінальний статус: поріг --max-score перевіряє саме репутаційний risk_score,
    # а м'які штрафи (SMTP-BL, сусіднє місто, гео-розбіжність, UDP) впливають на total_score і рейтинг Top-N!
    if geo_rejects:
        res.status = "GEO_MISMATCH"
    elif res.udp_ok is False and config.require_udp:
        res.status = "UDP_FAILED"
    elif reject_reasons:
        res.status = "FLAGGED"
    elif risk_score >= config.max_score:
        res.status = "HIGH_SCORE"
    else:
        res.status = "OK"
