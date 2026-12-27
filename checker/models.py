from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple


@dataclass
class ShardXMeta:
    """Розпарсені параметри проксі-рядка (включно з параметрами ShardX)."""

    host: str
    port: int
    username: str = ""
    password: str = ""
    protocol: str = "socks5"
    plan: str = ""
    country: str = ""
    region: str = ""
    city: str = ""
    isp: str = ""
    sid: str = ""
    ttl: str = ""
    os_profile: str = ""

    @property
    def is_shardx(self) -> bool:
        return "shardx" in self.host.lower() or bool(self.sid) or self.username.startswith("plan-")


@dataclass
class ScoreInfo:
    """Зведена інформація про репутацію IP з усіх перевірених джерел."""

    ip: str
    score: int
    risk: str
    source: str
    fraud_score: Optional[int] = None
    res_proxy_score: Optional[int] = None
    is_res_proxy: Optional[bool] = None
    proxy_provider: str = ""

    # Додаткові сигнали зі Scamalytics
    scamalytics_blacklists: List[str] = field(default_factory=list)
    scamalytics_flags: List[str] = field(default_factory=list)

    # DNSBL сигнали
    dnsbl_severe: List[str] = field(default_factory=list)
    dnsbl_soft: List[str] = field(default_factory=list)
    dnsbl_pbl: bool = False

    # Крос-перевірка ip-api.com (batch)
    ipapi_proxy: Optional[bool] = None
    ipapi_hosting: Optional[bool] = None
    ipapi_mobile: Optional[bool] = None
    ipapi_country: str = ""
    ipapi_region: str = ""
    ipapi_city: str = ""
    ipapi_timezone: str = ""

    # Крос-перевірка proxycheck.io
    proxycheck_risk: Optional[int] = None
    proxycheck_proxy: Optional[bool] = None
    proxycheck_type: str = ""

    # Опціональні API (якщо задані ключі)
    ipqs_score: Optional[int] = None
    ipqs_flags: List[str] = field(default_factory=list)
    abuseipdb_score: Optional[int] = None
    abuseipdb_reports: Optional[int] = None
    ipapi_is_flags: List[str] = field(default_factory=list)
    ipapi_is_abuser_score: str = ""

    # Гео та ISP
    country: str = ""
    region: str = ""
    city: str = ""
    isp: str = ""
    connection_type: str = ""
    hostname: str = ""

    @property
    def all_hard_flags(self) -> List[str]:
        flags: List[str] = []
        if self.is_res_proxy:
            prov = f" ({self.proxy_provider})" if self.proxy_provider else ""
            flags.append(f"res_proxy{prov}")
        for bl in self.scamalytics_blacklists:
            flags.append(f"scam_bl:{bl}")
        for fl in self.scamalytics_flags:
            flags.append(f"scam:{fl}")
        for bl in self.dnsbl_severe:
            flags.append(f"dnsbl:{bl}")
        if self.ipapi_proxy:
            flags.append("ipapi:proxy")
        if self.ipapi_hosting:
            flags.append("ipapi:hosting")
        if self.proxycheck_proxy:
            flags.append("proxycheck:proxy")
        for fl in self.ipqs_flags:
            flags.append(f"ipqs:{fl}")
        for fl in self.ipapi_is_flags:
            flags.append(f"ipapi_is:{fl}")
        return flags


@dataclass
class ProxyResult:
    """Результат перевірки одного проксі."""

    index: int
    raw_line: str
    status: str  # OK, HIGH_SCORE, FLAGGED, GEO_MISMATCH, DUPLICATE_IP, UNSTABLE, UDP_FAILED, DEAD, SCORE_ERROR, INVALID
    exit_ip: str = ""
    total_score: Optional[int] = None
    score_info: Optional[ScoreInfo] = None
    latency_ms: Optional[int] = None
    udp_ok: Optional[bool] = None
    udp_ip_changed: Optional[bool] = None
    geo_consensus: Optional[bool] = None
    target_geo_match: Optional[bool] = None
    expected_geo: str = ""
    reject_reasons: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    error: str = ""

    def sort_key(self) -> Tuple[int, int, int, int, int, int, int]:
        """Ключ сортування: найчистіші, без чорних списків, з точним гео, UDP і найнижчим пінгом — перші."""
        info = self.score_info
        total = self.total_score if self.total_score is not None else 999
        base = info.score if info is not None else 999
        res_pen = 1 if (info and info.is_res_proxy) else 0
        dnsbl_pen = len(info.dnsbl_severe) * 10 + len(info.dnsbl_soft) if info else 0
        geo_pen = (0 if self.target_geo_match is not False else 1) + (0 if self.geo_consensus is not False else 1)
        udp_pen = 1 if self.udp_ok is False else 0
        lat = self.latency_ms if self.latency_ms is not None else 999999
        return (total, base, res_pen, dnsbl_pen, geo_pen, udp_pen, lat)


@dataclass
class ProxyConfig:
    """Налаштування перевірки та відбору найкращих проксі."""

    max_score: int = 15
    top_n: Optional[int] = None
    provider: str = "auto"  # auto, scamalytics, proxycheck
    workers: int = 15
    timeout: float = 12.0
    delay: float = 0.25

    # Політики відсіву
    allow_res_proxy: bool = False
    strict_dnsbl: bool = False
    strict_geo_consensus: bool = False
    reject_ip_change: bool = False
    max_latency_ms: int = 0
    recheck_delay: float = 3.0
    check_dnsbl: bool = True
    check_ipapi_batch: bool = True
    check_proxycheck_finalists: bool = True
    check_udp: bool = False
    require_udp: bool = False
    allow_duplicate_ips: bool = False
    skip_recheck: bool = False

    # Гео-фільтри
    expected_country: str = ""
    expected_city: str = ""
    expected_isp: str = ""
    strict_city: bool = False

    # ShardX Hunt режим
    hunt_mode: bool = False
    hunt_template: str = ""
    hunt_target: int = 20
    hunt_max_attempts: int = 250
    hunt_ttl: str = ""

    # Формат експорту: raw, socks5, userpass_at_host
    export_format: str = "raw"

    # Опціональні API-ключі
    proxycheck_key: str = ""
    ipqs_key: str = ""
    abuseipdb_key: str = ""
    ipapi_is_key: str = ""
