from __future__ import annotations

import argparse
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

from colorama import Fore, Style, init as colorama_init

from checker.models import ProxyConfig, ProxyResult
from checker.proxy_io import (
    format_proxy_for_export,
    load_json_config,
    load_proxies,
    parse_proxy_meta,
    save_outputs,
)
from checker.runner import run_file_mode, run_hunt_mode
from checker.scoring import ScoreChecker

_PRINT_LOCK = threading.Lock()


def _configure_console_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def format_progress_line(done: int, total: int, res: ProxyResult, max_score: int) -> str:
    width = max(2, len(str(total)))
    prefix = f"[{done:>{width}}/{total}]"
    info = res.score_info

    loc = "/".join(x for x in (info.country if info else "", info.city if info else "") if x)
    loc_str = f" | {loc}" if loc else ""
    isp_str = f" | {info.isp}" if (info and info.isp) else ""
    lat_str = f" | {res.latency_ms}ms" if res.latency_ms is not None else ""

    details_parts: List[str] = []
    if info:
        if info.res_proxy_score is not None:
            prov = f", {info.proxy_provider}" if info.proxy_provider else ""
            details_parts.append(f"fraud={info.fraud_score}, res={info.res_proxy_score}{prov}")
        elif info.is_res_proxy:
            prov = f", {info.proxy_provider}" if info.proxy_provider else ""
            details_parts.append(f"res_proxy=Yes{prov}")
        else:
            details_parts.append(f"fraud={info.fraud_score if info.fraud_score is not None else info.score}")

        if info.scamalytics_blacklists:
            details_parts.append("scamBL=" + ",".join(info.scamalytics_blacklists))
        if info.scamalytics_flags:
            details_parts.append("flags=" + ",".join(info.scamalytics_flags))
        if info.dnsbl_severe:
            details_parts.append("DNSBL=" + ",".join(info.dnsbl_severe))
        elif info.dnsbl_soft:
            details_parts.append("softBL=" + ",".join(info.dnsbl_soft))

    details = "; ".join(details_parts) if details_parts else (info.source if info else "")
    shown_score = res.total_score if res.total_score is not None else (info.score if info else -1)

    if res.status == "OK":
        tag = f"{Fore.GREEN}[ЧИСТИЙ <{max_score}]{Style.RESET_ALL}"
        return (
            f"{prefix} {tag} Score: {Fore.GREEN}{shown_score:<3}{Style.RESET_ALL} "
            f"({details}) | IP: {res.exit_ip}{loc_str}{isp_str}{lat_str}"
        )
    if res.status == "HIGH_SCORE":
        tag = f"{Fore.YELLOW}[БРУДНИЙ]    {Style.RESET_ALL}"
        return (
            f"{prefix} {tag} Score: {Fore.YELLOW}{shown_score:<3}{Style.RESET_ALL} "
            f"({details}) | IP: {res.exit_ip}{loc_str}{isp_str}{lat_str}"
        )
    if res.status == "FLAGGED":
        tag = f"{Fore.YELLOW}[ПОМІЧЕНИЙ]  {Style.RESET_ALL}"
        reason = "; ".join(res.reject_reasons) or details
        return (
            f"{prefix} {tag} Score: {Fore.YELLOW}{shown_score:<3}{Style.RESET_ALL} "
            f"({reason}) | IP: {res.exit_ip}{loc_str}{lat_str}"
        )
    if res.status == "GEO_MISMATCH":
        tag = f"{Fore.CYAN}[ГЕО-МІСМАТЧ]{Style.RESET_ALL}"
        reason = "; ".join(res.reject_reasons)
        return f"{prefix} {tag} IP: {res.exit_ip}{loc_str} | {reason}"
    if res.status == "DEAD":
        tag = f"{Fore.RED}[МЕРТВИЙ]    {Style.RESET_ALL}"
        return f"{prefix} {tag} Не вдалося підключитися ({res.raw_line[:58]}...)"
    if res.status == "SCORE_ERROR":
        tag = f"{Fore.MAGENTA}[ПОМИЛКА]    {Style.RESET_ALL}"
        return f"{prefix} {tag} IP: {res.exit_ip} | {res.error}"
    return f"{prefix} {Fore.RED}[ФОРМАТ]     {Style.RESET_ALL} {res.error}: {res.raw_line[:60]}"


def print_stage(msg: str) -> None:
    with _PRINT_LOCK:
        print(f"{Fore.CYAN}{msg}{Style.RESET_ALL}")


def print_ranked_table(selected: List[ProxyResult], export_format: str) -> None:
    if not selected:
        return
    print(f"\n{Fore.GREEN}Топ-{len(selected)} найкращих проксі (від найчистішого до гіршого):{Style.RESET_ALL}")
    header = (
        f"  {'#':>2} | {'Tot':>3} | {'Scam':>4} | {'PC':>3} | {'IPQS':>4} | {'BL':<10} | "
        f"{'UDP':<3} | {'IP':<15} | {'Місто':<18} | {'Пінг':>6}"
    )
    print(f"{Style.BRIGHT}{header}{Style.RESET_ALL}")
    print("  " + "-" * (len(header) - 2))

    for rank, r in enumerate(selected, start=1):
        info = r.score_info
        tot = r.total_score if r.total_score is not None else -1
        scam = info.score if info else -1
        pc = str(info.proxycheck_risk) if (info and info.proxycheck_risk is not None) else "-"
        ipqs = str(info.ipqs_score) if (info and info.ipqs_score is not None) else "-"
        bl_list = (info.dnsbl_severe + info.dnsbl_soft) if info else []
        bl_str = ",".join(bl_list)[:10] if bl_list else "clean"
        udp_str = "OK" if r.udp_ok is True else ("NO" if r.udp_ok is False else "-")
        city = (info.city or info.ipapi_city or "-")[:18] if info else "-"
        lat = f"{r.latency_ms}ms" if r.latency_ms is not None else "-"
        color = Fore.GREEN if tot <= 5 else (Fore.CYAN if tot < 12 else Fore.YELLOW)

        print(
            f"  {rank:>2} | {color}{tot:>3}{Style.RESET_ALL} | {scam:>4} | {pc:>3} | {ipqs:>4} | "
            f"{bl_str:<10} | {udp_str:<3} | {r.exit_ip:<15} | {city:<18} | {lat:>6}"
        )

    print(f"\n{Fore.GREEN}Готові рядки для ShardBrowser ({export_format}):{Style.RESET_ALL}")
    for rank, r in enumerate(selected, start=1):
        line = format_proxy_for_export(r.raw_line, export_format)
        print(f"  {rank:>2}. [score={r.total_score:<2} | {r.exit_ip}] {line}")


def build_arg_parser(cfg_defaults: Dict[str, Any]) -> argparse.ArgumentParser:
    def d(key: str, fallback: Any) -> Any:
        return cfg_defaults.get(key, fallback)

    parser = argparse.ArgumentParser(
        description=(
            "Відбір найкращих резидентних проксі ShardX (Premium) для антидетект-браузера ShardBrowser.\n"
            "Підтримує перевірку файлу proxies.txt та режим авто-пошуку (--hunt) за шаблоном ShardX."
        ),
        formatter_class=argparse.RawTextHelpFormatter,
    )

    # Конфіг та файли
    parser.add_argument(
        "--config",
        default="config.json",
        help="JSON-файл конфігурації (якщо існує, завантажується автоматично; за замовчуванням: config.json)",
    )
    parser.add_argument(
        "-i", "--input",
        default=d("input", "proxies.txt"),
        help="Вхідний файл із проксі або шаблоном ShardX (за замовчуванням: proxies.txt)",
    )
    parser.add_argument(
        "-o", "--output",
        default=d("output", "good_proxies.txt"),
        help="Вихідний файл для відібраних найкращих проксі (за замовчуванням: good_proxies.txt)",
    )
    parser.add_argument(
        "--csv",
        default=d("csv", "results.csv"),
        help="Файл повного звіту CSV (вкажіть '' щоб не зберігати, за замовчуванням: results.csv)",
    )
    parser.add_argument(
        "--format",
        choices=("raw", "socks5", "userpass_at_host", "host_port_user_pass"),
        default=d("export_format", "raw"),
        help="Формат збереження у вихідний txt-файл (за замовчуванням: raw)",
    )

    # Режим ShardX Hunt
    hunt_grp = parser.add_argument_group("Режим авто-пошуку ShardX (Hunt)")
    hunt_grp.add_argument(
        "--hunt",
        action="store_true",
        default=bool(d("hunt_mode", False)),
        help="Автоматично генерувати свіжі sid-сесії ShardX, доки не знайдеться --target чистих IP",
    )
    hunt_grp.add_argument(
        "--template",
        default=d("hunt_template", ""),
        help="Один рядок-шаблон проксі ShardX (якщо не вказано — береться 1-й рядок із --input)",
    )
    hunt_grp.add_argument(
        "--target",
        type=int,
        default=int(d("hunt_target", 20)),
        help="Скільки найкращих унікальних проксі зібрати у режимі --hunt (за замовчуванням: 20)",
    )
    hunt_grp.add_argument(
        "--max-attempts",
        type=int,
        default=int(d("hunt_max_attempts", 250)),
        help="Максимум згенерованих sid-сесій у режимі --hunt (за замовчуванням: 250)",
    )
    hunt_grp.add_argument(
        "--ttl",
        default=str(d("hunt_ttl", "")),
        help="Опціонально замінити -ttl-... у згенерованих сесіях ShardX (наприклад 86000)",
    )

    # Критерії якості та відбору
    qual_grp = parser.add_argument_group("Критерії якості та скорингу")
    qual_grp.add_argument(
        "--max-score",
        type=int,
        default=int(d("max_score", 15)),
        help="Максимальний композитний скор: проходять СТРОГО < цього значення (за замовчуванням: 15)",
    )
    qual_grp.add_argument(
        "--top",
        type=int,
        default=d("top_n", None),
        help="Зберегти у вихідний файл лише Top-N найкращих проксі (у --hunt за замовчуванням = --target)",
    )
    qual_grp.add_argument(
        "--provider",
        choices=("auto", "scamalytics", "proxycheck"),
        default=d("provider", "auto"),
        help="Основне джерело скору: auto (Scamalytics + резерв proxycheck), scamalytics, proxycheck",
    )
    qual_grp.add_argument(
        "--allow-res-proxy",
        action="store_true",
        default=bool(d("allow_res_proxy", False)),
        help="Дозволити IP із міткою 'Residential Proxy: Yes' на Scamalytics (за замовчуванням ВІДСІЮЮТЬСЯ)",
    )
    qual_grp.add_argument(
        "--no-res-proxy",
        action="store_true",
        help=argparse.SUPPRESS,  # Залишено для зворотної сумісності (увімкнено за замовчуванням)
    )
    qual_grp.add_argument(
        "--strict-dnsbl",
        action="store_true",
        default=bool(d("strict_dnsbl", False)),
        help="Жорстко відсіювати навіть м'які SMTP-DNSBL (наприклад Barracuda); за замовчуванням дає +3 до рейтингового скору",
    )
    qual_grp.add_argument(
        "--strict-geo",
        action="store_true",
        default=bool(d("strict_geo_consensus", False)),
        help="Жорстко відсіювати IP із розбіжністю гео між Scamalytics та ip-api.com",
    )
    qual_grp.add_argument(
        "--max-latency",
        type=int,
        default=int(d("max_latency_ms", 0)),
        help="Максимально допустимий пінг у мс (0 = без обмеження, наприклад 2500)",
    )
    qual_grp.add_argument(
        "--no-dnsbl",
        action="store_true",
        default=not bool(d("check_dnsbl", True)),
        help="Вимкнути перевірку DNSBL-чорних списків",
    )
    qual_grp.add_argument(
        "--no-ipapi",
        action="store_true",
        default=not bool(d("check_ipapi_batch", True)),
        help="Вимкнути batch крос-перевірку через ip-api.com",
    )
    qual_grp.add_argument(
        "--no-proxycheck",
        action="store_true",
        default=not bool(d("check_proxycheck_finalists", True)),
        help="Вимкнути додаткову перевірку фіналістів через proxycheck.io",
    )
    qual_grp.add_argument(
        "--check-udp",
        action="store_true",
        default=bool(d("check_udp", False)),
        help="Перевіряти SOCKS5 UDP relay (УВАГА: на ShardX UDP ASSOCIATE може переприв'язати sid на інший IP)",
    )
    qual_grp.add_argument(
        "--require-udp",
        action="store_true",
        default=bool(d("require_udp", False)),
        help="Жорстко відсіювати проксі без SOCKS5 UDP relay (автоматично вмикає --check-udp)",
    )

    # Гео-фільтри
    geo_grp = parser.add_argument_group("Гео та ISP фільтри")
    geo_grp.add_argument(
        "--country",
        default=d("expected_country", ""),
        help="Очікуваний код країни (наприклад PL; якщо порожньо — береться з шаблону ShardX)",
    )
    geo_grp.add_argument(
        "--city",
        default=d("expected_city", ""),
        help="Очікуване місто (наприклад Lublin; якщо порожньо — береться з шаблону ShardX)",
    )
    geo_grp.add_argument(
        "--strict-city",
        action="store_true",
        default=bool(d("strict_city", False)),
        help="Жорстко відсіювати IP з іншого міста (за замовчуванням лише +2 до рейтингового скору)",
    )
    geo_grp.add_argument(
        "--isp",
        default=d("expected_isp", ""),
        help="Фільтр за підрядком ISP (наприклад Orange)",
    )

    # Мережа та продуктивність
    net_grp = parser.add_argument_group("Продуктивність і стабільність")
    net_grp.add_argument(
        "-w", "--workers",
        type=int,
        default=int(d("workers", 15)),
        help="Кількість паралельних потоків (за замовчуванням: 15)",
    )
    net_grp.add_argument(
        "--timeout",
        type=float,
        default=float(d("timeout", 12.0)),
        help="Таймаут підключення до проксі у секундах (за замовчуванням: 12)",
    )
    net_grp.add_argument(
        "--delay",
        type=float,
        default=float(d("delay", 0.25)),
        help="Пауза між запитами до Scamalytics у секундах (за замовчуванням: 0.25)",
    )
    net_grp.add_argument(
        "--allow-duplicate-ips",
        action="store_true",
        default=bool(d("allow_duplicate_ips", False)),
        help="Дозволити однакові вихідні IP у фінальному списку",
    )
    net_grp.add_argument(
        "--skip-recheck",
        action="store_true",
        default=bool(d("skip_recheck", False)),
        help="Пропустити фінальну перевірку стабільності sticky-IP (дедуплікація все одно працює!)",
    )
    net_grp.add_argument(
        "--recheck-delay",
        type=float,
        default=float(d("recheck_delay", 3.0)),
        help="Пауза у секундах перед повторною перевіркою стабільності sticky-IP (за замовчуванням: 3.0)",
    )
    net_grp.add_argument(
        "--reject-ip-change",
        action="store_true",
        default=bool(d("reject_ip_change", False)),
        help="Відсіювати як UNSTABLE будь-який проксі, чий IP змінився під час речеку або після UDP-тесту",
    )

    # Опціональні API-ключі
    api_grp = parser.add_argument_group("Опціональні API-ключі (також читаються з env / config.json)")
    api_grp.add_argument(
        "--proxycheck-key",
        default=d("proxycheck_key", "") or os.environ.get("PROXYCHECK_API_KEY", ""),
        help="API-ключ proxycheck.io (1000/день безкоштовно)",
    )
    api_grp.add_argument(
        "--ipqs-key",
        default=d("ipqs_key", "") or os.environ.get("IPQS_API_KEY", ""),
        help="API-ключ IPQualityScore (fraud_score + proxy/vpn/bot/abuse)",
    )
    api_grp.add_argument(
        "--abuseipdb-key",
        default=d("abuseipdb_key", "") or os.environ.get("ABUSEIPDB_API_KEY", ""),
        help="API-ключ AbuseIPDB (1000/день безкоштовно)",
    )
    api_grp.add_argument(
        "--ipapi-is-key",
        default=d("ipapi_is_key", "") or os.environ.get("IPAPI_IS_KEY", ""),
        help="API-ключ ipapi.is (1000/день безкоштовно)",
    )

    return parser


def parse_cli() -> argparse.Namespace:
    # Перший прохід: знаходимо --config
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--config", default="config.json")
    pre_args, _ = pre.parse_known_args()

    cfg_path = Path(pre_args.config)
    cfg_defaults = load_json_config(cfg_path) if cfg_path.exists() else {}

    parser = build_arg_parser(cfg_defaults)
    return parser.parse_args()


def main() -> int:
    _configure_console_utf8()
    colorama_init()
    args = parse_cli()

    input_path = Path(args.input)
    output_path = Path(args.output)
    csv_path = Path(args.csv) if args.csv else None

    top_n = args.top
    if args.hunt and top_n is None:
        top_n = args.target

    config = ProxyConfig(
        max_score=args.max_score,
        top_n=top_n,
        provider=args.provider,
        workers=max(1, args.workers),
        timeout=args.timeout,
        delay=args.delay,
        allow_res_proxy=args.allow_res_proxy and not args.no_res_proxy,
        strict_dnsbl=args.strict_dnsbl,
        strict_geo_consensus=args.strict_geo,
        reject_ip_change=args.reject_ip_change,
        max_latency_ms=max(0, args.max_latency),
        recheck_delay=max(0.0, args.recheck_delay),
        check_dnsbl=not args.no_dnsbl,
        check_ipapi_batch=not args.no_ipapi,
        check_proxycheck_finalists=not args.no_proxycheck,
        check_udp=args.check_udp or args.require_udp,
        require_udp=args.require_udp,
        allow_duplicate_ips=args.allow_duplicate_ips,
        skip_recheck=args.skip_recheck,
        expected_country=args.country,
        expected_city=args.city,
        expected_isp=args.isp,
        strict_city=args.strict_city,
        hunt_mode=args.hunt,
        hunt_template=args.template,
        hunt_target=max(1, args.target),
        hunt_max_attempts=max(1, args.max_attempts),
        hunt_ttl=args.ttl,
        export_format=args.format,
        proxycheck_key=args.proxycheck_key,
        ipqs_key=args.ipqs_key,
        abuseipdb_key=args.abuseipdb_key,
        ipapi_is_key=args.ipapi_is_key,
    )

    active_checks = [config.provider]
    if config.check_dnsbl:
        active_checks.append("DNSBL")
    if config.check_ipapi_batch:
        active_checks.append("ip-api")
    if config.check_proxycheck_finalists and config.provider != "proxycheck":
        active_checks.append("proxycheck")
    if config.ipqs_key:
        active_checks.append("IPQS")
    if config.abuseipdb_key:
        active_checks.append("AbuseIPDB")
    if config.ipapi_is_key:
        active_checks.append("ipapi.is")
    if config.check_udp:
        active_checks.append("UDP")

    checker = ScoreChecker(config)
    started = time.perf_counter()

    def _on_progress(done: int, total: int, res: ProxyResult) -> None:
        line = format_progress_line(done, total, res, config.max_score)
        with _PRINT_LOCK:
            print(line)

    if config.hunt_mode:
        template_line = config.hunt_template.strip()
        if not template_line:
            try:
                file_lines = load_proxies(input_path)
            except FileNotFoundError as exc:
                print(f"{Fore.RED}Помилка:{Style.RESET_ALL} {exc}. Вкажіть --template або додайте шаблон у {input_path}")
                return 1
            if not file_lines:
                print(f"{Fore.YELLOW}Файл {input_path} порожній — немає шаблону ShardX.{Style.RESET_ALL}")
                return 1
            template_line = file_lines[0]

        meta = parse_proxy_meta(template_line)
        if not meta or not meta.username:
            print(f"{Fore.RED}Помилка:{Style.RESET_ALL} Некоректний шаблон ShardX: {template_line}")
            return 1

        geo_hint = "/".join(x for x in (meta.country, meta.region, meta.city, meta.isp) if x)
        print(
            f"{Fore.CYAN}Режим: ShardX HUNT{Style.RESET_ALL} | "
            f"Ціль: {Fore.GREEN}{config.hunt_target}{Style.RESET_ALL} чистих унікальних IP "
            f"(макс. спроб: {config.hunt_max_attempts})\n"
            f"Шаблон: {meta.host}:{meta.port} | Гео: {geo_hint or 'n/a'} | "
            f"Поріг: score < {config.max_score} | Перевірки: {' + '.join(active_checks)} | Потоків: {config.workers}\n"
        )
        results = run_hunt_mode(
            template_line=template_line,
            checker=checker,
            config=config,
            on_progress=_on_progress,
            on_stage=print_stage,
        )
    else:
        try:
            proxies = load_proxies(input_path)
        except FileNotFoundError as exc:
            print(f"{Fore.RED}Помилка:{Style.RESET_ALL} {exc}")
            return 1

        if not proxies:
            print(f"{Fore.YELLOW}Файл {input_path} порожній.{Style.RESET_ALL}")
            return 0

        print(
            f"{Fore.CYAN}Режим: Перевірка файлу{Style.RESET_ALL} ({len(proxies)} проксі) | "
            f"Поріг: score < {config.max_score} | Перевірки: {' + '.join(active_checks)} | Потоків: {config.workers}\n"
        )
        results = run_file_mode(
            proxies=proxies,
            checker=checker,
            config=config,
            on_progress=_on_progress,
            on_stage=print_stage,
        )

    selected = save_outputs(
        results=results,
        output_path=output_path,
        csv_path=csv_path,
        export_format=config.export_format,
        top_n=config.top_n,
    )
    elapsed = time.perf_counter() - started

    ok_total = sum(1 for r in results if r.status == "OK")
    flagged_cnt = sum(1 for r in results if r.status == "FLAGGED")
    high_cnt = sum(1 for r in results if r.status == "HIGH_SCORE")
    geo_cnt = sum(1 for r in results if r.status == "GEO_MISMATCH")
    dup_cnt = sum(1 for r in results if r.status == "DUPLICATE_IP")
    unstable_cnt = sum(1 for r in results if r.status == "UNSTABLE")
    udp_cnt = sum(1 for r in results if r.status == "UDP_FAILED")
    dead_cnt = sum(1 for r in results if r.status == "DEAD")
    err_cnt = sum(1 for r in results if r.status in ("SCORE_ERROR", "INVALID"))

    print("\n" + "=" * 86)
    print(
        f"Готово за {elapsed:.1f}с | "
        f"{Fore.GREEN}Збережено найкращих: {len(selected)} (всього OK: {ok_total}){Style.RESET_ALL} | "
        f"{Fore.YELLOW}Помічених: {flagged_cnt} | Високий скор: {high_cnt}{Style.RESET_ALL}"
    )
    print(
        f"Дублікатів IP: {dup_cnt} | Гео-місматч: {geo_cnt} | "
        f"Нестабільних: {unstable_cnt} | UDP-fail: {udp_cnt} | "
        f"{Fore.RED}Мертвих: {dead_cnt}{Style.RESET_ALL} | Помилок: {err_cnt}"
    )
    print(f"Найкращі проксі збережено у: {Fore.GREEN}{output_path.resolve()}{Style.RESET_ALL}")
    if csv_path is not None:
        print(f"Повний звіт CSV збережено у: {csv_path.resolve()}")
    api_warnings = checker.get_warnings()
    if api_warnings:
        print(f"{Fore.YELLOW}Попередження API під час перевірки:{Style.RESET_ALL}")
        for prov, warn_msg in api_warnings.items():
            print(f"  {Fore.YELLOW}- {prov}: {warn_msg}{Style.RESET_ALL}")
    print("=" * 86)

    print_ranked_table(selected, config.export_format)
    return 0


if __name__ == "__main__":
    sys.exit(main())
