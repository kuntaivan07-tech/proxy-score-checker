from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, List, Optional, Set

from .models import ProxyConfig, ProxyResult
from .network import resolve_exit_ip, test_socks5_udp
from .proxy_io import (
    generate_shardx_session_line,
    parse_proxy_meta,
    to_requests_url,
)
from .scoring import ScoreChecker, evaluate_proxy_result

ProgressCallback = Callable[[int, int, ProxyResult], None]
StageCallback = Callable[[str], None]


def check_single_proxy(
    index: int,
    raw_line: str,
    checker: ScoreChecker,
    config: ProxyConfig,
) -> ProxyResult:
    meta = parse_proxy_meta(raw_line)
    if meta is None:
        return ProxyResult(
            index=index,
            raw_line=raw_line,
            status="INVALID",
            error="Невірний формат рядка проксі",
        )

    proxy_url = to_requests_url(meta)
    try:
        exit_ip, latency_ms = resolve_exit_ip(proxy_url, timeout=config.timeout)
    except Exception as exc:
        return ProxyResult(
            index=index,
            raw_line=raw_line,
            status="DEAD",
            error=str(exc),
        )

    try:
        info = checker.get_score(exit_ip)
    except Exception as exc:
        return ProxyResult(
            index=index,
            raw_line=raw_line,
            status="SCORE_ERROR",
            exit_ip=exit_ip,
            latency_ms=latency_ms,
            error=str(exc),
        )

    res = ProxyResult(
        index=index,
        raw_line=raw_line,
        status="OK",
        exit_ip=exit_ip,
        score_info=info,
        latency_ms=latency_ms,
    )
    evaluate_proxy_result(res, meta, config)
    return res


def deduplicate_by_ip(results: List[ProxyResult], allow_duplicate_ips: bool) -> int:
    """
    Прибирає дублікати однакових вихідних IP серед OK-результатів.
    Залишає останню (найсвіжішу) сесію для кожного IP, бо на резидентних пулах
    типу ShardX старіші сесії частіше витісняються.
    Повертає кількість відсіяних дублікатів.
    """
    if allow_duplicate_ips:
        return 0

    ok_list = [r for r in results if r.status == "OK"]
    if not ok_list:
        return 0

    last_by_ip: Dict[str, ProxyResult] = {}
    for r in ok_list:
        last_by_ip[r.exit_ip] = r

    kept_ids = {id(r) for r in last_by_ip.values()}
    removed = 0
    for r in ok_list:
        if id(r) not in kept_ids:
            r.status = "DUPLICATE_IP"
            r.error = f"Дублікат IP {r.exit_ip} (залишено свіжішу сесію)"
            removed += 1
    return removed


def enrich_and_verify_finalists(
    results: List[ProxyResult],
    checker: ScoreChecker,
    config: ProxyConfig,
    on_stage: Optional[StageCallback] = None,
) -> None:
    """
    Повний конвеєр фінального відбору для кандидатів зі статусом OK:
      1) Дедуплікація за exit_ip
      2) Глибока крос-перевірка (ip-api batch, proxycheck, опціональні IPQS/AbuseIPDB/ipapi.is)
      3) Перевірка SOCKS5 UDP relay (важливо для WebRTC/QUIC у ShardBrowser)
      4) Фінальна перевірка стабільності sticky-сесії
      5) Повторна дедуплікація після можливого оновлення IP
    """
    log_lock = threading.Lock()

    def _emit(msg: str) -> None:
        if on_stage:
            with log_lock:
                on_stage(msg)

    # 1. Дедуплікація (працює завжди, навіть при --skip-recheck!)
    deduplicate_by_ip(results, config.allow_duplicate_ips)
    ok_list = [r for r in results if r.status == "OK"]
    if not ok_list:
        return

    # 2. Глибока крос-перевірка унікальних фіналістів
    need_enrich = (
        config.check_ipapi_batch
        or config.check_proxycheck_finalists
        or bool(config.ipqs_key)
        or bool(config.abuseipdb_key)
        or bool(config.ipapi_is_key)
    )
    if need_enrich:
        _emit(f"Крос-перевірка {len(ok_list)} унікальних кандидатів (ip-api / proxycheck / API)...")
        checker.enrich_finalists(r.exit_ip for r in ok_list)
        api_warnings = checker.get_warnings()
        for prov, warn_msg in api_warnings.items():
            _emit(f"  [УВАГА API: {prov}] {warn_msg}")
        rejected_after_enrich = 0
        for r in ok_list:
            meta = parse_proxy_meta(r.raw_line)
            evaluate_proxy_result(r, meta, config)
            if r.status != "OK":
                rejected_after_enrich += 1
        if rejected_after_enrich:
            _emit(f"  Відсіяно після крос-перевірки: {rejected_after_enrich}")

    ok_list = [r for r in results if r.status == "OK"]
    if not ok_list:
        return

    # 3. Перевірка SOCKS5 UDP ASSOCIATE (для WebRTC / QUIC у ShardBrowser)
    udp_tested = False
    if config.check_udp:
        udp_tested = True
        _emit(f"Перевірка SOCKS5 UDP relay (WebRTC/QUIC) для {len(ok_list)} фіналістів...")

        def _udp_one(r: ProxyResult) -> None:
            meta = parse_proxy_meta(r.raw_line)
            if not meta:
                return
            udp_ok, reason = test_socks5_udp(meta, timeout=min(config.timeout, 6.0))
            r.udp_ok = udp_ok
            evaluate_proxy_result(r, meta, config)
            if not udp_ok and reason:
                r.notes.append(f"UDP: {reason}")

        with ThreadPoolExecutor(max_workers=max(1, min(config.workers, len(ok_list)))) as pool:
            list(pool.map(_udp_one, ok_list))

    ok_list = [r for r in results if r.status == "OK"]
    if not ok_list or config.skip_recheck:
        return

    # 4. Фінальна перевірка стабільності sticky-сесії
    delay_sec = max(0.0, config.recheck_delay)
    _emit(
        f"Фінальна перевірка стабільності sticky-IP для {len(ok_list)} відібраних проксі "
        f"(пауза {delay_sec:.1f}с)..."
    )
    if delay_sec > 0:
        time.sleep(delay_sec)

    def _recheck_one(r: ProxyResult) -> None:
        meta = parse_proxy_meta(r.raw_line)
        if not meta:
            r.status = "INVALID"
            return
        proxy_url = to_requests_url(meta)
        try:
            new_ip, new_lat = resolve_exit_ip(proxy_url, timeout=config.timeout)
        except Exception as exc:
            r.status = "DEAD"
            r.error = f"Відвалився під час повторної перевірки: {exc}"
            return

        if new_ip == r.exit_ip:
            if udp_tested:
                r.udp_ip_changed = False
            if r.latency_ms is not None:
                r.latency_ms = int((r.latency_ms + new_lat) / 2)
            else:
                r.latency_ms = new_lat
            evaluate_proxy_result(r, meta, config)
            return

        # IP змінився
        old_ip = r.exit_ip
        if udp_tested:
            r.udp_ip_changed = True
        udp_tag = " [після UDP ASSOCIATE]" if udp_tested else ""

        if config.reject_ip_change:
            r.status = "UNSTABLE"
            r.exit_ip = new_ip
            r.error = f"Sticky-IP змінився під час речеку ({old_ip} -> {new_ip}){udp_tag}"
            _emit(f"  [НЕСТАБІЛЬНИЙ IP] {old_ip} -> {new_ip}{udp_tag}")
            return

        # Якщо зміна IP дозволена — перевіряємо, чи закріпився новий IP
        time.sleep(1.0)
        try:
            confirm_ip, confirm_lat = resolve_exit_ip(proxy_url, timeout=config.timeout)
        except Exception as exc:
            r.status = "DEAD"
            r.error = f"Відвалився після зміни IP ({old_ip} -> {new_ip}): {exc}"
            return

        if confirm_ip != new_ip:
            r.status = "UNSTABLE"
            r.exit_ip = confirm_ip
            r.error = f"Ротація IP на кожному запиті ({old_ip} -> {new_ip} -> {confirm_ip}){udp_tag}"
            return

        try:
            info = checker.get_score(new_ip)
            checker.enrich_finalists([new_ip])
        except Exception as exc:
            r.status = "SCORE_ERROR"
            r.exit_ip = new_ip
            r.error = str(exc)
            return

        r.exit_ip = new_ip
        r.latency_ms = confirm_lat
        r.score_info = info
        r.status = "OK"
        evaluate_proxy_result(r, meta, config)

        if r.status != "OK":
            r.error = f"Змінив IP ({old_ip} -> {new_ip}){udp_tag}, новий total_score={r.total_score}"
            _emit(f"  [ВІДСІЯНО ПІСЛЯ РЕЧЕКУ] {old_ip} -> {new_ip}{udp_tag} | Score: {r.total_score}")
        else:
            r.notes.append(f"IP оновлено {old_ip} -> {new_ip}{udp_tag}")
            _emit(f"  [ОНОВЛЕНО IP] {old_ip} -> {new_ip}{udp_tag} | Score: {r.total_score} (<{config.max_score})")

    with ThreadPoolExecutor(max_workers=max(1, min(config.workers, len(ok_list)))) as pool:
        list(pool.map(_recheck_one, ok_list))

    # 5. Повторна дедуплікація після речеку
    deduplicate_by_ip(results, config.allow_duplicate_ips)


def run_file_mode(
    proxies: List[str],
    checker: ScoreChecker,
    config: ProxyConfig,
    on_progress: Optional[ProgressCallback] = None,
    on_stage: Optional[StageCallback] = None,
) -> List[ProxyResult]:
    """Перевіряє список проксі з файлу proxies.txt."""
    results: List[ProxyResult] = []
    total = len(proxies)

    with ThreadPoolExecutor(max_workers=max(1, config.workers)) as pool:
        futures = [
            pool.submit(check_single_proxy, idx, line, checker, config)
            for idx, line in enumerate(proxies, start=1)
        ]
        done_count = 0
        try:
            for future in as_completed(futures):
                res = future.result()
                results.append(res)
                done_count += 1
                if on_progress:
                    on_progress(done_count, total, res)
        except KeyboardInterrupt:
            if on_stage:
                on_stage("Перервано користувачем. Завершую обробку вже перевірених проксі...")
            for f in futures:
                f.cancel()

    enrich_and_verify_finalists(results, checker, config, on_stage=on_stage)
    return results


def run_hunt_mode(
    template_line: str,
    checker: ScoreChecker,
    config: ProxyConfig,
    on_progress: Optional[ProgressCallback] = None,
    on_stage: Optional[StageCallback] = None,
) -> List[ProxyResult]:
    """
    Режим авто-пошуку (ShardX Hunt): автоматично генерує свіжі sid-сесії за шаблоном ShardX,
    доки не назбирає потрібну кількість унікальних чистих IP або не вичерпає ліміт спроб.
    """
    # Валідуємо шаблон перед стартом
    _ = generate_shardx_session_line(template_line, new_ttl=config.hunt_ttl)

    target = max(1, config.hunt_target)
    # Невеликий запас (до +20%, мін +2), щоб після крос-перевірки й речеку залишилось >= target
    buffer_goal = min(
        config.hunt_max_attempts,
        target + max(2, target // 5),
    )

    results: List[ProxyResult] = []
    clean_ips: Set[str] = set()
    used_lines: Set[str] = set()
    attempts = 0
    stale_batches = 0
    max_stale_batches = 6

    try:
        while attempts < config.hunt_max_attempts and len(clean_ips) < buffer_goal:
            remaining_attempts = config.hunt_max_attempts - attempts
            remaining_needed = buffer_goal - len(clean_ips)
            # Підбираємо оптимальний розмір батчу, щоб не витрачати зайвий трафік
            batch_size = min(
                remaining_attempts,
                max(config.workers, min(remaining_needed * 3, config.workers * 2)),
            )
            batch_size = max(1, batch_size)

            batch_lines: List[str] = []
            while len(batch_lines) < batch_size:
                candidate = generate_shardx_session_line(template_line, new_ttl=config.hunt_ttl)
                if candidate not in used_lines:
                    used_lines.add(candidate)
                    batch_lines.append(candidate)

            new_clean_in_batch = 0
            start_idx = attempts + 1
            attempts += len(batch_lines)

            with ThreadPoolExecutor(max_workers=max(1, min(config.workers, len(batch_lines)))) as pool:
                futures = [
                    pool.submit(check_single_proxy, start_idx + offset, line, checker, config)
                    for offset, line in enumerate(batch_lines)
                ]
                for future in as_completed(futures):
                    res = future.result()
                    results.append(res)
                    if res.status == "OK" and res.exit_ip and res.exit_ip not in clean_ips:
                        clean_ips.add(res.exit_ip)
                        new_clean_in_batch += 1
                    if on_progress:
                        on_progress(len(results), config.hunt_max_attempts, res)

            if on_stage:
                on_stage(
                    f"[Hunt] Спроб: {attempts}/{config.hunt_max_attempts} | "
                    f"Знайдено унікальних чистих IP: {len(clean_ips)}/{target} (буфер {buffer_goal})"
                )

            if new_clean_in_batch == 0:
                stale_batches += 1
                if stale_batches >= max_stale_batches:
                    if on_stage:
                        on_stage(
                            f"[Hunt] Пул IP для заданого гео, схоже, вичерпано "
                            f"({max_stale_batches} батчів поспіль без нових чистих IP). "
                            f"Переходжу до фінальної перевірки..."
                        )
                    break
            else:
                stale_batches = 0

    except KeyboardInterrupt:
        if on_stage:
            on_stage("Перервано користувачем. Завершую перевірку вже знайдених кандидатів...")

    enrich_and_verify_finalists(results, checker, config, on_stage=on_stage)
    return results
