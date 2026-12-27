# Proxy Score & Reputation Checker

> **English overview:** Multi-threaded Python networking CLI tool for auditing proxy lists and evaluating IP reputation, latency, geolocation consensus, sticky-session stability, and SOCKS5 UDP relay support. Integrates DNSBL blacklist lookups (Spamhaus SBL/XBL/PBL, SpamCop, DroneBL, S5H, Barracuda), Scamalytics & `ip-api.com` batch cross-checks, optional API scoring (`proxycheck.io`, `IPQualityScore`, `AbuseIPDB`, `ipapi.is`), composite ranking, and CSV reporting.
>
> *Повна документація українською нижче.*

---

# ShardX Proxy Checker (Residential Premium + ShardBrowser)

Програма для відбору **найчистіших проксі з найнижчим скором** для [ShardX Residential Premium](https://dashboard.shardx.com/ru/residential-premium) та антидетект-браузера **ShardBrowser**.

## Що вміє програма

1. **Два режими роботи:**
   - **Перевірка файлу (`proxies.txt`)** — перевіряє готовий список проксі.
   - **Авто-пошук ShardX Hunt (`--hunt`)** — бере 1 шаблон проксі ShardX, сам генерує свіжі `sid-...` сесії та зупиняється, щойно назбирає потрібну кількість (`--target N`) унікальних найчистіших IP (із захистом від вичерпання пулу).
2. **Багатоджерельний скоринг (безкоштовно з коробки + підтримка API-ключів):**
   - **Повний Scamalytics**: базовий `Fraud Score`, секція `Residential Proxy` (`Yes/No`, окремий скор, провайдер), усі `External Blacklists` (Firehol, IP2ProxyLite, IPsum, Spamhaus, X4Bnet Spambot) та `Proxies/Datacenter/VPN/Tor`.
   - **Жорсткий фільтр `Residential Proxy: Yes` за замовчуванням** (проксі з баз FloppyData, MangoProxy, ProxySeller тощо відсіюються навіть при низькому скорі).
   - **DNSBL-перевірка**: Spamhaus SBL/XBL, SpamCop, DroneBL, S5H (жорсткий відсів) та Barracuda (м'який штраф `+3` до рейтингу, або жорсткий відсів із `--strict-dnsbl`). Spamhaus PBL коректно розпізнається як нормальний домашній динамічний IP без штрафу.
   - **Крос-перевірка фіналістів**: `ip-api.com` batch (`proxy`/`hosting` + звірка консенсусу гео між базами) + `proxycheck.io`.
   - **Опціональні API-ключі** (через прапорці, змінні оточення або `config.json`): **IPQualityScore**, **AbuseIPDB**, **ipapi.is**, **proxycheck.io**.
3. **Спеціальні перевірки під ShardBrowser:**
   - **Sticky-стабільність** — повторно перевіряє фіналістів, чи не ротується IP на кожному запиті, та прибирає дублікати IP (залишаючи найсвіжішу сесію).
   - **Гео-відповідність** — автоматично зчитує країну/місто з шаблону ShardX (`country-pl-city-lublin`), штрафує розбіжності та піднімає точні збіги нагору рейтингу.
   - **Опціональна перевірка SOCKS5 UDP relay (`--check-udp` / `--require-udp`)** — перевіряє підтримку UDP (WebRTC/QUIC). За замовчуванням вимкнена, оскільки на ShardX Residential запит `UDP ASSOCIATE` може переприв'язати `sid` на інший вузол пулу (якщо увімкнути `--check-udp`, скрипт після цього повторно перевірить новий IP і його скор).
4. **Композитний рейтинг і відбір Top-N:**
   - Сортує відібрані проксі від найкращого до гіршого за `(total_score, base_score, dnsbl, geo_match, udp, latency)` та зберігає Top-N у `good_proxies.txt` і повний звіт у `results.csv`.

## Встановлення

```powershell
pip install -r requirements.txt
```

## Приклади запуску

### 1. Перевірити готовий `proxies.txt` і зберегти найкращі (score < 15)
```powershell
python main.py
```

### 2. Відібрати Top-10 найчистіших проксі з файлу (максимально строго)
```powershell
python main.py --max-score 10 --top 10 --strict-dnsbl --require-udp
```

### 3. Режим авто-пошуку (ShardX Hunt): знайти 20 найкращих унікальних IP за шаблоном
Якщо у `proxies.txt` є хоча б 1 рядок із ShardX — достатньо:
```powershell
python main.py --hunt --target 20
```
Або передати шаблон напряму:
```powershell
python main.py --hunt --target 20 --max-attempts 200 --template "relay-eu.shardx.com:1080:plan-premium-country-pl-region-lubelskie-city-lublin-isp-orange_polska-sid-xxxxxxxxxxxx-ttl-86000-os-windows:PASSWORD"
```

### 4. Тільки точне місто (наприклад Люблін) + експорт у форматі `socks5://`
```powershell
python main.py --hunt --target 15 --strict-city --format socks5
```

### 5. Збереження налаштувань та API-ключів
Скопіюйте `config.example.json` у `config.json` і заповніть потрібні параметри (або API-ключі `ipqs_key`, `abuseipdb_key`, `ipapi_is_key`, `proxycheck_key`). Програма підхоплює `config.json` автоматично.
