# Возможности и ограничения TI API

Дата сверки публичной документации: **12.12.2026**.
Статус LIVE-проверки: **контракты проверены автоматическими тестами с моками HTTP** (`tests/unit/test_providers.py`). Реальные ключи в среду разработки не предоставлялись; перед сдачей выполните LIVE-запросы со своими ключами (см. README, раздел «Проверка LIVE без раскрытия ключей»).

Все адаптеры выполняют только чтение существующих сведений. Отправка образцов, новых сканирований (`/scan/`, `submit`) и загрузка payload не реализованы.

| Провайдер | Поддерживаемые IOC | Метод и endpoint lookup | Заголовок ключа | Поле вердикта | Прямота связи | Ошибки и квоты | Тариф / LIVE-статус |
|---|---|---|---|---|---|---|---|
| **VirusTotal v3** | IP, domain, URL, MD5, SHA1, SHA256 | `GET /api/v3/ip_addresses/{ip}`, `/domains/{d}`, `/urls/{b64url_id}`, `/files/{hash}` | `x-apikey` | `data.attributes.last_analysis_stats` (`malicious`, `suspicious`, `harmless`) | `direct`; связи из `/relationships/*` — `indirect` | 404 → `not_found`; 401/403 → `auth_error` без retry; 429 → `rate_limited` + `Retry-After`; 1 retry на timeout/5xx | Public API: 4 запроса/мин, 500/сутки, только учебное/некоммерческое использование. Часть relationships — premium. Контракт проверен моками, LIVE ожидает ключ |
| **urlscan.io** | IP, domain, URL (**не хеши** → `unsupported`) | `GET /api/v1/search/?q=ip:{ip}\|domain:{d}\|page.url:"{url}"&size=10` | `API-Key` | `results[].verdicts.overall.malicious`, `score`; пустой `results` → `not_found`/`unknown` | `direct`, если `page.domain`/`page.ip`/`page.url` совпал; иначе `indirect` | Пустая выдача не считается `benign`; совпадение ресурса на странице не равно вердикту страницы | Зависит от квоты ключа; `/scan/` не вызывается. Контракт проверен моками |
| **Kaspersky OpenTIP** | IP, domain, URL, MD5, SHA1, SHA256 | `GET /api/v1/search/{ip\|domain\|url\|hash}?request={value}` | `x-api-key` | `Zone`: `Red` → malicious, `Orange`/`Yellow` → suspicious, `Green` → benign, незнакомая зона → unknown | `direct` | Незнакомая зона → `unknown` (0 баллов); scan/file не вызывается | Доступность методов определяется токеном портала. Контракт проверен моками |
| **Hybrid Analysis v2** | IP, domain, URL, MD5, SHA1, SHA256 | Хеши: `GET /api/v2/search/hash?hash={h}`; остальные: `POST /api/v2/search/terms` `{"query": "type:value"}` | `api-key`, `User-Agent: Falcon Sandbox` | `reports[].verdict` (`malicious`, `suspicious`, `no specific threat`, `whitelisted`); пусто → `not_found` | Хеш/точный тип отчёта → `direct`, упоминание в сетевом контексте → `indirect`; берётся максимум по отчётам | Образцы не скачиваются; параметры поиска по IP/URL требуют подтверждения на реальном ключе | Зависит от прав ключа (community/vetted). Контракт проверен моками |
| **AlienVault OTX** | IP (IPv4/IPv6), domain, URL, MD5/SHA1/SHA256 (`file_hash`) | `GET /api/v1/indicators/{type}/{value}/general` | `X-OTX-API-KEY` | `pulse_info.count` и `pulses[]`; `count=0` → `not_found`, иначе `related` | `indirect` (публикация ≠ компрометация) | В `score v1` не входит; `created` → `TimeKind.PUBLISHED`, не смешивается с датой атаки | Публичный API с ключом. Контракт проверен моками |
| **ThreatFox (abuse.ch)** | IP (включая `ip:port`), domain, URL, хеши | `POST https://threatfox-api.abuse.ch/api/v1/` `{"query":"search_ioc","search_term":...}` или `search_hash` | `Auth-Key` | `query_status` (`ok`, `no_result`), `data[].confidence_level`, `malware` | Точное совпадение → `direct`; совпадение IP внутри `ip:port` → `indirect` (`match_precision=ip_part_of_ip_port`) | В `score v1` не входит; `submit` не вызывается; ограниченная история | Бесплатный Auth-Key abuse.ch. Контракт проверен моками |

## Общие сетевые ограничения (SEC-02, SEC-03, FR-14, FR-15)

- HTTPS с проверкой TLS (`verify=True`), таймауты соединения (5 с) и чтения (15 с), лимит ответа 5 MiB.
- Разрешены только фиксированные API-хосты провайдеров и `api.telegram.org`; редиректы (`3xx`) блокируются, произвольные URL из ответов не запрашиваются.
- Общий бюджет — 100 HTTP-запросов за запуск (`http.max_requests_per_run`), deep-обход — глубина 1 и до 20 связанных объектов на IOC с явной маркировкой усечения.
- Кэш (`workspace/cache/<mode>/<provider>/`) хранит только ответы без ключей; TTL по умолчанию 24 часа; `stale` исключается из балла.
