# Link Guardian

<p align="center">
  Локальный объяснимый анализатор риска HTTP(S) URL.<br>
  Local explainable HTTP(S) URL risk analyzer.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-yellow.svg" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white" alt="Python 3.12+">
  <img src="https://img.shields.io/badge/FastAPI-Pydantic-009688?logo=fastapi&logoColor=white" alt="FastAPI and Pydantic">
  <img src="https://img.shields.io/badge/tests-pytest-0A9EDC?logo=pytest&logoColor=white" alt="pytest">
  <img src="https://img.shields.io/badge/types-mypy-2A6DB2" alt="mypy strict">
</p>

Link Guardian — локальный анализатор URL, который объединяет детерминированный
лексический анализ, безопасную сетевую проверку, SSRF-защиту, историю анализов и
конфигурируемую оценку риска.

> Link Guardian не является антивирусом и не гарантирует безопасность ссылки.
> Вердикт `low_risk` означает только, что выполненные проверки не обнаружили сильных
> сигналов риска. Это не доказательство безопасности URL.

## TL;DR

- Принимает только HTTP(S) URL и приводит их к единому `NormalizedUrl`.
- Возвращает `risk_score`, `verdict` и объяснимые `reasons` для каждого анализа.
- Проверяет DNS и сетевой target до каждого запроса и каждого redirect.
- Закрепляет TCP-соединение за заранее проверенным IP, сохраняя исходные Host и TLS SNI.
- Не выполняет JavaScript, не запускает файлы и не скачивает тело ответа.
- По умолчанию работает без API-ключей через детерминированный mock provider; URLhaus
  подключается явно и опционально.
- Сохраняет результаты в SQLite через SQLAlchemy и Alembic.

## О проекте

Пользователь вводит HTTP или HTTPS URL через локальную web-страницу либо REST API.
Строка проходит единую нормализацию с проверкой схемы, hostname, credentials, порта,
длины и управляющих символов. Unicode hostname преобразуется через IDNA; query сохраняет
исходный порядок и повторяющиеся параметры, а fragment исключается из сетевого URL.

После нормализации система:

1. извлекает детерминированные и объяснимые лексические признаки;
2. выполняет безопасную сетевую проверку заголовков;
3. отдельно валидирует каждый redirect target;
4. получает нормализованный `ReputationResult` от выбранного provider;
5. передаёт сигналы отдельному `ScoringEngine`;
6. формирует score, verdict и отсортированные reasons;
7. сохраняет результат и redirect chain в SQLite.

По умолчанию используется полностью локальный mock provider. Опциональный адаптер URLhaus
проверяет конкретный уже нормализованный URL через официальный API и не загружает payloads.
Режим `disabled` позволяет явно отключить reputation lookup без скрытого перехода на mock.

## Что демонстрирует проект

- Python 3.12+, FastAPI и Pydantic v2.
- Конфигурацию через `pydantic-settings` и `.env`.
- SQLAlchemy 2, асинхронные сессии, SQLite и repository pattern.
- Alembic как единственный механизм изменения рабочей схемы БД.
- Асинхронный HTTP-клиент на HTTPX/httpcore.
- Единый `NormalizedUrl` flow с SHA-256 канонического URL.
- Нормализацию IDNA и поддержку IPv4/IPv6.
- Детерминированный lexical analysis и единый `Finding` contract.
- Конфигурируемый `ScoringEngine` с весами, caps и порогами verdict.
- `ReputationProvider` Protocol, локальные mock/disabled implementations и опциональный
  адаптер URLhaus.
- SSRF-защиту и блокировку private, loopback, link-local, multicast, reserved и
  unspecified адресов, включая IPv4-mapped IPv6.
- DNS pinning и защиту от DNS rebinding/TOCTOU.
- TCP connection к проверенному IP при сохранении исходных Host и TLS SNI.
- Обязательную TLS certificate verification без `verify=False`.
- Повторную нормализацию, DNS-проверку и IP-классификацию каждого redirect.
- Жёсткие тайм-ауты и типизированные DNS, TLS, connect и redirect errors.
- REST API, Swagger/OpenAPI и локальный интерфейс на HTML/CSS/vanilla JavaScript.
- Изолированные тестовые SQLite-базы с реальными Alembic migrations.
- Pytest, Ruff и строгую проверку типов mypy.

## Как работает анализ

```text
Raw URL
  → URLNormalizer
  → NormalizedUrl
      ├─ LexicalURLAnalyzer → Finding[]
      ├─ SafeURLClient
      │    ├─ DNS resolution
      │    ├─ SSRF validation
      │    ├─ pinned TCP destination
      │    ├─ Host + TLS SNI preservation
      │    └─ redirect revalidation
      └─ ReputationProvider[] → ReputationResult[]
  → ScoringEngine
  → AnalysisResult
  → SQLite repository
  → API / Web UI
```

### Сетевая модель

Для каждого сетевого действия Link Guardian:

1. проверяет схему и разрешённый порт;
2. разрешает A/AAAA записи;
3. отклоняет весь DNS-ответ, если хотя бы один адрес запрещён политикой;
4. выбирает проверенный IP детерминированно;
5. подключается именно к выбранному IP, а не повторно к hostname;
6. передаёт исходный hostname в Host и TLS SNI;
7. проверяет TLS-сертификат относительно исходного hostname;
8. читает только status и необходимые response headers;
9. повторяет полный цикл для нового redirect target.

Системные proxy, cookies, Authorization и пользовательские credentials не пересылаются.
Для HEAD `405` или `501` используется streaming GET fallback без чтения response body.

## Лексические признаки

Текущий анализатор формирует объяснимые findings, среди которых:

- IP literal и Punycode hostname;
- смешение кириллицы и латиницы;
- длинный URL и глубокая структура subdomain;
- большое число query parameters;
- вложенный URL в query parameter;
- нестандартный порт и символ `@` вне authority;
- известный URL shortener из локальной конфигурации;
- настроенные чувствительные keywords;
- осторожная эвристика brand lookalike;
- HTTP, HTTPS и encoded delimiters как compatibility signals.

Совпадение отдельного слова или эвристического признака само по себе не означает, что
ссылка вредоносна. Каждый finding содержит код, severity, сообщение, weight key и evidence.

## Оценка риска

`ScoringEngine` не находится внутри анализаторов и получает уже собранные findings,
reputation results и сведения о полноте анализа. Score всегда ограничен диапазоном `0..100`.

| Состояние | Значение по умолчанию |
|---|---:|
| `low_risk` | 0–14 |
| `caution` | 15–34 |
| `suspicious` | 35–69 |
| `high_risk` | 70–100 |
| `known_malicious` | подтверждённый trusted provider |
| `inconclusive` | обязательная часть анализа не завершена |

Веса finding codes, caps, пороги и список trusted providers задаются через `Settings`.
Повторяющиеся findings имеют ограниченный вклад. Недоступный provider или сетевой timeout
не добавляет malicious score сам по себе.

## Архитектура

| Компонент | Путь | Назначение |
|---|---|---|
| Application factory | `src/link_guardian/main.py` | Composition root, lifespan и FastAPI |
| URL normalization | `src/link_guardian/url_normalization.py` | `NormalizedUrl`, IDNA и стабильный hash |
| Lexical analyzer | `src/link_guardian/analyzers/url_features.py` | Детерминированные `Finding` без сети |
| Safe HTTP client | `src/link_guardian/network/` | DNS guard, pinned transport и redirects |
| Scoring | `src/link_guardian/scoring.py` | Веса, caps, verdict и compatibility reasons |
| Analysis service | `src/link_guardian/services/analysis.py` | Оркестрация полного анализа |
| Reputation | `src/link_guardian/reputation/` | Protocol, mock/disabled modes и URLhaus adapter |
| Repository | `src/link_guardian/repositories/` | Сохранение и чтение истории |
| API | `src/link_guardian/api/` | Анализ URL, история и health endpoints |
| Web UI | `src/link_guardian/static/` | Локальная форма анализа и вывод результата |
| Migrations | `migrations/` | Версионирование схемы Alembic |

## Технологии

| Область | Стек |
|---|---|
| Backend | Python 3.12+, FastAPI, Pydantic v2, pydantic-settings |
| Network | HTTPX AsyncClient, httpcore, dnspython |
| URL analysis | tldextract, IDNA processing, `ipaddress` |
| Data | SQLite, SQLAlchemy 2, aiosqlite, Alembic |
| Frontend | HTML, CSS, vanilla JavaScript |
| Quality | pytest, pytest-asyncio, respx, Ruff, mypy strict |

## Быстрый запуск

Понадобятся Git и Python 3.12 или новее. Для режима mock, используемого по умолчанию,
API-ключи не нужны.

### 1. Клонируйте проект и создайте окружение

```bash
git clone https://github.com/akiamuradev/link-guardian.git
cd link-guardian
python -m venv .venv
```

Активация в PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

Активация в bash:

```bash
source .venv/bin/activate
```

Установите проект вместе с dev-зависимостями и создайте локальную конфигурацию:

```bash
python -m pip install -e ".[dev]"
cp .env.example .env
```

PowerShell-вариант копирования:

```powershell
Copy-Item .env.example .env
```

### 2. Примените миграции

```bash
alembic upgrade head
```

Alembic и приложение получают один `DATABASE_URL` из environment или `.env`:

```env
DATABASE_URL=sqlite+aiosqlite:///./link_guardian.db
```

HTTP-приложение не создаёт таблицы и не запускает миграции автоматически. При startup
оно только сравнивает revision базы с единственным repository head и выдаёт понятную
ошибку с командой `alembic upgrade head`, если схема не готова.

Проверка revisions:

```bash
alembic current
alembic heads
```

### 3. Запустите приложение

```bash
uvicorn link_guardian.main:app --reload
```

После запуска доступны:

- web-интерфейс: `http://127.0.0.1:8000/`;
- Swagger UI: `http://127.0.0.1:8000/docs`;
- OpenAPI schema: `http://127.0.0.1:8000/openapi.json`;
- health check: `http://127.0.0.1:8000/health`.

## Real reputation provider: URLhaus

[URLhaus](https://urlhaus.abuse.ch/) — опциональная внешняя интеграция. Проект продолжает
работать в автономном `mock` mode по умолчанию. Для URLhaus необходимо самостоятельно
получить `Auth-Key` через официальный [Authentication Portal](https://auth.abuse.ch/), затем
задать локально:

```env
LINK_GUARDIAN_REPUTATION_PROVIDER=urlhaus
LINK_GUARDIAN_URLHAUS_AUTH_KEY=replace-me
LINK_GUARDIAN_URLHAUS_API_URL=https://urlhaus-api.abuse.ch/v1/url/
LINK_GUARDIAN_URLHAUS_TIMEOUT_SECONDS=3.0
```

Ключ хранится как `SecretStr`, передаётся только в HTTP-заголовке `Auth-Key` и не должен
попадать в Git. URL отправляется как form field официальному endpoint. Клиент не использует
системные proxy, cookies, `Authorization`, автоматические redirects или retries; response
читается с жёстким лимитом размера. Один HTTPX client переиспользуется в течение lifespan
приложения и закрывается при shutdown.

URLhaus ориентирован на известные URL, связанные с распространением malware payload.
`no_results` означает только отсутствие URL в доступных результатах URLhaus — это не
доказательство безопасности. URLhaus не является универсальным phishing detector.

Link Guardian выполняет только lookup конкретного URL: он не отправляет URL как submission,
не скачивает malware samples или payloads и не использует feeds, dumps либо download
endpoints. При включённом URLhaus нормализованный URL, включая query values, передаётся
стороннему сервису. Это может раскрывать токены, email, reset codes и другие чувствительные
данные, поэтому режим следует включать только после оценки privacy-последствий.

Использование Community API регулируется условиями URLhaus и
[fair use principles](https://urlhaus.abuse.ch/api/); для коммерческого использования могут
действовать отдельные условия.

### Trust policy

URLhaus намеренно не входит в trusted providers по умолчанию. Совпадение от доступного, но
untrusted provider добавляет обычный reputation contribution, а не verdict
`known_malicious`. Явно доверять URLhaus можно отдельной настройкой:

```env
LINK_GUARDIAN_SCORING_TRUSTED_REPUTATION_PROVIDERS=["urlhaus"]
```

После этого `available + flagged` URLhaus считается подтверждённым provider signal и может
дать `known_malicious`. Это осознанное изменение локальной scoring policy; оно не превращает
результат в гарантию и не расширяет URLhaus за пределы malware-distribution данных.

Чтобы полностью отключить внешнюю и mock reputation-проверку:

```env
LINK_GUARDIAN_REPUTATION_PROVIDER=disabled
```

## REST API

| Метод | Endpoint | Назначение |
|---|---|---|
| `GET` | `/health` | Текущий health contract |
| `GET` | `/api/v1/health` | Обратная совместимость health endpoint |
| `POST` | `/api/v1/analyses` | Выполнить анализ HTTP(S) URL |
| `GET` | `/api/v1/analyses` | Получить последние результаты |
| `GET` | `/api/v1/analyses/{analysis_id}` | Получить анализ по идентификатору |

Пример локального запроса:

```bash
curl -X POST http://127.0.0.1:8000/api/v1/analyses \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com/"}'
```

Ответ содержит нормализованный URL, итоговый `risk_score`, `verdict`, объяснимые
`reasons`, redirect chain, время проверки и предупреждение об ограничениях оценки.

## Структура репозитория

```text
.
├── migrations/                  # Alembic environment и revisions
├── src/link_guardian/
│   ├── analyzers/               # lexical analysis
│   ├── api/                     # FastAPI routes и dependencies
│   ├── domain/                  # Finding, Reason, AnalysisResult
│   ├── network/                 # DNS guard и pinned HTTP transport
│   ├── repositories/            # repository contracts и SQLAlchemy
│   ├── reputation/              # provider Protocol и mock provider
│   ├── services/                # orchestration layer
│   ├── static/                  # локальный web-интерфейс
│   ├── scoring.py               # конфигурируемый ScoringEngine
│   └── url_normalization.py     # единый NormalizedUrl flow
├── tests/                       # unit и integration tests без внешней сети
├── .env.example
├── alembic.ini
└── pyproject.toml
```

## Проверки качества

Все сетевые тесты используют mocks или изолированные локальные компоненты и не требуют
доступа к внешнему интернету.

```bash
pytest
ruff check .
ruff format --check src tests
mypy --strict src
alembic current
alembic heads
```

Тестовый набор покрывает нормализацию, IDNA, lexical findings, scoring boundaries,
SQLite repository, Alembic revisions, DNS policy, redirect errors, DNS rebinding,
фактический pinned TCP destination, Host, TLS SNI и certificate verification.

## Границы безопасности

- Анализируются только HTTP(S) URL.
- JavaScript не выполняется; браузер и Playwright не используются.
- Файлы не скачиваются и не запускаются.
- Response body не читается.
- Проверка TLS-сертификата не отключается.
- Разрешены только порты `80`, `8080`, `443` и `8443` согласно схеме.
- Репозиторий не содержит реальных вредоносных URL.
- Mock reputation result не является данными внешнего threat-intelligence сервиса.
- URLhaus lookup передаёт нормализованный URL стороннему сервису только в явно выбранном
  `urlhaus` mode.

## Ограничения текущей версии

- URLhaus является единственным реальным provider и доступен только при явной конфигурации
  с пользовательским Auth-Key; доступность и лимиты API находятся вне контроля проекта.
- URLhaus специализируется на malware-distribution URLs и не покрывает все виды угроз,
  включая phishing в общем случае.
- Лексические признаки являются эвристиками и могут давать ложные срабатывания или не
  обнаруживать риск.
- Сетевая проверка анализирует заголовки и redirect metadata, а не содержимое страницы.
- При нескольких разрешённых публичных IP используется первый адрес после
  детерминированной сортировки; fallback на следующий IP не выполняется.
- Проект предназначен для локального запуска и не содержит Docker или CI-конфигурации.
- `low_risk` нельзя интерпретировать как разрешение доверять ссылке или открывать её.

## Лицензия

Проект распространяется по лицензии [MIT](LICENSE).

---

## English summary

Link Guardian is a local, explainable HTTP(S) URL risk analyzer built with Python,
FastAPI, SQLAlchemy and HTTPX. It combines canonical URL normalization, deterministic
lexical findings, an SSRF-hardened IP-pinned HTTP client, a configurable scoring engine,
mock/disabled reputation modes, an optional URLhaus adapter and SQLite analysis history.

It is not antivirus software and does not guarantee that a URL is safe. A `low_risk`
verdict only means that the checks performed by this version did not identify strong
risk signals.
