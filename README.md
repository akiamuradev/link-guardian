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
  <a href="https://github.com/akiamuradev/link-guardian/actions/workflows/ci.yml"><img src="https://github.com/akiamuradev/link-guardian/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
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
- Сохраняет результаты в SQLite или PostgreSQL через SQLAlchemy и Alembic.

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
7. сохраняет результат и redirect chain в настроенную SQL-базу.

По умолчанию используется полностью локальный mock provider. Опциональный адаптер URLhaus
проверяет конкретный уже нормализованный URL через официальный API и не загружает payloads.
Режим `disabled` позволяет явно отключить reputation lookup без скрытого перехода на mock.

## Что демонстрирует проект

- Python 3.12+, FastAPI и Pydantic v2.
- Конфигурацию через `pydantic-settings` и `.env`.
- SQLAlchemy 2, асинхронные сессии, SQLite/PostgreSQL и repository pattern.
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
| Data | SQLite/PostgreSQL, SQLAlchemy 2, aiosqlite, asyncpg, Alembic |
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

## Database

Link Guardian использует единый асинхронный SQLAlchemy repository для SQLite и PostgreSQL.
Конкретная СУБД выбирается только через `DATABASE_URL`; сервисный слой и публичный API от неё
не зависят.

SQLite остаётся простым локальным вариантом и используется обычным test suite:

```env
DATABASE_URL=sqlite+aiosqlite:///./link_guardian.db
```

Для production рекомендуется PostgreSQL с асинхронным драйвером `asyncpg`:

```env
DATABASE_URL=postgresql+asyncpg://link_guardian:change-me@localhost:5432/link_guardian
```

Пароль нужно задавать только через environment или локальный `.env`; его нельзя коммитить.
Production и test databases должны быть разными. HTTP-приложение не создаёт схему и не
запускает migrations автоматически — для обеих СУБД используется Alembic:

```bash
alembic upgrade head
alembic current
alembic heads
```

Обычные быстрые тесты используют временные SQLite-файлы:

```bash
pytest
```

PostgreSQL integration tests являются opt-in. Укажите URL только отдельной тестовой базы и
запустите marker:

```bash
LINK_GUARDIAN_TEST_POSTGRES_DATABASE_URL=postgresql+asyncpg://user:password@localhost:5432/link_guardian_test pytest -m postgres
```

Если переменная отсутствует, PostgreSQL-тесты корректно пропускаются и не пытаются брать
production `DATABASE_URL`. Они применяют migrations и очищают только строки таблицы
`analyses` в явно указанной тестовой базе; саму базу и таблицы не удаляют.

Контейнерный локальный запуск PostgreSQL и приложения описан ниже.

## Docker Compose

Для контейнерного запуска нужны Docker Engine или Docker Desktop с поддержкой Compose v2.
Скопируйте шаблон конфигурации и замените локальный PostgreSQL password:

```bash
cp .env.example .env
```

PowerShell:

```powershell
Copy-Item .env.example .env
```

Для Compose в `.env` должны быть настроены `POSTGRES_DB`, `POSTGRES_USER`,
`POSTGRES_PASSWORD` и внутренний URL с hostname `db`:

```env
DATABASE_URL=postgresql+asyncpg://link_guardian:change-me@db:5432/link_guardian
```

Не используйте `change-me` вне одноразовой локальной проверки. `.env` исключён из Git.
Настройки URLhaus также читаются из этого файла: default `mock` не требует ключа, а для
`urlhaus` нужен собственный `LINK_GUARDIAN_URLHAUS_AUTH_KEY`.

Запуск и проверка состояния:

```bash
docker compose up --build
docker compose ps
```

Основной `compose.yaml` содержит два сервиса:

- `db` — официальный PostgreSQL image, healthcheck через `pg_isready` и named volume
  `postgres_data`; порт PostgreSQL на host не публикуется;
- `app` — non-root FastAPI image; ожидает healthy PostgreSQL, применяет
  `alembic upgrade head`, затем запускает Uvicorn на `0.0.0.0:8000` без reload.

App healthcheck использует Python standard library и `GET /health`. Наружу публикуется только
`http://127.0.0.1:8000` через mapping `8000:8000`.

Просмотр логов и остановка:

```bash
docker compose logs -f app
docker compose down
```

Обычный `docker compose down` сохраняет named volume и данные PostgreSQL. Команда ниже
удаляет volume и все локальные PostgreSQL-данные — используйте её только осознанно:

```bash
docker compose down -v
```

SQLite остаётся default для запуска вне Compose и для быстрого test suite. PostgreSQL
integration tests требуют отдельной тестовой базы; рабочую Compose database нельзя
использовать для очистительных тестов.

Entrypoint с migrations подходит для одного app container. При горизонтальном
масштабировании нельзя запускать migrations конкурентно из каждой replica: в production их
следует вынести в отдельную release job. Production credentials нужно хранить в secret
manager или платформенном хранилище секретов, а не в `.env` или image layers.

## Observability

Приложение использует стандартный Python `logging`. Формат и уровень задаются через:

```dotenv
LINK_GUARDIAN_LOG_LEVEL=INFO
LINK_GUARDIAN_LOG_FORMAT=json
```

Формат `json` предназначен для машинной обработки, а `console` — для локальной разработки.
JSON-события содержат timestamp, level, logger, event и текущий `request_id`. Middleware
принимает корректный `X-Request-ID` длиной до 128 символов или генерирует UUID и возвращает
его в response:

```bash
curl -H "X-Request-ID: demo-request-123" \
  http://127.0.0.1:8000/health
```

Endpoint `GET /metrics` отдаёт Prometheus text exposition format на основном порту:

```bash
curl http://127.0.0.1:8000/metrics
```

Экспортируются только шесть application metrics:

- `link_guardian_http_requests_total`;
- `link_guardian_http_request_duration_seconds`;
- `link_guardian_analyses_total`;
- `link_guardian_analysis_duration_seconds`;
- `link_guardian_reputation_requests_total`;
- `link_guardian_reputation_request_duration_seconds`.

Metric labels ограничены HTTP method, route template, status class, verdict, provider и
bounded outcome. Request ID, analysis ID, hostname и URL в labels не попадают. Логи также
не содержат полный анализируемый URL, query string, request/response body, credentials,
`DATABASE_URL` или URLhaus Auth-Key. В production доступ к `/metrics` следует ограничить
внутренней сетью или reverse proxy.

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

## Continuous Integration

Workflow `CI` запускается при push и pull request в `main`, а также вручную через
`workflow_dispatch`. Изменения только Markdown-документации и каталога `docs/` не запускают
CI. Для каждой ветки новый запуск отменяет предыдущий незавершённый запуск этой же ветки.

CI разделён на независимые проверки:

- `Quality` — Ruff lint, проверка форматирования и `mypy --strict` на Python 3.12;
- `SQLite tests` — полный pytest с изолированными SQLite fixtures и mock reputation provider;
- `PostgreSQL integration` — PostgreSQL 17 service container, `alembic upgrade head`, проверка
  revision и тесты с маркером `postgres`;
- `Docker smoke test` — сборка image, проверка non-root UID, запуск Compose, `/health`, OpenAPI
  и Alembic внутри app container.

URLhaus в CI не вызывается: jobs явно используют mock provider и не требуют Auth-Key.
Workflow имеет только разрешение `contents: read`, не публикует Docker image и не содержит
production credentials. Compose использует одноразовые тестовые значения и удаляет свои
контейнеры и volume после проверки.

Основные проверки можно повторить локально:

```bash
pytest
ruff check .
ruff format --check src tests
mypy --strict src
docker build -t link-guardian:local .
docker compose config --quiet
```

Для Compose требуется настроенный локальный `.env`, описанный в разделе Docker Compose.
PostgreSQL integration tests требуют отдельной тестовой базы и переменной
`LINK_GUARDIAN_TEST_POSTGRES_DATABASE_URL`.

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
- Compose предназначен для локальной разработки, а не является готовой production platform.
- Результат GitHub Actions зависит от доступности GitHub-hosted runners, container registry
  и загрузки Python/Docker dependencies.
- `low_risk` нельзя интерпретировать как разрешение доверять ссылке или открывать её.

## Лицензия

Проект распространяется по лицензии [MIT](LICENSE).

---

## English summary

Link Guardian is a local, explainable HTTP(S) URL risk analyzer built with Python,
FastAPI, SQLAlchemy and HTTPX. It combines canonical URL normalization, deterministic
lexical findings, an SSRF-hardened IP-pinned HTTP client, a configurable scoring engine,
mock/disabled reputation modes, an optional URLhaus adapter and SQLite/PostgreSQL history.

It is not antivirus software and does not guarantee that a URL is safe. A `low_risk`
verdict only means that the checks performed by this version did not identify strong
risk signals.
