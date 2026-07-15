# Link Guardian — roadmap

Актуализировано: 2026-07-15.

## Текущее состояние

| Компонент | Статус | Примечание |
|---|---|---|
| FastAPI application factory и lifespan | **реализовано** | Явная композиция зависимостей, read-only startup, корректное освобождение DB engine и provider client. |
| `/`, `/health`, `/api/v1/health`, `/docs`, `/metrics` | **реализовано** | Оба health endpoint используют единый контракт; metrics не зависят от БД или внешнего provider. |
| URL normalization и lexical analysis | **реализовано** | Единый `NormalizedUrl`, IDNA, IPv4/IPv6, стабильный hash и детерминированные `Finding`. |
| Safe HTTP transport | **реализовано** | SSRF policy, DNS pinning, Host/SNI preservation, TLS verification и redirect revalidation. |
| Scoring | **реализовано** | Отдельный конфигурируемый `ScoringEngine`; provider сам не выбирает score или verdict. |
| `ReputationProvider` Protocol | **реализовано** | Сервис сохраняет `Sequence[ReputationProvider]`; composition root пока выбирает один режим. |
| Mock provider | **реализовано** | Полностью автономный default mode без API-ключей. |
| Disabled provider | **реализовано** | Нейтральный `status=disabled`, HTTP-запрос не выполняется. |
| URLhaus provider | **реализовано** | Только lookup нормализованного URL через официальный POST endpoint; bounded response, typed unavailable semantics и privacy-safe logging. |
| SQLite, SQLAlchemy repository и Alembic | **реализовано** | Alembic остаётся единственным механизмом DDL; URLhaus не изменяет схему хранения. |
| REST API и минимальный web UI | **реализовано** | Публичный `AnalysisResult` contract не изменён. |
| Pytest, Ruff и mypy strict | **реализовано** | URLhaus тестируется только через mock transport без внешнего интернета. |
| Docker и CI | **реализовано** | Non-root Docker image, Compose с PostgreSQL и GitHub Actions jobs для quality, SQLite, PostgreSQL и Docker. |
| Basic observability | **реализовано** | JSON/console logs, `X-Request-ID` и шесть low-cardinality Prometheus metrics. |

## Ограничения URLhaus integration

- URLhaus — optional provider; default остаётся `mock`.
- Для `urlhaus` обязателен пользовательский `Auth-Key`.
- Нормализованный URL передаётся стороннему сервису, что требует отдельной оценки privacy.
- `no_results` не доказывает безопасность URL и не уменьшает score.
- URLhaus не является универсальным phishing detector.
- Payloads, samples, submissions, feeds, dumps и download endpoints не используются.
- Retry/backoff, circuit breaker и multi-provider aggregation намеренно не реализованы.
- URLhaus не считается trusted provider по умолчанию; пользователь может изменить trust policy
  только явно через environment.

## Release gate

Функциональный scope v1.0.0 завершён. Перед merge и tag требуется зелёный GitHub Actions run,
включая PostgreSQL integration и Docker smoke jobs. Дальнейшая работа ограничивается
исправлениями, документацией и небольшими улучшениями в пределах текущей архитектуры.
