# Link Guardian — roadmap

Актуализировано: 2026-07-15.

## Текущее состояние

| Компонент | Статус | Примечание |
|---|---|---|
| FastAPI application factory и lifespan | **реализовано** | Явная композиция зависимостей, read-only startup, корректное освобождение DB engine и provider client. |
| `/`, `/health`, `/api/v1/health`, `/docs` | **реализовано** | Оба health endpoint используют единый контракт. |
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
| Docker и CI | **вне текущего этапа** | Не добавлялись. |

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

## Следующий логичный этап

Отдельно согласовать эксплуатационную политику внешнего provider: наблюдаемость без утечки URL,
rate-limit handling и controlled retry/backoff. В текущем этапе это не реализовано.
