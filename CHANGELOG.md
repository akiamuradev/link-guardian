# Changelog

All notable changes to Link Guardian are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.0] - 2026-07-15

### Added

- FastAPI REST API, OpenAPI documentation, health endpoints, and a local web interface.
- Canonical HTTP(S) URL normalization and deterministic lexical analysis.
- Configurable explainable risk scoring with bounded verdict thresholds.
- SSRF-aware network inspection with DNS validation, pinned connections, and redirect
  revalidation.
- Mock, disabled, and optional URLhaus reputation provider modes.
- Async analysis persistence with SQLAlchemy for SQLite and PostgreSQL.
- Alembic migrations and read-only application startup schema validation.
- Non-root Docker image and Docker Compose startup with PostgreSQL.
- GitHub Actions jobs for quality, SQLite, PostgreSQL, and Docker checks.
- JSON/console structured logs, request IDs, and Prometheus metrics.
- Automated unit, API, network safety, repository, provider, and integration tests.

### Security

- Restricted input to normalized HTTP(S) URLs with credentials and malformed targets
  rejected before network access.
- Blocked private, loopback, link-local, multicast, reserved, unspecified, and unsafe
  IPv4-mapped IPv6 destinations.
- Revalidated DNS, IP classification, connection pinning, Host, and TLS SNI for every
  redirect target.
- Loaded secrets through environment configuration and excluded sensitive values, full
  analyzed URLs, query strings, and response bodies from application logs.
- Ran the application container as non-root UID/GID `10001`.
