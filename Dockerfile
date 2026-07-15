FROM python:3.12-slim AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

COPY pyproject.toml README.md ./
COPY src ./src

RUN python -m pip wheel --wheel-dir /wheels .


FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ALEMBIC_CONFIG=/app/alembic.ini

RUN groupadd --gid 10001 linkguardian \
    && useradd --uid 10001 --gid linkguardian --create-home --shell /usr/sbin/nologin linkguardian

WORKDIR /app

COPY --from=builder /wheels /wheels
RUN python -m pip install --no-cache-dir /wheels/*.whl \
    && rm -rf /wheels

COPY alembic.ini ./
COPY migrations ./migrations
COPY --chmod=0555 docker/entrypoint.sh /usr/local/bin/link-guardian-entrypoint

USER 10001:10001

EXPOSE 8000

ENTRYPOINT ["/usr/local/bin/link-guardian-entrypoint"]
