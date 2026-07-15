"""Safe structured logging configuration for application-owned events."""

import json
import logging
from datetime import UTC, datetime
from typing import Literal

from link_guardian.observability.context import get_request_id

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
LogFormat = Literal["json", "console"]

_SAFE_EVENT_FIELDS = (
    "method",
    "path",
    "status_code",
    "duration_ms",
    "analysis_id",
    "verdict",
    "risk_score",
    "reputation_provider",
    "error_type",
    "provider",
    "outcome",
)


class JsonFormatter(logging.Formatter):
    """Serialize an allowlisted application log record as one JSON object."""

    def format(self, record: logging.LogRecord) -> str:
        """Return a stable JSON representation without arbitrary record extras."""

        request_id = getattr(record, "request_id", None) or get_request_id()
        payload: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "event": getattr(record, "event", "log"),
            "request_id": request_id,
        }
        for field in _SAFE_EVENT_FIELDS:
            if hasattr(record, field):
                payload[field] = getattr(record, field)
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


class ConsoleFormatter(logging.Formatter):
    """Add request context to the human-readable application format."""

    def format(self, record: logging.LogRecord) -> str:
        """Populate bounded context fields before standard formatting."""

        if not hasattr(record, "event"):
            record.event = "log"
        if not hasattr(record, "request_id"):
            record.request_id = get_request_id()
        return super().format(record)


def configure_logging(level: LogLevel, log_format: LogFormat) -> None:
    """Configure one non-duplicating handler for Link Guardian loggers."""

    handler = logging.StreamHandler()
    if log_format == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(
            ConsoleFormatter(
                "%(asctime)s %(levelname)s %(name)s "
                "event=%(event)s request_id=%(request_id)s %(message)s"
            )
        )

    application_logger = logging.getLogger("link_guardian")
    for existing_handler in application_logger.handlers:
        existing_handler.close()
    application_logger.handlers.clear()
    application_logger.addHandler(handler)
    application_logger.setLevel(level)
    application_logger.disabled = False
    application_logger.propagate = False
    for name, candidate in logging.root.manager.loggerDict.items():
        if name.startswith("link_guardian.") and isinstance(candidate, logging.Logger):
            candidate.disabled = False

    # Link Guardian emits its own bounded access event with request context.
    logging.getLogger("uvicorn.access").disabled = True
