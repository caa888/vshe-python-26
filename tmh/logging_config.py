from __future__ import annotations

import logging
import sys
from datetime import UTC, datetime
from pathlib import Path

from tmh.adapters.http import SecretRedactor


class UTCFormatter(logging.Formatter):
    converter = staticmethod(lambda ts: datetime.fromtimestamp(ts, tz=UTC).timetuple())

    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:
        return (
            datetime.fromtimestamp(record.created, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.")
            + f"{int(record.msecs):03d}Z"
        )


def configure_logging(level_name: str, redactor: SecretRedactor) -> logging.Logger:
    level = getattr(logging, level_name.upper(), logging.INFO)
    logger = logging.getLogger()
    logger.setLevel(level)
    for handler in list(logger.handlers):
        if isinstance(handler, logging.StreamHandler):
            logger.removeHandler(handler)
    formatter = UTCFormatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    console = logging.StreamHandler(sys.stderr)
    console.setFormatter(formatter)
    console.addFilter(redactor)
    logger.addHandler(console)
    return logger


def attach_file_log(logger: logging.Logger, path: Path, redactor: SecretRedactor) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(path, encoding="utf-8")
    handler.setFormatter(UTCFormatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    handler.addFilter(redactor)
    logger.addHandler(handler)
