"""Thread- and process-safe JSONL event log, same shape as lingling route.log."""

from __future__ import annotations

import fcntl
import json
import threading
import time
from pathlib import Path

LOCK = threading.Lock()
CLOCK_FORMAT = "%H:%M:%S"


class EventLog:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)

    def emit(self, kind: str, **fields) -> None:
        item = {
            "clock": time.strftime(CLOCK_FORMAT),
            "kind": kind,
        }
        item.update(fields)
        line = json.dumps(item, separators=(",", ":")) + "\n"
        with LOCK, open(self.path, "a", encoding="utf-8") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                handle.write(line)
                handle.flush()
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def clock_of_ms(value: int) -> str:
    try:
        return time.strftime(CLOCK_FORMAT, time.localtime(value / 1000.0))
    except (OSError, OverflowError, ValueError):
        return ""
