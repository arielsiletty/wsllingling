"""Per-day lane bookkeeping shared by the proxy, watcher, and rotate CLI.

Format is deliberately close to lingling's route-state.json:
  {"reset": "YYYY-MM-DD", "spent": [...], "served": {...}, "last": lane}
plus a few fields needed by this implementation.
"""

from __future__ import annotations

import fcntl
import json
import os
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

_MEM_LOCK = threading.RLock()


def today() -> str:
    return datetime.now(UTC).date().isoformat()


def blank() -> dict:
    return {
        "reset": today(),
        "spent": [],
        "served": {},
        "last": None,
        "active": None,
        "active_since": None,
    }


def _read(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return blank()
    if not isinstance(data, dict):
        return blank()
    if data.get("reset") != today():
        return blank()
    if not isinstance(data.get("spent"), list):
        data["spent"] = []
    if not isinstance(data.get("served"), dict):
        data["served"] = {}
    data.setdefault("last", None)
    data.setdefault("active", None)
    data.setdefault("active_since", None)
    return data


def _write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp." + str(os.getpid()))
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def load(path: Path) -> dict:
    with _MEM_LOCK:
        return _read(Path(path))


@contextmanager
def locked(path: Path):
    """Cross-process read-modify-write lock around the state file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_name(path.name + ".lock")
    with _MEM_LOCK, open(lock_path, "a+", encoding="utf-8") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            data = _read(path)
            yield data
            _write(path, data)
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def count(path: Path, lane: str) -> int:
    with locked(path) as data:
        served = data["served"]
        served[lane] = int(served.get(lane, 0)) + 1
        return served[lane]


def spend(path: Path, lane: str) -> None:
    with locked(path) as data:
        if lane not in data["spent"]:
            data["spent"].append(lane)


def remember(path: Path, lane: str) -> None:
    with locked(path) as data:
        data["last"] = lane


def now_ms() -> int:
    return int(time.time() * 1000)
