"""Watch OpenCode's SQLite message table, log per-request lane, and rotate.

This mirrors lingling's watcher: a row in session_message (assistant) is a
model request. Successful completions increment the served counter; at the
soft cap (half the daily allowance, default 100) the lane is rotated before
the provider limit is reached. A limit/429 error retires the lane immediately.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path

from . import state
from .events import EventLog, clock_of_ms
from .lanes import LaneManager
from .proxy import Proxy

LIMIT_MARKERS = (
    "free usage limit",
    "free-limit",
    "freeusagelimiterror",
    "429",
    "too many requests",
    "rate limit",
)


def _json_object(raw) -> dict:
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _error_texts(error) -> list[str]:
    if isinstance(error, str):
        return [error]
    if not isinstance(error, dict):
        return []
    texts = []
    for slot in (error, error.get("data") if isinstance(error.get("data"), dict) else {}):
        for key in ("message", "type", "code"):
            value = slot.get(key)
            if isinstance(value, str) and value:
                texts.append(value)
            elif isinstance(value, (int, float)):
                texts.append(str(value))
    return texts


def is_limit_error(error) -> bool:
    if not error:
        return False
    if isinstance(error, dict) and error.get("type") == "provider.free-limit":
        return True
    text = "\n".join(_error_texts(error)).lower()
    return any(m in text for m in LIMIT_MARKERS)


def find_limit(data: dict | None) -> tuple[object | None, str]:
    if not isinstance(data, dict):
        return None, ""
    candidates = []
    if data.get("error"):
        candidates.append(data["error"])
    retry = data.get("retry")
    if isinstance(retry, dict) and retry.get("error"):
        candidates.append(retry["error"])
    for error in candidates:
        if not is_limit_error(error):
            continue
        if isinstance(error, dict):
            return error, str(error.get("message") or error.get("type") or "")
        return error, str(error)
    return None, ""


class Watcher:
    def __init__(
        self,
        db_path: Path,
        manager: LaneManager,
        proxy: Proxy,
        log: EventLog,
        soft_cap: int = 100,
        day_cap: int = 200,
        poll: float = 0.5,
        initial_lane: str | None = None,
        switch_path: Path | None = None,
        switch_debounce: float | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.manager = manager
        self.proxy = proxy
        self.log = log
        self.soft_cap = soft_cap
        self.day_cap = day_cap
        self.poll_interval = poll
        self.active = initial_lane or proxy.lane
        if switch_path is None:
            switch_path = Path(manager.state_path).with_name("switch.jsonl")
        self.switch_path = Path(switch_path)
        if switch_debounce is None:
            try:
                retry_ms = float(os.environ.get("LINGLING_RETRY_DELAY_MS") or 1500)
            except ValueError:
                retry_ms = 1500.0
            switch_debounce = max(0.05, min(0.75, retry_ms / 2000.0))
        self.switch_debounce = max(0.0, float(switch_debounce))
        self.switch_inode: tuple[int, int] | None = None
        self.switch_offset = 0
        self.switch_partial = b""
        self.last_switch_rotate = -1e9
        # Circuit breaker: jangan merotasi/menghabiskan lane beruntun karena
        # 429 global atau 429 yang dipicu isi request. Reset setelah request
        # sukses (done non-error) atau rotasi manual.
        try:
            max_limits = int(os.environ.get("LINGLING_MAX_LIMIT_ROTATIONS") or 1)
        except ValueError:
            max_limits = 1
        self.max_limit_rotations = max(0, max_limits)
        self.consecutive_limit_rotations = 0
        self._init_switch_cursor()
        self.served: dict[str, int] = dict(
            state.load(manager.state_path).get("served") or {}
        )
        self.history: list[tuple[int, str]] = [(state.now_ms(), self.active)]
        self.assigned: dict[str, str] = {}
        self.done: set[str] = set()
        self.hits: set[str] = set()
        self.since = 0
        self.updated = 0
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None

    # --- plugin switch file ----------------------------------------------
    def _init_switch_cursor(self) -> None:
        """Abaikan isi lama saat watcher mulai; hanya sinyal baru diproses."""
        try:
            info = self.switch_path.stat()
        except OSError:
            self.switch_inode = None
            self.switch_offset = 0
            self.switch_partial = b""
            return
        self.switch_inode = (info.st_dev, info.st_ino)
        self.switch_offset = info.st_size
        self.switch_partial = b""

    def _limit_rotate(self, lane: str, message: str, source: str) -> bool:
        """Catat limit lalu rotasi terbatas; hanya spend lane yang terbukti."""
        now = time.monotonic()
        # Banyak sesi/agen bisa terkena limit di lane yang sama hampir
        # bersamaan; satu rotasi sudah cukup. Sinyal dari retry setelah lane
        # baru datang lagi setelah jeda retry, jadi tidak ikut terbuang.
        if now - self.last_switch_rotate < self.switch_debounce:
            return False
        self.last_switch_rotate = now
        self.log.emit("limit", lane=lane, note=message, source=source)
        proven = int(self.served.get(lane, 0)) > 0
        if lane != self.active:
            if proven:
                self.manager.mark_spent(lane)
            return False
        if self.consecutive_limit_rotations >= self.max_limit_rotations:
            self.log.emit(
                "wall",
                lane=lane,
                note=(
                    "limit berulang tanpa request sukses; rotasi otomatis "
                    "dihentikan agar lane tidak habis"
                ),
            )
            return False
        new_lane = self._rotate(lane, "limit", spend_old=proven)
        self.consecutive_limit_rotations += 1
        return new_lane != lane

    def _handle_switch(self, record: dict) -> None:
        message = str(
            record.get("message")
            or record.get("note")
            or record.get("type")
            or "Free usage limit"
        )
        self._limit_rotate(self.active, message, "plugin")

    def _drain_switch(self) -> None:
        try:
            info = self.switch_path.stat()
        except FileNotFoundError:
            self.switch_inode = None
            self.switch_offset = 0
            self.switch_partial = b""
            return
        except OSError:
            return
        ident = (info.st_dev, info.st_ino)
        if self.switch_inode != ident or info.st_size < self.switch_offset:
            self.switch_inode = ident
            self.switch_offset = 0
            self.switch_partial = b""
        if info.st_size == self.switch_offset:
            return
        try:
            with open(self.switch_path, "rb") as handle:
                handle.seek(self.switch_offset)
                chunk = handle.read()
        except OSError:
            return
        if not chunk:
            return
        self.switch_offset += len(chunk)
        parts = (self.switch_partial + chunk).split(b"\n")
        self.switch_partial = parts.pop()
        for line in parts:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line.decode("utf-8", "replace"))
            except ValueError:
                continue
            if isinstance(record, dict):
                self._handle_switch(record)

    # --- rotation ---------------------------------------------------------
    def _set_active(self, lane: str) -> None:
        if lane == self.active:
            return
        self.active = lane
        self.history.append((state.now_ms(), lane))
        self.proxy.switch(lane)

    def _rotate(self, old: str, reason: str, spend_old: bool) -> str:
        try:
            lane = self.manager.rotate(
                old=old, reason=reason, spend_old=spend_old
            )
        except RuntimeError as exc:
            self.log.emit("wall", lane=old, note=str(exc))
            return old
        self._set_active(lane)
        return lane

    def _sync_active(self) -> None:
        """Notice manual rotations from lingling-rotate or UTC day rollover."""
        current = self.manager.current()
        if current is None:
            # State reset (UTC rollover) or first run: pick and add a lane.
            lane = self.manager.ensure_active(force_add=True)
            if lane != self.active:
                self.log.emit(
                    "switch", lane=lane, note=self.active, reason="reset"
                )
                self._set_active(lane)
            return
        if current != self.active:
            self.consecutive_limit_rotations = 0
            self._set_active(current)

    # --- database cursor --------------------------------------------------
    def _open(self):
        try:
            return sqlite3.connect(
                f"file:{self.db_path}?mode=ro",
                uri=True,
                timeout=1.0,
            )
        except sqlite3.Error:
            return None

    def _latest(self) -> tuple[int, int]:
        con = self._open()
        if con is None:
            return 0, 0
        try:
            row = con.execute(
                "select max(rowid), max(time_updated) from session_message"
            ).fetchone()
            return int(row[0] or 0), int(row[1] or 0)
        except sqlite3.Error:
            return 0, 0
        finally:
            con.close()

    def _rows(self):
        con = self._open()
        if con is None:
            return []
        try:
            return con.execute(
                "select rowid, id, session_id, time_created, time_updated, data "
                "from session_message where type = 'assistant' "
                "and (rowid > ? or time_updated > ?) order by rowid",
                (self.since, self.updated),
            ).fetchall()
        except sqlite3.Error:
            return []
        finally:
            con.close()

    # --- event processing -------------------------------------------------
    def _lane_at(self, start_ms: int) -> str:
        lane = self.history[0][1]
        for at, name in self.history:
            if at > start_ms:
                break
            lane = name
        return lane

    def _show(self, row) -> None:
        rowid, mid, _session, created, _updated, raw = row
        data = _json_object(raw)
        times = data.get("time") if isinstance(data.get("time"), dict) else {}
        model = data.get("model") if isinstance(data.get("model"), dict) else {}
        start = int(times.get("created") or created or 0)
        mid = str(mid or "")

        if mid not in self.assigned:
            lane = self._lane_at(start)
            self.assigned[mid] = lane
            self.log.emit(
                "request",
                lane=lane,
                clock=clock_of_ms(start),
                model=model.get("id") or "",
                provider=model.get("providerID") or "",
            )
        lane = self.assigned[mid]

        error, message = find_limit(data)
        if error is not None:
            if mid not in self.hits:
                self.hits.add(mid)
                self._limit_rotate(lane, message, "db")

        completed = times.get("completed")
        if completed and mid not in self.done:
            self.done.add(mid)
            completed = int(completed)
            self.log.emit(
                "done",
                lane=lane,
                clock=clock_of_ms(completed),
                ms=max(0, completed - start),
                model=model.get("id") or "",
            )
            if data.get("finish") != "error":
                count = self.manager.serve_done(lane)
                self.served[lane] = count
                self.consecutive_limit_rotations = 0
                self._after_done(lane)

    def _after_done(self, lane: str) -> None:
        served = int(self.served.get(lane, 0))
        if served >= self.day_cap:
            self.manager.mark_spent(lane)
            if lane == self.active:
                self._rotate(lane, "day-cap", spend_old=True)
            return
        if served >= self.soft_cap and lane == self.active:
            self._rotate(lane, "soft-cap", spend_old=False)

    def poll(self) -> None:
        self._sync_active()
        self._drain_switch()
        rows = self._rows()
        if rows:
            for row in rows:
                self._show(row)
            self.since = max(self.since, max(int(r[0]) for r in rows))
            self.updated = max(
                self.updated,
                max(int(r[4] or 0) for r in rows),
            )

    # --- lifecycle --------------------------------------------------------
    def start(self) -> None:
        self._sync_active()
        served = int(self.served.get(self.active, 0))
        if served >= self.day_cap:
            self.manager.mark_spent(self.active)
            self._rotate(self.active, "day-cap-resume", spend_old=True)
        elif served >= self.soft_cap:
            self._rotate(self.active, "soft-cap-resume", spend_old=False)
        self.since, self.updated = self._latest()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=2.0)
        try:
            self.poll()
        except Exception:
            pass

    def _loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.poll()
            except Exception as exc:  # keep the proxy alive on transient DB errors
                try:
                    self.log.emit("fail", lane=self.active, host="watcher", port=0, note=str(exc))
                except Exception:
                    pass
            self.stop_event.wait(self.poll_interval)
