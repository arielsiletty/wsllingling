"""Lane selection, address assignment on wg0, and state transitions."""

from __future__ import annotations

import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable

from . import state
from .events import EventLog
from .pool import Pool

AddFn = Callable[[str], None]


def _default_add(helper: str) -> AddFn:
    def add(lane: str) -> None:
        cmd = [helper, "add", lane]
        if os.geteuid() != 0:
            cmd = ["sudo", "-n", *cmd]
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=20, check=False
            )
        except FileNotFoundError as exc:
            raise RuntimeError(
                f"helper tidak ditemukan: {helper}; jalankan bin/setup-wsl.sh dulu"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("timeout saat menambah lane ke wg0") from exc
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            # Jangan menyuruh `setup-wsl.sh` untuk semua kegagalan: bisa jadi
            # tunnel sedang down atau ip addr add gagal, bukan setup belum ada.
            hint = ""
            lowered = detail.lower()
            if "interface" in lowered and "belum aktif" in lowered:
                hint = "; nyalakan tunnel dulu: sudo wg-quick up wg0"
            raise RuntimeError(
                "gagal menambah lane "
                + lane
                + " ke wg0: "
                + (detail or f"helper exit {proc.returncode}")
                + hint
            )
    return add


class LaneManager:
    """Shared lane pool + per-day state; safe across processes."""

    def __init__(
        self,
        prefix: str,
        interface: str,
        state_path: Path,
        log: EventLog,
        helper: str = "/usr/local/lib/lingling-wsl/wg-lane",
        host_offset: int = 2,
        add_fn: AddFn | None = None,
    ) -> None:
        self.pool = Pool(prefix, host_offset)
        self.prefix = self.pool.prefix
        self.interface = interface
        self.state_path = Path(state_path)
        self.log = log
        self.helper = helper
        self._add = add_fn or _default_add(helper)

    def add_lane(self, lane: str) -> None:
        if lane not in self.pool:
            raise ValueError(f"lane {lane} di luar prefix {self.prefix}")
        self._add(lane)

    def _pick(self, data: dict, exclude: str | None = None) -> str | None:
        spent = set(data.get("spent") or [])
        served = data.get("served") or {}
        last = data.get("last")
        start = self.pool.lanes.index(last) + 1 if last in self.pool else 0
        order = [
            self.pool.lanes[(start + step) % len(self.pool.lanes)]
            for step in range(len(self.pool.lanes))
        ]
        free = [
            lane
            for lane in order
            if lane not in spent and lane != exclude
        ]
        if not free:
            return None
        rank = {lane: idx for idx, lane in enumerate(order)}
        return min(free, key=lambda lane: (int(served.get(lane, 0)), rank[lane]))

    def init(self) -> str:
        """Create state and assign the first lane if none is active yet."""
        with state.locked(self.state_path) as data:
            active = data.get("active")
            if isinstance(active, str) and active in self.pool:
                self.add_lane(active)
                data["last"] = active
                return active
            lane = self._pick(data)
            if lane is None:
                raise RuntimeError(
                    f"semua lane di {self.prefix} sudah terpakai; tunggu reset 00:00 UTC"
                )
            self.add_lane(lane)
            data["active"] = lane
            data["last"] = lane
            data["active_since"] = datetime.now(UTC).isoformat(timespec="seconds")
            return lane

    def ensure_active(self, force_add: bool = False) -> str:
        """Return active lane, assigning and adding one if necessary."""
        with state.locked(self.state_path) as data:
            active = data.get("active")
            if isinstance(active, str) and active in self.pool:
                if force_add:
                    self.add_lane(active)
                return active
            lane = self._pick(data)
            if lane is None:
                raise RuntimeError(
                    f"semua lane di {self.prefix} sudah terpakai; tunggu reset 00:00 UTC"
                )
            self.add_lane(lane)
            data["active"] = lane
            data["last"] = lane
            data["active_since"] = datetime.now(UTC).isoformat(timespec="seconds")
            return lane

    def current(self) -> str | None:
        active = state.load(self.state_path).get("active")
        if isinstance(active, str) and active in self.pool:
            return active
        return None

    def rotate(
        self,
        old: str | None = None,
        reason: str = "manual",
        spend_old: bool = False,
        emit: bool = True,
    ) -> str:
        """Pick an unused /64, add it to wg0, and make it active."""
        with state.locked(self.state_path) as data:
            if old is None:
                old = data.get("active")
            if spend_old and isinstance(old, str) and old in self.pool:
                if old not in data["spent"]:
                    data["spent"].append(old)
            lane = self._pick(data, exclude=old if isinstance(old, str) else None)
            if lane is None:
                raise RuntimeError(
                    f"tidak ada lane baru di {self.prefix} (spent={len(data['spent'])}); "
                    "tunggu reset 00:00 UTC"
                )
            self.add_lane(lane)
            data["active"] = lane
            data["last"] = lane
            data["active_since"] = datetime.now(UTC).isoformat(timespec="seconds")
            if emit:
                self.log.emit(
                    "switch",
                    lane=lane,
                    note=old or "",
                    reason=reason,
                )
            return lane

    def serve_done(self, lane: str) -> int:
        with state.locked(self.state_path) as data:
            served = data["served"]
            served[lane] = int(served.get(lane, 0)) + 1
            return served[lane]

    def mark_spent(self, lane: str) -> None:
        with state.locked(self.state_path) as data:
            if lane in self.pool and lane not in data["spent"]:
                data["spent"].append(lane)

    def status(self) -> dict:
        data = state.load(self.state_path)
        return {
            "prefix": self.prefix,
            "interface": self.interface,
            "lanes_total": len(self.pool),
            "active": data.get("active"),
            "last": data.get("last"),
            "active_since": data.get("active_since"),
            "served_active": int(
                (data.get("served") or {}).get(data.get("active") or "", 0)
            ),
            "served": data.get("served") or {},
            "spent": data.get("spent") or [],
            "reset": data.get("reset"),
        }
