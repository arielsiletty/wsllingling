"""Configuration and paths for lingling-wsl."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _home() -> Path:
    return Path.home()


def data_dir() -> Path:
    raw = os.environ.get("LINGLING_WSL_HOME")
    if raw:
        return Path(raw).expanduser()
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg).expanduser() if xdg else _home() / ".local" / "share"
    return base / "lingling-wsl"


def config_dir() -> Path:
    raw = os.environ.get("LINGLING_WSL_CONFIG")
    if raw:
        return Path(raw).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg).expanduser() if xdg else _home() / ".config"
    return base / "lingling-wsl"


def profile_path() -> Path:
    return config_dir() / "profile.json"


def load_profile() -> dict:
    try:
        data = json.loads(profile_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_profile(profile: dict) -> None:
    path = profile_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


@dataclass(frozen=True)
class Settings:
    prefix: str
    interface: str
    proxy_host: str
    proxy_port: int
    soft_cap: int
    day_cap: int
    watch_poll: float
    host_offset: int
    data: Path
    route_log: Path
    state_path: Path
    session_path: Path
    opencode_db: Path
    wg_helper: str
    prefix_file: str


def _find_opencode_db() -> Path:
    raw = os.environ.get("LINGLING_OPENCODE_DB")
    if raw:
        return Path(raw).expanduser()
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg).expanduser() if xdg else _home() / ".local" / "share"
    return base / "opencode" / "opencode.db"


def load_settings(prefix: str | None = None) -> Settings:
    profile = load_profile()
    resolved_prefix = (
        prefix
        or os.environ.get("LINGLING_PREFIX")
        or profile.get("prefix")
        or ""
    ).strip()
    if not resolved_prefix:
        raise RuntimeError(
            "prefix /56 belum dikonfigurasi; jalankan bin/setup-wsl.sh "
            "atau set LINGLING_PREFIX"
        )

    interface = (
        os.environ.get("LINGLING_WG_IFACE")
        or profile.get("interface")
        or "wg0"
    ).strip()

    data = data_dir()
    return Settings(
        prefix=resolved_prefix,
        interface=interface,
        proxy_host=os.environ.get("LINGLING_PROXY_HOST", "127.0.0.1"),
        proxy_port=_env_int("LINGLING_PROXY_PORT", 8787),
        soft_cap=_env_int("LINGLING_SOFT", 100),
        day_cap=_env_int("LINGLING_DAY", 200),
        watch_poll=_env_float("LINGLING_WATCH_POLL", 0.5),
        host_offset=_env_int("LINGLING_HOST_OFFSET", 2),
        data=data,
        route_log=data / "route.log",
        state_path=data / "route-state.json",
        session_path=data / "session.json",
        opencode_db=_find_opencode_db(),
        wg_helper=os.environ.get(
            "LINGLING_WG_HELPER", "/usr/local/lib/lingling-wsl/wg-lane"
        ),
        prefix_file="/etc/lingling-wsl/prefix",
    )


def proxy_url(settings: Settings) -> str:
    host = settings.proxy_host
    if ":" in host and not host.startswith("["):
        host = "[" + host + "]"
    return f"http://{host}:{settings.proxy_port}"


def switch_file() -> Path:
    """File sinyal dari plugin OpenCode ke watcher untuk rotasi cepat."""
    return data_dir() / "switch.jsonl"
