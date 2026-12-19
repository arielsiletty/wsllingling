"""Command line entry point for lingling-wsl."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from . import __version__
from .claude import DEFAULT_MODEL, ClaudeStack
from .config import (
    Settings,
    load_profile,
    load_settings,
    proxy_url,
    save_profile,
    switch_file,
)
from .events import EventLog
from .lanes import LaneManager
from .proxy import Proxy
from .watcher import Watcher

NO_PROXY = "localhost,127.0.0.1,::1"
CLAUDE_SENTINEL = "__claude__"
OPENCODE_PLUGIN_DIR = Path(__file__).resolve().parent / "opencode_plugin"


def interface_up(settings: Settings) -> bool:
    proc = subprocess.run(
        ["ip", "link", "show", "dev", settings.interface],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0


def write_session(path: Path, data: dict | None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if data is None:
        try:
            current = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if current.get("pid") != os.getpid():
            return
        try:
            path.unlink()
        except OSError:
            pass
        return
    tmp = path.with_name(path.name + ".tmp." + str(os.getpid()))
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _opencode_config_content(raw: str | None) -> str:
    """Gabungkan plugin recovery lingling ke OPENCODE_CONFIG_CONTENT.

    Config pengguna yang sudah ada dipertahankan; array `plugins` milik
    OpenCode digabung dari config terbawah ke teratas, jadi menambahkan satu
    entri di sini tidak menghapus plugin pengguna.
    """
    config: dict = {}
    if raw:
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            config = parsed
    plugins = config.get("plugins")
    if not isinstance(plugins, list):
        plugins = []
    path = str(OPENCODE_PLUGIN_DIR)
    present = any(
        item == path
        or (isinstance(item, dict) and item.get("package") == path)
        for item in plugins
    )
    if not present:
        plugins.append(path)
    config["plugins"] = plugins
    return json.dumps(config)


def build_opencode_env(
    proxy: str,
    base: dict | None = None,
    switch_path: Path | None = None,
) -> dict:
    env = dict(os.environ if base is None else base)
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        env[key] = proxy
        env[key.lower()] = proxy
    env["NO_PROXY"] = NO_PROXY
    env["no_proxy"] = NO_PROXY
    # Same hygiene as lingling: do not let a paid key variable or a flag
    # disable the free models this setup is meant to route.
    for key in ("OPENCODE_API_KEY", "OPENCODE_DISABLE_FREE_MODELS"):
        env.pop(key, None)
    switch = Path(switch_path) if switch_path is not None else switch_file()
    try:
        switch.parent.mkdir(parents=True, exist_ok=True)
        switch.touch(exist_ok=True)
    except OSError:
        pass
    env["LINGLING_SWITCH_FILE"] = str(switch)
    if not env.get("LINGLING_RETRY_DELAY_MS"):
        env["LINGLING_RETRY_DELAY_MS"] = "1500"
    env["OPENCODE_CONFIG_CONTENT"] = _opencode_config_content(
        env.get("OPENCODE_CONFIG_CONTENT")
    )
    return env


def find_opencode() -> str:
    found = shutil.which("opencode")
    if found:
        return found
    fallback = Path.home() / ".opencode" / "bin" / "opencode"
    if fallback.exists():
        return str(fallback)
    raise RuntimeError("opencode tidak ditemukan di PATH")


OPENCODE_SUBCOMMANDS = {
    "mini",
    "run",
    "serve",
    "session",
    "models",
    "mcp",
    "auth",
    "plugin",
    "acp",
    "api",
    "debug",
    "stats",
    "service",
    "reload",
    "machine",
    "pair",
    "upgrade",
    "update",
    "uninstall",
}


def build_opencode_command(
    binary: str, args: list[str], default_subcommand: str = "mini"
) -> list[str]:
    """Bangun argv OpenCode; tanpa subcommand eksplisit pakai `opencode mini`.

    Penanda internal `tui` (dipakai menu `lingling`) dibuang agar OpenCode
    dibuka tanpa subcommand alias TUI bawaan.
    """
    extra = list(args)
    if extra and extra[0] == "tui":
        extra = extra[1:]
    elif not extra or (
        extra[0] not in OPENCODE_SUBCOMMANDS
        and extra[0] not in ("-h", "--help", "-v", "--version")
    ):
        extra.insert(0, default_subcommand)

    cmd = [binary]
    if "--standalone" not in extra:
        cmd.append("--standalone")
    cmd.extend(extra)
    return cmd


def _manager(settings: Settings, log: EventLog) -> LaneManager:
    return LaneManager(
        prefix=settings.prefix,
        interface=settings.interface,
        state_path=settings.state_path,
        log=log,
        helper=settings.wg_helper,
        host_offset=settings.host_offset,
    )


def run_session(settings: Settings, launch_opencode: bool, opencode_args: list[str]) -> int:
    if not interface_up(settings):
        print(
            f"lingling-wsl: tunnel {settings.interface} belum aktif. "
            f"Nyalakan dulu: sudo wg-quick up {settings.interface}",
            file=sys.stderr,
        )
        return 1

    log = EventLog(settings.route_log)
    manager = _manager(settings, log)

    try:
        active = manager.ensure_active(force_add=True)
    except Exception as exc:
        print(f"lingling-wsl: {exc}", file=sys.stderr)
        return 1

    proxy = Proxy(settings.proxy_host, settings.proxy_port, active, log.emit)
    try:
        proxy.start()
    except OSError as exc:
        print(
            f"lingling-wsl: gagal bind {settings.proxy_host}:{settings.proxy_port}: {exc}",
            file=sys.stderr,
        )
        return 1

    watcher = Watcher(
        db_path=settings.opencode_db,
        manager=manager,
        proxy=proxy,
        log=log,
        soft_cap=settings.soft_cap,
        day_cap=settings.day_cap,
        poll=settings.watch_poll,
        initial_lane=active,
        switch_path=switch_file(),
    )
    watcher.start()
    url = proxy.url
    log.emit("start", lane=watcher.active)

    session = {
        "pid": os.getpid(),
        "proxy": url,
        "lane": watcher.active,
        "prefix": settings.prefix,
        "interface": settings.interface,
        "opencode_db": str(settings.opencode_db),
        "started": time.time(),
    }
    write_session(settings.session_path, session)

    print(
        f"lingling-wsl: tunnel {settings.interface} prefix {settings.prefix} "
        f"({len(manager.pool)} lane /64)",
        flush=True,
    )
    print(f"lingling-wsl: lane {watcher.active}", flush=True)
    print(f"lingling-wsl: proxy {url}", flush=True)
    print(f"lingling-wsl: log {settings.route_log}", flush=True)

    stop_event = threading.Event()
    stop_signum: list[int] = []

    def _signal(signum, _frame):
        if not stop_signum:
            stop_signum.append(signum)
        stop_event.set()

    old_int = signal.signal(signal.SIGINT, _signal)
    old_term = signal.signal(signal.SIGTERM, _signal)

    child: subprocess.Popen | None = None
    claude_stack: ClaudeStack | None = None
    exit_code = 0
    try:
        if launch_opencode:
            if opencode_args and opencode_args[0] == CLAUDE_SENTINEL:
                claude_model = (
                    opencode_args[1] if len(opencode_args) > 1 else DEFAULT_MODEL
                )
                claude_extra = opencode_args[2:]
                claude_stack = ClaudeStack(
                    settings, claude_model, url, claude_extra
                )
                claude_stack.start()
                print(
                    "lingling-wsl: menjalankan Claude Code "
                    f"(model {claude_model}, bridge 127.0.0.1:{claude_stack.port}) "
                    "lewat proxy " + url,
                    flush=True,
                )
                child = subprocess.Popen(claude_stack.command, env=claude_stack.env)
            else:
                binary = find_opencode()
                cmd = build_opencode_command(binary, opencode_args)
                env = build_opencode_env(url, switch_path=switch_file())
                print("lingling-wsl: menjalankan OpenCode:", " ".join(cmd), flush=True)
                child = subprocess.Popen(cmd, env=env)
            while child.poll() is None and not stop_event.is_set():
                time.sleep(0.2)
            if stop_event.is_set() and child.poll() is None:
                # Ctrl+C / SIGTERM: hentikan child dengan tenang, jangan biarkan
                # ia mengulang request ke bridge/proxy yang ikut dimatikan.
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    try:
                        child.wait(timeout=1)
                    except subprocess.SubprocessError:
                        pass
            if stop_signum:
                exit_code = 128 + int(stop_signum[0])
            else:
                code = child.returncode
                exit_code = 0 if code is None else int(code)
        else:
            while not stop_event.is_set():
                time.sleep(0.2)
            if stop_signum:
                exit_code = 128 + int(stop_signum[0])
    except (RuntimeError, OSError) as exc:
        print(f"lingling-wsl: {exc}", file=sys.stderr)
        exit_code = 1
    except KeyboardInterrupt:
        if stop_signum:
            exit_code = 128 + int(stop_signum[0])
        else:
            exit_code = 130
    finally:
        signal.signal(signal.SIGINT, old_int)
        signal.signal(signal.SIGTERM, old_term)
        if child is not None and child.poll() is None:
            try:
                child.terminate()
                child.wait(timeout=3)
            except (OSError, subprocess.SubprocessError):
                try:
                    child.kill()
                except OSError:
                    pass
        if claude_stack is not None:
            claude_stack.stop()
        watcher.stop()
        proxy.stop()
        write_session(settings.session_path, None)
    return exit_code


def _status(settings: Settings) -> int:
    manager = _manager(settings, EventLog(settings.route_log))
    info = manager.status()
    info["tunnel_up"] = interface_up(settings)
    info["proxy_expected"] = proxy_url(settings)
    try:
        session = json.loads(settings.session_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        session = None
    info["session"] = session
    print(json.dumps(info, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lingling-wsl",
        description="Rotasi /64 Route64 lewat wg-quick + proxy lokal untuk OpenCode",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("serve", help="jalankan proxy + watcher di foreground")
    p_run = sub.add_parser(
        "run", help="jalankan proxy + watcher lalu OpenCode (--standalone)"
    )
    p_run.add_argument("opencode_args", nargs=argparse.REMAINDER)
    sub.add_parser("status", help="tampilkan status lane, tunnel, proxy")

    p_rot = sub.add_parser("rotate", help="pilih /64 baru, ip -6 addr add, jadikan aktif")
    p_rot.add_argument("--reason", default="manual")
    p_rot.add_argument("--spend", action="store_true", help="tandai lane lama spent")

    p_init = sub.add_parser("init", help="inisialisasi state + lane pertama")
    p_init.add_argument("--prefix", default=None)

    sub.add_parser("env", help="cetak export HTTP_PROXY/HTTPS_PROXY/NO_PROXY")

    args = parser.parse_args(argv)
    command = args.command or "serve"

    if command == "init":
        settings = load_settings(prefix=getattr(args, "prefix", None))
        os.makedirs(settings.data, exist_ok=True)
        log = EventLog(settings.route_log)
        manager = _manager(settings, log)
        lane = manager.init()
        print(json.dumps({"active": lane, "prefix": manager.prefix, "lanes": len(manager.pool)}))
        return 0

    settings = load_settings()

    if command == "status":
        return _status(settings)
    if command == "env":
        url = proxy_url(settings)
        print(f"export HTTP_PROXY={url}")
        print(f"export HTTPS_PROXY={url}")
        print(f"export ALL_PROXY={url}")
        print(f"export http_proxy={url}")
        print(f"export https_proxy={url}")
        print(f"export all_proxy={url}")
        print(f"export NO_PROXY={NO_PROXY}")
        print(f"export no_proxy={NO_PROXY}")
        return 0
    if command == "rotate":
        log = EventLog(settings.route_log)
        manager = _manager(settings, log)
        old = manager.current()
        if old is None:
            old = manager.init()
        try:
            lane = manager.rotate(
                old=old, reason=args.reason, spend_old=args.spend
            )
        except Exception as exc:
            print(f"lingling-wsl: {exc}", file=sys.stderr)
            return 1
        print(json.dumps({"old": old, "new": lane, "prefix": manager.prefix, "reason": args.reason}))
        return 0
    if command == "serve":
        return run_session(settings, False, [])
    if command == "run":
        extra = list(args.opencode_args)
        if extra and extra[0] == "--":
            extra = extra[1:]
        return run_session(settings, True, extra)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
