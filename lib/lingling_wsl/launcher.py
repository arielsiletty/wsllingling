"""Menu interaktif `lingling`: pilih antarmuka OpenCode lalu pilih sesi."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from datetime import datetime
from typing import Callable, TextIO

from .cli import find_opencode

MODE_TUI = "tui"
MODE_MINI = "mini"
MODE_CLAUDE = "claude"
MODE_CLAUDE_OC2 = "claude-oc2"
CLAUDE_SENTINEL = "__claude__"
CLAUDE_OC2_SENTINEL = "__claude_oc2__"
SESSION_LIMIT = 30
DEFAULT_FREE_MODEL = "opencode/deepseek-v4.1-flash-free"
FALLBACK_FREE_MODELS = [
    "opencode/big-pickle",
    "opencode/deepseek-v4.1-flash-free",
    "opencode/flint-v1.1-free",
    "opencode/hy4-flash-free",
    "opencode/iceman-free",
    "opencode/mimo-v2.6-flash-free",
    "opencode/muse-ember-1.1-free",
    "opencode/nemotron-3.5-lightning-free",
    "opencode/nemotron-3.5-super-vl-free",
    "opencode/subq-savant-1.4-free",
]
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def is_free_model(model_id: str) -> bool:
    """Model gratis OpenCode: akhiran `-free` atau stealth `big-pickle`."""
    short = model_id.rsplit("/", 1)[-1].lower()
    return short.endswith("-free") or short == "big-pickle"


def fetch_free_models(binary: str, timeout: float = 30.0) -> list[str]:
    """Ambil daftar model gratis dari katalog `opencode models`."""
    cmd = [binary, "--standalone", "models"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return list(FALLBACK_FREE_MODELS)
    if proc.returncode != 0:
        return list(FALLBACK_FREE_MODELS)
    models: list[str] = []
    seen: set[str] = set()
    for line in (proc.stdout or "").splitlines():
        cleaned = ANSI_RE.sub("", line).strip()
        if not cleaned:
            continue
        token = cleaned.split()[0].strip()
        if "/" not in token or not is_free_model(token):
            continue
        if token not in seen:
            seen.add(token)
            models.append(token)
    return models or list(FALLBACK_FREE_MODELS)


def choose_free_model(
    models: list[str],
    input_fn: Callable[[str], str] | None = None,
    *,
    output: TextIO = sys.stderr,
    stdin: TextIO = sys.stdin,
) -> str:
    """Tampilkan pemilih model gratis bernomor; kembalikan id model."""
    options = list(models) or list(FALLBACK_FREE_MODELS)
    print("\nPilih model gratis OpenCode untuk Claude Code:", file=output)
    for index, model in enumerate(options, 1):
        short = model.rsplit("/", 1)[-1]
        print(f"  {index:2d}) {model}  ({short})", file=output)
    prompt = f"Pilih model [1-{len(options)}] (default 1): "
    while True:
        raw = _ask(prompt, output, stdin, input_fn).strip()
        if raw == "":
            return options[0]
        if raw.isdigit():
            number = int(raw)
            if 1 <= number <= len(options):
                return options[number - 1]
        for model in options:
            if raw == model or raw == model.rsplit("/", 1)[-1]:
                return model
        print(
            f"Pilihan tidak valid. Masukkan angka 1-{len(options)} atau nama model.",
            file=output,
        )


def fetch_sessions(
    binary: str,
    limit: int = SESSION_LIMIT,
    cwd: str | None = None,
    timeout: float = 30.0,
) -> list[dict]:
    """Ambil daftar sesi OpenCode (JSON) untuk direktori kerja saat ini."""
    cmd = [
        binary,
        "--standalone",
        "session",
        "list",
        "--format",
        "json",
        "--max-count",
        str(limit),
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=cwd,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    try:
        data = json.loads(proc.stdout or "[]")
    except ValueError:
        return []
    if not isinstance(data, list):
        return []
    return [
        item
        for item in data
        if isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"]
    ]


def format_session_time(value: object) -> str:
    try:
        return datetime.fromtimestamp(int(value) / 1000).strftime("%d/%m/%Y %H:%M")
    except (TypeError, ValueError, OSError, OverflowError):
        return "-"


def format_session_line(index: int, session: dict) -> str:
    title = " ".join(str(session.get("title") or "Untitled session").split())
    if not title:
        title = "Untitled session"
    if len(title) > 60:
        title = title[:57] + "..."
    when = format_session_time(session.get("updated") or session.get("created"))
    return f"{index:2d}) {title}  ({when})  [{session['id']}]"


def _ask(
    prompt: str,
    output: TextIO,
    stdin: TextIO,
    input_fn: Callable[[str], str] | None,
) -> str:
    output.write(prompt)
    output.flush()
    if input_fn is not None:
        return str(input_fn(prompt))
    line = stdin.readline()
    if line == "":
        raise EOFError
    return line.rstrip("\r\n")


def choose_interface(
    input_fn: Callable[[str], str] | None = None,
    *,
    output: TextIO = sys.stderr,
    stdin: TextIO = sys.stdin,
) -> str:
    """Tanya antarmuka: 1 = TUI bawaan OpenCode, 2 = OC Mini, 3 = Claude."""
    print("\nPilih antarmuka OpenCode:", file=output)
    print("  1) TUI (opencode)", file=output)
    print("  2) OC Mini (opencode mini)", file=output)
    print("  3) Claude (Claude Code lewat bridge)", file=output)
    print("  4) Claude (opencode2api)", file=output)
    while True:
        raw = _ask("Pilihan [1/2/3/4] (default 2): ", output, stdin, input_fn)
        choice = raw.strip().lower()
        if choice in ("", "2", "mini", "oc mini", "oc-mini", "minimal"):
            return MODE_MINI
        if choice in ("1", "tui"):
            return MODE_TUI
        if choice in ("3", "claude", "claude code", "claude-code", "cc"):
            return MODE_CLAUDE
        if choice in ("4", "claude-oc2", "opencode2api"):
            return MODE_CLAUDE_OC2
        print(
            "Pilihan tidak valid. Masukkan 1, 2, 3, atau 4.",
            file=output,
        )


def choose_session(
    sessions: list[dict],
    input_fn: Callable[[str], str] | None = None,
    *,
    output: TextIO = sys.stderr,
    stdin: TextIO = sys.stdin,
) -> str | None:
    """Tanya sesi; kembalikan id sesi, atau None untuk membuat sesi baru."""
    print(f"\nPilih sesi OpenCode ({os.getcwd()}):", file=output)
    if not sessions:
        print("  (Belum ada sesi untuk proyek ini; akan membuat sesi baru)", file=output)
        return None
    print("   0) + Buat sesi baru", file=output)
    for index, session in enumerate(sessions, 1):
        print("  " + format_session_line(index, session), file=output)

    by_number = {str(index): session["id"] for index, session in enumerate(sessions, 1)}
    by_id = {session["id"]: session["id"] for session in sessions}
    prompt = f"Pilih sesi [0-{len(sessions)}] (default 0 = baru): "
    while True:
        raw = _ask(prompt, output, stdin, input_fn).strip()
        if raw == "" or raw.lower() in ("0", "n", "new", "baru", "create", "c"):
            return None
        if raw in by_number:
            return by_number[raw]
        if raw in by_id:
            return by_id[raw]
        print(f"Pilihan tidak valid. Masukkan angka 0-{len(sessions)} atau ID sesi.", file=output)


def build_launch_args(
    mode: str, session_id: str | None = None, model: str | None = None
) -> list[str]:
    """Argumen untuk opencode-wsl / lingling-wsl run / lingling-claude.

    `tui` adalah penanda internal yang dibuang launcher agar OpenCode dibuka
    tanpa subcommand (TUI bawaan); `mini` adalah subcommand asli OpenCode.
    Untuk Claude, argumen berupa sentinel internal + model gratis pilihan.
    """
    if mode == MODE_CLAUDE:
        return [CLAUDE_SENTINEL, model or DEFAULT_FREE_MODEL]
    if mode == MODE_CLAUDE_OC2:
        return [CLAUDE_OC2_SENTINEL, model or DEFAULT_FREE_MODEL]
    args = [MODE_MINI if mode == MODE_MINI else MODE_TUI]
    if session_id:
        args.extend(["--session", session_id])
    return args


def main(argv: list[str] | None = None) -> int:
    try:
        mode = choose_interface()
        try:
            binary = find_opencode()
        except RuntimeError:
            binary = None
        if mode in (MODE_CLAUDE, MODE_CLAUDE_OC2):
            model = None
            if mode == MODE_CLAUDE_OC2:
                model = os.environ.get("LINGLING_OC2_MODEL")
                if not model and os.environ.get("LINGLING_OC2_UPSTREAM", "").strip():
                    model = _ask("ID model upstream: ", sys.stderr, sys.stdin, None).strip()
                    if not model:
                        return 1
            if not model:
                models = fetch_free_models(binary) if binary else list(FALLBACK_FREE_MODELS)
                model = choose_free_model(models)
            print(shlex.join(build_launch_args(mode, model=model)))
            return 0
        sessions: list[dict] = []
        if binary:
            print("Memuat daftar sesi OpenCode...", file=sys.stderr, flush=True)
            sessions = fetch_sessions(binary)
        session_id = choose_session(sessions)
    except (EOFError, KeyboardInterrupt):
        print(file=sys.stderr)
        return 130
    print(shlex.join(build_launch_args(mode, session_id)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
