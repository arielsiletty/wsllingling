"""Jalankan Claude Code lewat bridge Anthropic -> OpenCode gateway.

Bridge (claude_bridge.js) memakai runtime Bun 1.4.4 yang tertanam di binary
OpenCode (BUN_BE_BUN=1), sehingga fingerprint TLS/HTTP sama dengan OpenCode.
Upstream tetap lewat proxy lingling; saat gateway membalas 429/free-limit,
bridge merotasi lane lewat `bin/lingling-rotate next --spend`.
"""

from __future__ import annotations

import hashlib
import http.client
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

from .config import Settings

DEFAULT_MODEL = "opencode/deepseek-v4.1-flash-free"
BRIDGE_SCRIPT = Path(__file__).with_name("claude_bridge.js")
ROOT = Path(__file__).resolve().parents[2]
NO_PROXY = "localhost,127.0.0.1,::1"

# Port default bridge; bila terpakai dipilih port loopback bebas.
DEFAULT_PORT = 8788


def find_claude() -> str:
    found = shutil.which("claude")
    if found:
        return found
    for candidate in (
        Path.home() / ".local" / "bin" / "claude",
        Path.home() / ".claude" / "local" / "claude",
    ):
        if candidate.exists():
            return str(candidate)
    raise RuntimeError("claude tidak ditemukan di PATH")


def find_opencode_binary() -> str:
    found = shutil.which("opencode")
    if found:
        return found
    fallback = Path.home() / ".opencode" / "bin" / "opencode"
    if fallback.exists():
        return str(fallback)
    raise RuntimeError("opencode tidak ditemukan di PATH")


def _find_bridge_runtime() -> tuple[str, dict[str, str]]:
    """Pakai Bun 1.4.4 embedded OpenCode; fallback ke `bun` sistem."""
    try:
        return find_opencode_binary(), {"BUN_BE_BUN": "1"}
    except RuntimeError:
        pass
    bun = shutil.which("bun")
    if bun:
        return bun, {}
    candidate = Path.home() / ".bun" / "bin" / "bun"
    if candidate.exists():
        return str(candidate), {}
    raise RuntimeError(
        "runtime Bun tidak ditemukan (butuh opencode atau bun untuk bridge Claude)"
    )


def _opencode_version() -> str:
    try:
        proc = subprocess.run(
            [find_opencode_binary(), "--version"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        match = re.search(r"(\d+\.\d+\.\d+)", (proc.stdout or "") + (proc.stderr or ""))
        if match:
            return match.group(1)
    except (OSError, RuntimeError, subprocess.SubprocessError):
        pass
    return "2.6.4"


def _port_is_free(port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _pick_port() -> int:
    preferred = int(os.environ.get("LINGLING_CLAUDE_PORT", str(DEFAULT_PORT)))
    if 1 <= preferred <= 65535 and _port_is_free(preferred):
        return preferred
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def _merge_no_proxy(value: str | None) -> str:
    items = [item.strip() for item in (value or "").split(",") if item.strip()]
    for required in ("localhost", "127.0.0.1", "::1"):
        if required not in items:
            items.append(required)
    return ",".join(items)


class ClaudeStack:
    """Bridge process + environment/command untuk Claude Code."""

    def __init__(
        self,
        settings: Settings | None,
        model: str,
        proxy_url: str,
        claude_args: list[str] | None = None,
    ) -> None:
        self.settings = settings
        self.model = model or DEFAULT_MODEL
        self.proxy_url = proxy_url
        self.claude_args = list(claude_args or [])
        self.port = 0
        self.bridge_proc: subprocess.Popen | None = None
        self.log_handle = None
        self.log_path = (
            settings.data / "claude-bridge.log"
            if settings is not None
            else Path("/tmp/lingling-claude-bridge.log")
        )
        self.claude_bin = ""
        self.started = False

    def start(self) -> None:
        self.claude_bin = find_claude()
        runtime, runtime_env = _find_bridge_runtime()
        self.port = _pick_port()
        env = dict(os.environ)
        env.update(runtime_env)
        env["LINGLING_BRIDGE_PORT"] = str(self.port)
        env["LINGLING_BRIDGE_MODEL"] = self.model
        env["LINGLING_BRIDGE_PROXY"] = self.proxy_url
        env["LINGLING_OPENCODE_VERSION"] = os.environ.get(
            "LINGLING_OPENCODE_VERSION"
        ) or _opencode_version()
        env["LINGLING_PROJECT_ID"] = hashlib.sha1(
            os.getcwd().encode("utf-8", "replace")
        ).hexdigest()
        if self.settings is not None:
            env["LINGLING_STATE_PATH"] = str(self.settings.state_path)
        rotate_bin = ROOT / "bin" / "lingling-rotate"
        env["LINGLING_ROTATE_BIN"] = os.environ.get(
            "LINGLING_ROTATE_BIN", str(rotate_bin)
        )
        env.setdefault("LINGLING_ROTATE_SYNC_MS", "1100")

        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_handle = open(self.log_path, "ab", buffering=0)
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        self.log_handle.write(
            (
                f"\n--- {stamp} start model={self.model} proxy={self.proxy_url} "
                f"port={self.port} ---\n"
            ).encode("utf-8", "replace")
        )
        self.bridge_proc = subprocess.Popen(
            [runtime, str(BRIDGE_SCRIPT)],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=self.log_handle,
            stderr=subprocess.STDOUT,
            cwd=os.getcwd(),
        )
        self._wait_ready()

    def _wait_ready(self) -> None:
        deadline = time.time() + float(
            os.environ.get("LINGLING_BRIDGE_WAIT", "10")
        )
        last_error = ""
        while time.time() < deadline:
            if self.bridge_proc is not None and self.bridge_proc.poll() is not None:
                last_error = f"bridge berhenti (exit {self.bridge_proc.returncode})"
                break
            try:
                conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=0.5)
                conn.request("GET", "/health")
                response = conn.getresponse()
                response.read()
                conn.close()
                if response.status == 200:
                    self.started = True
                    return
                last_error = f"health HTTP {response.status}"
            except OSError as exc:
                last_error = str(exc)
            time.sleep(0.1)
        self.stop()
        tail = ""
        try:
            tail = self.log_path.read_text(encoding="utf-8", errors="replace")[-900:]
        except OSError:
            pass
        detail = f"{last_error}\n{tail.strip()}" if tail.strip() else last_error
        raise RuntimeError(
            f"bridge Claude gagal siap di 127.0.0.1:{self.port}: {detail}"
        )

    @property
    def command(self) -> list[str]:
        return [self.claude_bin, *self.claude_args]

    @property
    def env(self) -> dict[str, str]:
        env = dict(os.environ)
        for key in (
            "ANTHROPIC_AUTH_TOKEN",
            "ANTHROPIC_CUSTOM_HEADERS",
            "CLAUDE_CODE_USE_BEDROCK",
            "CLAUDE_CODE_USE_VERTEX",
            "CLAUDE_CODE_USE_FOUNDRY",
        ):
            env.pop(key, None)
        env["ANTHROPIC_BASE_URL"] = f"http://127.0.0.1:{self.port}"
        env["ANTHROPIC_API_KEY"] = "sk-ant-api03-lingling-local"
        # Paksa Claude Code memakai model gratis pilihan (bukan default Opus).
        for key in (
            "ANTHROPIC_MODEL",
            "ANTHROPIC_DEFAULT_OPUS_MODEL",
            "ANTHROPIC_DEFAULT_SONNET_MODEL",
            "ANTHROPIC_DEFAULT_HAIKU_MODEL",
            "ANTHROPIC_SMALL_FAST_MODEL",
        ):
            env[key] = self.model
        env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
        env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"] = os.environ.get(
            "CLAUDE_CODE_MAX_OUTPUT_TOKENS", "32000"
        )
        if not env.get("CLAUDE_CODE_MAX_CONTEXT_TOKENS"):
            # Jangan pasang batas rendah: auto-compact Claude bisa thrashing
            # (refill ke limit dalam beberapa turn). Payload ke gateway sudah
            # diringkas bridge di atas maxInputChars.
            env["CLAUDE_CODE_MAX_CONTEXT_TOKENS"] = "1048576"
        no_proxy = _merge_no_proxy(env.get("NO_PROXY") or env.get("no_proxy"))
        env["NO_PROXY"] = no_proxy
        env["no_proxy"] = no_proxy
        return env

    def stop(self) -> None:
        proc = self.bridge_proc
        self.bridge_proc = None
        self.started = False
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=1)
                except subprocess.SubprocessError:
                    pass
        if self.log_handle is not None:
            try:
                self.log_handle.close()
            except OSError:
                pass
            self.log_handle = None


def run_claude_stack(
    settings: Settings | None,
    model: str,
    proxy_url: str,
    claude_args: list[str] | None = None,
) -> int:
    stack = ClaudeStack(settings, model or DEFAULT_MODEL, proxy_url, claude_args)
    try:
        stack.start()
        print(
            f"lingling-claude: model {stack.model} lewat proxy {proxy_url} "
            f"(bridge 127.0.0.1:{stack.port})",
            file=sys.stderr,
            flush=True,
        )
        child = subprocess.Popen(stack.command, env=stack.env)
        try:
            return int(child.wait() or 0)
        except KeyboardInterrupt:
            try:
                child.terminate()
                child.wait(timeout=3)
            except (OSError, subprocess.SubprocessError):
                pass
            return 130
    except RuntimeError as exc:
        print(f"lingling-claude: {exc}", file=sys.stderr)
        return 1
    finally:
        stack.stop()
