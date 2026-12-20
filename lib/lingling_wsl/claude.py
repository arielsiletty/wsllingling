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
import secrets
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from .config import Settings

DEFAULT_MODEL = "opencode/deepseek-v4.1-flash-free"
OC2_DEFAULT_UPSTREAM = "https://opencode.ai/inference/openai/v1"
BRIDGE_SCRIPT = Path(__file__).with_name("claude_bridge.js")
RELAY_SCRIPT = Path(__file__).with_name("oc2_relay.js")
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
        self.relay_proc: subprocess.Popen | None = None
        self.log_handle = None
        self.log_path = (
            settings.data / "claude-bridge.log"
            if settings is not None
            else Path("/tmp/lingling-claude-bridge.log")
        )
        self.claude_bin = ""
        self.started = False
        self.backend = os.environ.get("LINGLING_CLAUDE_BRIDGE", "builtin")
        self.adapter_runtime: tempfile.TemporaryDirectory | None = None
        self.adapter_token = secrets.token_urlsafe(32) if self.backend == "opencode2api" else ""
        self._oc2_upstream = OC2_DEFAULT_UPSTREAM

    def _opencode2api_command(self, env: dict[str, str]) -> tuple[list[str], str]:
        binary = os.environ.get("LINGLING_OC2_BINARY") or str(ROOT / "bin" / "opencode2api-serve")
        upstream = os.environ.get("LINGLING_OC2_UPSTREAM", "").strip() or OC2_DEFAULT_UPSTREAM
        self._oc2_upstream = upstream
        if not Path(binary).is_file() or not os.access(binary, os.X_OK):
            raise RuntimeError(f"opencode2api executable not found: {binary}")
        self.adapter_runtime = tempfile.TemporaryDirectory(prefix="lingling-oc2-")
        directory = Path(self.adapter_runtime.name)
        config = directory / "adapter.toml"
        config.write_text("", encoding="utf-8")
        dotenv = directory / ".env"
        dotenv.write_text("", encoding="utf-8")
        # The Rust adapter uses the standard HTTP(S) proxy environment. Avoid
        # starting its managed proxy pool: Lingling supplies the connection.
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            if self.proxy_url:
                env[key] = self.proxy_url
            else:
                env.pop(key, None)
        env.update({
            "NO_PROXY": NO_PROXY,
            "no_proxy": NO_PROXY,
            "BRIDGE_ENV_PATH": str(dotenv),
            "RUNTIME_DIR": str(directory),
            "BRIDGE_AUTH_TOKEN": self.adapter_token,
            "BRIDGE_HISTORY_ENABLED": "false",
            "OPENCODE_ENABLE_DEFAULT_FALLBACKS": "false",
            "OPENCODE_MODEL_FALLBACKS": "",
            "BRIDGE_MAX_NETWORK_ATTEMPTS": "1",
            "LINGLING_OC2_FREE_COMPAT": "1",
            "LINGLING_PROJECT_ID": hashlib.sha1(
                os.getcwd().encode("utf-8", "replace")
            ).hexdigest(),
            "LINGLING_OPENCODE_VERSION": os.environ.get(
                "LINGLING_OPENCODE_VERSION"
            ) or _opencode_version(),
        })
        # Relay menu 4 memakai mekanisme rotasi lane yang sama dengan menu 3.
        env.setdefault(
            "LINGLING_ROTATE_BIN",
            os.environ.get("LINGLING_ROTATE_BIN", str(ROOT / "bin" / "lingling-rotate")),
        )
        env.setdefault("LINGLING_ROTATE_SYNC_MS", "1100")
        env.setdefault("LINGLING_OC2_MAX_ROTATIONS", "1")
        if self.settings is not None:
            env.setdefault("LINGLING_STATE_PATH", str(self.settings.state_path))

        for key in ("OPENCODE_UPSTREAM_API_KEY", "BRIDGE_UPSTREAM_API_KEY"):
            env.pop(key, None)
        if os.environ.get("LINGLING_OC2_API_KEY"):
            env["OPENCODE_UPSTREAM_API_KEY"] = os.environ["LINGLING_OC2_API_KEY"]
        command = [binary, "--host", "127.0.0.1", "--port", str(self.port),
                   "--config", str(config), "--model", self.model,
                   "--shell-policy", "disabled", "--egress-mode", "direct",
                   "--upstream-base-url", upstream]
        return command, str(directory)

    def _start_oc2_relay(self, env: dict[str, str]) -> None:
        """Jalankan relay Bun lokal agar request upstream punya fingerprint OpenCode."""
        upstream = self._oc2_upstream
        parsed = urlsplit(upstream)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise RuntimeError(f"upstream opencode2api tidak valid: {upstream}")
        target_origin = f"{parsed.scheme}://{parsed.netloc}"
        runtime, runtime_env = _find_bridge_runtime()
        relay_env = dict(env)
        relay_env.update(runtime_env)
        command = [runtime, str(RELAY_SCRIPT), target_origin, self.proxy_url or ""]
        self.relay_proc = subprocess.Popen(
            command,
            env=relay_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=self.log_handle,
            cwd=os.getcwd(),
        )
        deadline = time.time() + 10.0
        port: int | None = None
        stdout = self.relay_proc.stdout
        try:
            while time.time() < deadline:
                if self.relay_proc.poll() is not None:
                    raise RuntimeError(
                        f"relay opencode2api berhenti (exit {self.relay_proc.returncode})"
                    )
                if stdout is None:
                    break
                ready, _, _ = select.select([stdout], [], [], 0.2)
                if not ready:
                    continue
                line = stdout.readline()
                if not line:
                    continue
                text = line.decode("utf-8", "replace").strip()
                if text.startswith("LINGLING_OC2_RELAY_PORT="):
                    port = int(text.split("=", 1)[1])
                    break
                if text.isdigit():
                    port = int(text)
                    break
        except ValueError as exc:
            self._stop_oc2_relay()
            raise RuntimeError(f"port relay opencode2api tidak valid: {exc}") from exc
        except Exception:
            self._stop_oc2_relay()
            raise
        if port is None or not (1 <= port <= 65535):
            self._stop_oc2_relay()
            raise RuntimeError("relay opencode2api gagal melaporkan port")
        env["LINGLING_OC2_RELAY_URL"] = f"http://127.0.0.1:{port}"

    def _stop_oc2_relay(self) -> None:
        proc = self.relay_proc
        self.relay_proc = None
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
        if proc is not None and proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass

    def start(self) -> None:
        self.claude_bin = find_claude()
        self.port = _pick_port()
        env = dict(os.environ)
        cwd = os.getcwd()
        if self.backend == "opencode2api":
            command, cwd = self._opencode2api_command(env)
            self.log_path = self.log_path.with_name("claude-opencode2api.log")
        elif self.backend == "builtin":
            runtime, runtime_env = _find_bridge_runtime()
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

            command = [runtime, str(BRIDGE_SCRIPT)]
        else:
            raise RuntimeError(f"Unknown Claude bridge: {self.backend}")

        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_handle = open(self.log_path, "ab", buffering=0)
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        self.log_handle.write(
            (
                f"\n--- {stamp} start backend={self.backend} model={self.model} proxy={self.proxy_url} "
                f"port={self.port} ---\n"
            ).encode("utf-8", "replace")
        )
        if self.backend == "opencode2api":
            try:
                self._start_oc2_relay(env)
            except Exception:
                self.stop()
                raise
        self.bridge_proc = subprocess.Popen(
            command,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=self.log_handle,
            stderr=subprocess.STDOUT,
            cwd=cwd,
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
        env["ANTHROPIC_API_KEY"] = self.adapter_token or "sk-ant-api03-lingling-local"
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
        if self.backend == "opencode2api":
            env.pop("LINGLING_OC2_API_KEY", None)
            # The Rust bridge does not apply the builtin character trimming.
            # Use the provider's context setting when supplied, otherwise use
            # a conservative default until the provider reports its limit.
            if not env.get("CLAUDE_CODE_MAX_CONTEXT_TOKENS"):
                env["CLAUDE_CODE_MAX_CONTEXT_TOKENS"] = env.get("LINGLING_OC2_CONTEXT_TOKENS", "128000")
        elif not env.get("CLAUDE_CODE_MAX_CONTEXT_TOKENS"):
            # The bridge limits input only. Give the harness a combined context
            # window that also accounts for its reserved generation budget.
            try:
                max_chars = int(env.get("LINGLING_BRIDGE_MAX_INPUT_CHARS", "176000") or "176000")
                if max_chars < 0:
                    max_chars = 176000
            except ValueError:
                max_chars = 176000
            try:
                max_output = max(1, int(env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"]))
            except ValueError:
                max_output = 32000
            env["CLAUDE_CODE_MAX_CONTEXT_TOKENS"] = str(
                max_output + max(1024, int((max_chars or 176000) / 4 * 0.9))
            )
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
        self._stop_oc2_relay()
        if self.log_handle is not None:
            try:
                self.log_handle.close()
            except OSError:
                pass
            self.log_handle = None
        if self.adapter_runtime is not None:
            self.adapter_runtime.cleanup()
            self.adapter_runtime = None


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
