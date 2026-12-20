"""Unit and loopback tests for lingling-wsl (no root/WireGuard required)."""

from __future__ import annotations

import contextlib
import gzip
import http.client
import http.server
import io
import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))

from lingling_wsl import claude, cli, launcher, state  # noqa: E402
from lingling_wsl.cli import build_opencode_command  # noqa: E402
from lingling_wsl.events import EventLog  # noqa: E402
from lingling_wsl.lanes import LaneManager  # noqa: E402
from lingling_wsl.pool import Pool  # noqa: E402
from lingling_wsl.proxy import Proxy  # noqa: E402
from lingling_wsl.watcher import Watcher  # noqa: E402

PREFIX = "2a11:6c7:1107:6600::/56"


def read_events(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def string_chars(value) -> int:
    if isinstance(value, str):
        return len(value)
    if isinstance(value, list):
        return sum(string_chars(item) for item in value)
    if isinstance(value, dict):
        return sum(string_chars(item) for item in value.values())
    return 0


class FakeProxy:
    def __init__(self, lane: str) -> None:
        self.lane = lane
        self.switches: list[str] = []

    def switch(self, lane: str) -> None:
        if lane != self.lane:
            self.lane = lane
            self.switches.append(lane)


class PoolTests(unittest.TestCase):
    def test_slash56_has_256_lanes(self) -> None:
        pool = Pool(PREFIX)
        self.assertEqual(len(pool), 256)
        self.assertEqual(pool.lanes[0], "2a11:6c7:1107:6600::2")
        self.assertEqual(pool.lanes[1], "2a11:6c7:1107:6601::2")
        self.assertEqual(pool.lanes[2], "2a11:6c7:1107:6602::2")
        self.assertEqual(pool.lanes[-1], "2a11:6c7:1107:66ff::2")
        self.assertIn("2a11:6c7:1107:660a::2", pool)

    def test_bad_prefix(self) -> None:
        with self.assertRaises(ValueError):
            Pool("2a11:6c7:1107:6600::/65")
        self.assertEqual(Pool("2a11:6c7:1107:6600::/64").lanes, ["2a11:6c7:1107:6600::2"])


class LaneManagerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.log = EventLog(self.dir / "route.log")
        self.added: list[str] = []

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def manager(self) -> LaneManager:
        return LaneManager(
            PREFIX,
            "wg0",
            self.dir / "route-state.json",
            self.log,
            add_fn=self.added.append,
        )

    def test_rotation_adds_lane_and_skips_spent(self) -> None:
        m = self.manager()
        self.assertEqual(m.init(), "2a11:6c7:1107:6600::2")
        self.assertEqual(
            m.rotate(reason="manual"), "2a11:6c7:1107:6601::2"
        )
        m.mark_spent("2a11:6c7:1107:6602::2")
        self.assertEqual(
            m.rotate(reason="manual"), "2a11:6c7:1107:6603::2"
        )
        self.assertEqual(
            self.added,
            [
                "2a11:6c7:1107:6600::2",
                "2a11:6c7:1107:6601::2",
                "2a11:6c7:1107:6603::2",
            ],
        )
        switches = [e for e in read_events(self.dir / "route.log") if e["kind"] == "switch"]
        self.assertEqual(switches[-1]["lane"], "2a11:6c7:1107:6603::2")
        self.assertEqual(switches[-1]["note"], "2a11:6c7:1107:6601::2")
        self.assertEqual(
            m.status()["active"], "2a11:6c7:1107:6603::2"
        )

    def test_pick_least_served(self) -> None:
        m = self.manager()
        m.init()
        for _ in range(5):
            m.serve_done("2a11:6c7:1107:6600::2")
        # Next after 6600 is 6601 (served 0), so it wins by lower served.
        self.assertEqual(m.rotate(), "2a11:6c7:1107:6601::2")
        for _ in range(2):
            m.serve_done("2a11:6c7:1107:6601::2")
        self.assertEqual(m.rotate(), "2a11:6c7:1107:6602::2")

    def test_spend_old(self) -> None:
        m = self.manager()
        m.init()
        m.rotate(spend_old=True, reason="limit")
        data = state.load(self.dir / "route-state.json")
        self.assertIn("2a11:6c7:1107:6600::2", data["spent"])

    def test_no_hardcoded_lane_uses_prefix(self) -> None:
        m = LaneManager(
            "2001:db8:1234:5600::/56",
            "wg0",
            self.dir / "route-state.json",
            self.log,
            add_fn=self.added.append,
        )
        self.assertEqual(m.init(), "2001:db8:1234:5600::2")


class ProxyLoopbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.log = EventLog(Path(self.tmp.name) / "route.log")
        self.events: list[dict] = []

        def emit(kind: str, **fields):
            self.events.append({"kind": kind, **fields})

        self.proxy = Proxy("127.0.0.1", 0, "::1", emit)
        self.proxy.start()
        self.port = self.proxy.port

    def tearDown(self) -> None:
        self.proxy.stop()
        self.tmp.cleanup()

    def test_parse_connect_and_http(self) -> None:
        t = Proxy._parse_connect(b"CONNECT models.opencode.ai:443 HTTP/1.1\r\nHost: x\r\n\r\n")
        self.assertEqual((t.host, t.port), ("models.opencode.ai", 443))
        t6 = Proxy._parse_connect(b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n")
        self.assertEqual((t6.host, t6.port), ("::1", 443))
        parsed = Proxy._parse_http(
            b"GET http://example.com/a?b=1 HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\n\r\n"
        )
        self.assertIsNotNone(parsed)
        _, target, head = parsed
        self.assertEqual((target.host, target.port), ("example.com", 80))
        self.assertIn(b"GET /a?b=1 HTTP/1.1", head)
        self.assertNotIn(b"Proxy-Connection", head)
        self.assertIn(b"Connection: close", head)

    def _echo_server(self):
        srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("::1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]

        def run():
            try:
                conn, _ = srv.accept()
                with conn:
                    data = conn.recv(4096)
                    conn.sendall(b"ECHO:" + data)
            except OSError:
                pass
            finally:
                srv.close()

        threading.Thread(target=run, daemon=True).start()
        return port

    def test_connect_loopback_ipv6(self) -> None:
        upstream = self._echo_server()
        client = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        with client:
            client.sendall(f"CONNECT [::1]:{upstream} HTTP/1.1\r\nHost: [::1]\r\n\r\n".encode())
            reply = client.recv(4096)
            self.assertTrue(reply.startswith(b"HTTP/1.1 200"))
            client.sendall(b"ping")
            self.assertEqual(client.recv(4096), b"ECHO:ping")
        time.sleep(0.1)
        opens = [e for e in self.events if e["kind"] == "open"]
        self.assertEqual(opens[0]["lane"], "::1")
        self.assertEqual(opens[0]["note"], "ipv6")

    def test_plain_http_loopback_ipv6(self) -> None:
        srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("::1", 0))
        srv.listen(1)
        upstream = srv.getsockname()[1]
        got = []

        def run():
            try:
                conn, _ = srv.accept()
                with conn:
                    data = conn.recv(4096)
                    got.append(data)
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            except OSError:
                pass
            finally:
                srv.close()

        threading.Thread(target=run, daemon=True).start()
        client = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        with client:
            client.sendall(
                f"GET http://[::1]:{upstream}/hello HTTP/1.1\r\nHost: [::1]\r\nProxy-Connection: keep-alive\r\n\r\n".encode()
            )
            chunks = []
            while True:
                part = client.recv(4096)
                if not part:
                    break
                chunks.append(part)
        response = b"".join(chunks)
        self.assertIn(b"HTTP/1.1 200 OK", response)
        self.assertTrue(response.endswith(b"ok"))
        self.assertEqual(got[0].split(b"\r\n", 1)[0], b"GET /hello HTTP/1.1")

    def test_no_ipv6_failure_logged(self) -> None:
        # "localhost" usually resolves to IPv4 first; with no AAAA at all this
        # must fail like lingling ("no IPv6 address to bind").
        family = socket.AF_INET6 if False else None
        client = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        with client:
            client.sendall(b"CONNECT 127.0.0.1:9 HTTP/1.1\r\n\r\n")
            reply = client.recv(4096)
            self.assertTrue(reply.startswith(b"HTTP/1.1 502"))
        time.sleep(0.1)
        fails = [e for e in self.events if e["kind"] == "fail"]
        self.assertTrue(fails)
        self.assertEqual(fails[0]["note"], "no IPv6 address to bind")


class WatcherTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.db = self.dir / "opencode.db"
        con = sqlite3.connect(self.db)
        con.execute(
            "create table session_message ("
            "id text, session_id text, type text, time_created integer, "
            "time_updated integer, data text)"
        )
        con.commit()
        con.close()
        self.log = EventLog(self.dir / "route.log")
        self.added: list[str] = []
        self.manager = LaneManager(
            PREFIX,
            "wg0",
            self.dir / "route-state.json",
            self.log,
            add_fn=self.added.append,
        )
        self.active = self.manager.init()
        self.proxy = FakeProxy(self.active)
        self.watcher = Watcher(
            self.db,
            self.manager,
            self.proxy,
            self.log,
            soft_cap=100,
            day_cap=200,
            poll=0.1,
            initial_lane=self.active,
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def add_message(self, mid: str, start: int, completed: int | None, *, finish: str = "stop", error: dict | None = None, model: str = "deepseek-v4.1-flash-free") -> None:
        payload = {
            "time": {"created": start},
            "model": {"id": model, "providerID": "opencode"},
            "finish": finish,
        }
        if completed is not None:
            payload["time"]["completed"] = completed
        if error is not None:
            payload["error"] = error
        con = sqlite3.connect(self.db)
        con.execute(
            "insert into session_message values (?,?,?,?,?,?)",
            (mid, "ses_test", "assistant", start, completed or start, json.dumps(payload)),
        )
        con.commit()
        con.close()

    def test_rotates_at_100_before_limit_and_attributes_requests(self) -> None:
        base = state.now_ms() + 10_000
        for i in range(100):
            self.add_message(f"msg_{i}", base + i * 1000, base + i * 1000 + 500)
        self.watcher.poll()
        events = read_events(self.dir / "route.log")
        requests = [e for e in events if e["kind"] == "request"]
        dones = [e for e in events if e["kind"] == "done"]
        switches = [e for e in events if e["kind"] == "switch"]
        self.assertEqual(len(requests), 100)
        self.assertEqual(len(dones), 100)
        self.assertEqual({e["lane"] for e in requests}, {self.active})
        self.assertEqual(len(switches), 1)
        self.assertEqual(switches[0]["lane"], "2a11:6c7:1107:6601::2")
        self.assertEqual(switches[0]["reason"], "soft-cap")
        self.assertEqual(self.proxy.lane, "2a11:6c7:1107:6601::2")
        data = state.load(self.dir / "route-state.json")
        self.assertEqual(data["served"][self.active], 100)
        self.assertEqual(data["spent"], [])
        self.assertEqual(data["active"], "2a11:6c7:1107:6601::2")

        # Request 101 starts after switch -> must be attributed to new lane.
        later = state.now_ms() + 1000
        self.add_message("msg_100", later, later + 300)
        self.watcher.poll()
        events = read_events(self.dir / "route.log")
        req101 = [e for e in events if e["kind"] == "request"][-1]
        self.assertEqual(req101["lane"], "2a11:6c7:1107:6601::2")
        done101 = [e for e in events if e["kind"] == "done"][-1]
        self.assertEqual(done101["lane"], "2a11:6c7:1107:6601::2")

    def test_limit_error_rotates_without_spending_unproven_lane(self) -> None:
        t = state.now_ms() + 10_000
        self.add_message(
            "msg_limit",
            t,
            t + 200,
            finish="error",
            error={"type": "provider.free-limit", "message": "Free usage limit reached"},
        )
        self.watcher.poll()
        events = read_events(self.dir / "route.log")
        limit = [e for e in events if e["kind"] == "limit"]
        switches = [e for e in events if e["kind"] == "switch"]
        self.assertEqual(len(limit), 1)
        self.assertIn("Free usage limit", limit[0]["note"])
        self.assertEqual(len(switches), 1)
        self.assertEqual(switches[0]["reason"], "limit")
        data = state.load(self.dir / "route-state.json")
        # Lane belum pernah melayani request sukses: jangan di-spend permanen.
        self.assertNotIn(self.active, data["spent"])
        self.assertEqual(data["active"], "2a11:6c7:1107:6601::2")
        self.assertEqual(data["served"].get(self.active, 0), 0)

    def test_limit_error_spends_proven_lane_and_rotates(self) -> None:
        t = state.now_ms() + 10_000
        self.add_message("msg_ok", t, t + 100)
        self.watcher.poll()
        self.assertEqual(self.watcher.active, self.active)
        self.assertEqual(self.watcher.served.get(self.active), 1)
        self.add_message(
            "msg_limit",
            t + 2000,
            t + 2200,
            finish="error",
            error={"type": "provider.free-limit", "message": "Free usage limit reached"},
        )
        self.watcher.poll()
        data = state.load(self.dir / "route-state.json")
        self.assertIn(self.active, data["spent"])
        self.assertEqual(data["active"], "2a11:6c7:1107:6601::2")

    def test_day_cap_marks_spent(self) -> None:
        self.watcher.soft_cap = 1000
        self.watcher.day_cap = 2
        t = state.now_ms() + 10_000
        for i in range(2):
            self.add_message(f"m{i}", t + i * 1000, t + i * 1000 + 100)
        self.watcher.poll()
        data = state.load(self.dir / "route-state.json")
        self.assertIn(self.active, data["spent"])
        self.assertEqual(data["active"], "2a11:6c7:1107:6601::2")

    def test_plugin_switch_signal_rotates_lane_and_debounces_bursts(self) -> None:
        switch = self.dir / "switch.jsonl"
        with switch.open("a", encoding="utf-8") as handle:
            # Dua sesi kena limit di lane lama hampir bersamaan -> satu rotasi.
            handle.write(json.dumps({"sessionID": "ses_a", "attempt": 2, "message": "limit A"}) + "\n")
            handle.write(json.dumps({"sessionID": "ses_b", "attempt": 2, "message": "limit B"}) + "\n")
        self.watcher.poll()
        events = read_events(self.dir / "route.log")
        limits = [e for e in events if e["kind"] == "limit"]
        switches = [e for e in events if e["kind"] == "switch"]
        self.assertEqual(len(limits), 1)
        self.assertEqual(limits[0]["lane"], self.active)
        self.assertEqual(limits[0]["source"], "plugin")
        self.assertEqual(len(switches), 1)
        self.assertEqual(switches[0]["reason"], "limit")
        self.assertEqual(self.proxy.lane, "2a11:6c7:1107:6601::2")
        data = state.load(self.dir / "route-state.json")
        # Lane belum terbukti melayani -> rotasi tanpa spend permanen.
        self.assertNotIn(self.active, data["spent"])
        self.assertEqual(data["active"], "2a11:6c7:1107:6601::2")

        # Sinyal berikutnya setelah debounce tidak boleh merotasi lagi sebelum
        # ada request sukses; breaker mencatat wall dan lane tetap.
        self.watcher.last_switch_rotate = -1e9
        with switch.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"sessionID": "ses_a", "attempt": 3, "message": "limit A2"}) + "\n")
        self.watcher.poll()
        events = read_events(self.dir / "route.log")
        switches = [e for e in events if e["kind"] == "switch"]
        walls = [e for e in events if e["kind"] == "wall"]
        self.assertEqual(len(switches), 1)
        self.assertTrue(walls)
        self.assertIn("dihentikan", walls[-1]["note"])
        self.assertEqual(self.proxy.lane, "2a11:6c7:1107:6601::2")

        # Request sukses di lane 6601 mereset breaker dan membuktikan lane.
        t = state.now_ms() + 10_000
        self.add_message("msg_ok_6601", t, t + 100)
        self.watcher.poll()
        self.assertEqual(self.watcher.consecutive_limit_rotations, 0)
        self.assertEqual(self.watcher.served.get("2a11:6c7:1107:6601::2"), 1)
        self.watcher.last_switch_rotate = -1e9
        with switch.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"sessionID": "ses_a", "attempt": 4, "message": "limit A3"}) + "\n")
        self.watcher.poll()
        events = read_events(self.dir / "route.log")
        switches = [e for e in events if e["kind"] == "switch"]
        self.assertEqual(len(switches), 2)
        self.assertEqual(switches[1]["lane"], "2a11:6c7:1107:6602::2")
        self.assertEqual(self.proxy.lane, "2a11:6c7:1107:6602::2")
        data = state.load(self.dir / "route-state.json")
        # Lane 6601 sudah terbukti melayani, jadi kali ini di-spend.
        self.assertIn("2a11:6c7:1107:6601::2", data["spent"])


class OpenCodeEnvTests(unittest.TestCase):
    def test_build_opencode_env_injects_plugin_and_preserves_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            switch = Path(tmp) / "data" / "switch.jsonl"
            base = {
                "HTTP_PROXY": "http://lama:1",
                "NO_PROXY": "example.com",
                "OPENCODE_API_KEY": "paid",
                "OPENCODE_DISABLE_FREE_MODELS": "1",
                "OPENCODE_CONFIG_CONTENT": json.dumps(
                    {"plugins": ["plugin-lain"], "theme": "tetap"}
                ),
            }
            env = cli.build_opencode_env(
                "http://127.0.0.1:8787", base=base, switch_path=switch
            )
            self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:8787")
            self.assertEqual(env["http_proxy"], "http://127.0.0.1:8787")
            self.assertIn("127.0.0.1", env["NO_PROXY"])
            self.assertNotIn("OPENCODE_API_KEY", env)
            self.assertNotIn("OPENCODE_DISABLE_FREE_MODELS", env)
            self.assertEqual(env["LINGLING_SWITCH_FILE"], str(switch))
            self.assertEqual(env["LINGLING_RETRY_DELAY_MS"], "1500")
            self.assertTrue(switch.exists())
            content = json.loads(env["OPENCODE_CONFIG_CONTENT"])
            self.assertEqual(content["theme"], "tetap")
            self.assertIn("plugin-lain", content["plugins"])
            self.assertIn(str(cli.OPENCODE_PLUGIN_DIR), content["plugins"])
            self.assertTrue((cli.OPENCODE_PLUGIN_DIR / "index.ts").is_file())

            # Tanpa config pengguna tetap valid dan plugin masuk.
            env2 = cli.build_opencode_env(
                "http://127.0.0.1:8787", base={}, switch_path=switch
            )
            plugins = json.loads(env2["OPENCODE_CONFIG_CONTENT"])["plugins"]
            self.assertEqual(plugins, [str(cli.OPENCODE_PLUGIN_DIR)])


class OpenCodePluginTests(unittest.TestCase):
    """Uji plugin retry OpenCode dengan provider OpenAI tiruan."""

    def test_free_limit_retries_and_writes_switch_signal(self) -> None:
        try:
            binary = claude.find_opencode_binary()
        except RuntimeError as exc:
            self.skipTest(str(exc))

        primary_failures = [1]
        requests: list[dict] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args) -> None:
                pass

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = {}
                requests.append(body)
                tools = body.get("tools") or []
                if tools and primary_failures[0] > 0:
                    primary_failures[0] -= 1
                    payload = json.dumps(
                        {
                            "error": {
                                "type": "FreeUsageLimitError",
                                "message": "Free usage limit reached. Free models work in OpenCode",
                            }
                        }
                    ).encode()
                    self.send_response(429)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                if not tools:
                    payload = json.dumps(
                        {
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": "Judul",
                                    },
                                    "finish_reason": "stop",
                                }
                            ],
                            "usage": {"prompt_tokens": 5, "completion_tokens": 2},
                        }
                    ).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                payload = (
                    'data: {"choices":[{"delta":{"role":"assistant","content":"HALO_OK"}}]}\n\n'
                    'data: {"choices":[{"delta":{},"finish_reason":"stop"}],'
                    '"usage":{"prompt_tokens":5,"completion_tokens":2}}\n\n'
                    "data: [DONE]\n\n"
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for rel in (".config/opencode", ".local/share", ".cache", ".local/state"):
                    (root / rel).mkdir(parents=True, exist_ok=True)
                switch = root / "data" / "switch.jsonl"
                port = server.server_address[1]
                provider_config = {
                    "providers": {
                        "mock": {
                            "name": "Mock",
                            "package": "@opencode/ai/providers/openai-compatible",
                            "settings": {
                                "baseURL": f"http://127.0.0.1:{port}/v1",
                                "apiKey": "x",
                                "encoding": "none",
                            },
                            "models": {
                                "mock": {
                                    "name": "Mock",
                                    "limit": {"context": 32000, "output": 8000},
                                }
                            },
                        }
                    }
                }
                base_env = {
                    "PATH": os.environ.get("PATH", ""),
                    "HOME": str(root),
                    "XDG_CONFIG_HOME": str(root / ".config"),
                    "XDG_DATA_HOME": str(root / ".local/share"),
                    "XDG_CACHE_HOME": str(root / ".cache"),
                    "XDG_STATE_HOME": str(root / ".local/state"),
                    "OPENCODE_DISABLE_AUTOUPDATE": "1",
                    "OPENCODE_CONFIG_CONTENT": json.dumps(provider_config),
                    "LINGLING_RETRY_DELAY_MS": "250",
                }
                env = cli.build_opencode_env(
                    "http://127.0.0.1:9", base=base_env, switch_path=switch
                )
                proc = subprocess.run(
                    [binary, "run", "--standalone", "--model", "mock/mock", "halo"],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("HALO_OK", proc.stdout)
                primary = [r for r in requests if r.get("tools")]
                self.assertGreaterEqual(len(primary), 2)
                self.assertTrue(switch.exists(), "plugin tidak menulis sinyal switch")
                lines = [
                    json.loads(line)
                    for line in switch.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                self.assertTrue(lines)
                self.assertTrue(lines[0].get("sessionID"))
                self.assertIn("Free usage limit", lines[0].get("message", ""))
        finally:
            server.shutdown()
            server.server_close()


    def test_free_limit_retry_cap_prevents_endless_loop(self) -> None:
        try:
            binary = claude.find_opencode_binary()
        except RuntimeError as exc:
            self.skipTest(str(exc))

        requests: list[dict] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args) -> None:
                pass

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = {}
                requests.append(body)
                if not body.get("tools"):
                    payload = json.dumps(
                        {
                            "choices": [
                                {
                                    "message": {"role": "assistant", "content": "Judul"},
                                    "finish_reason": "stop",
                                }
                            ],
                            "usage": {"prompt_tokens": 5, "completion_tokens": 2},
                        }
                    ).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                payload = json.dumps(
                    {
                        "error": {
                            "type": "FreeUsageLimitError",
                            "message": "Free usage limit reached. Free models work in OpenCode",
                        }
                    }
                ).encode()
                self.send_response(429)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for rel in (".config/opencode", ".local/share", ".cache", ".local/state"):
                    (root / rel).mkdir(parents=True, exist_ok=True)
                switch = root / "data" / "switch.jsonl"
                port = server.server_address[1]
                provider_config = {
                    "providers": {
                        "mock": {
                            "name": "Mock",
                            "package": "@opencode/ai/providers/openai-compatible",
                            "settings": {
                                "baseURL": f"http://127.0.0.1:{port}/v1",
                                "apiKey": "x",
                                "encoding": "none",
                            },
                            "models": {
                                "mock": {
                                    "name": "Mock",
                                    "limit": {"context": 32000, "output": 8000},
                                }
                            },
                        }
                    }
                }
                base_env = {
                    "PATH": os.environ.get("PATH", ""),
                    "HOME": str(root),
                    "XDG_CONFIG_HOME": str(root / ".config"),
                    "XDG_DATA_HOME": str(root / ".local/share"),
                    "XDG_CACHE_HOME": str(root / ".cache"),
                    "XDG_STATE_HOME": str(root / ".local/state"),
                    "OPENCODE_DISABLE_AUTOUPDATE": "1",
                    "OPENCODE_CONFIG_CONTENT": json.dumps(provider_config),
                    "LINGLING_RETRY_DELAY_MS": "250",
                }
                env = cli.build_opencode_env(
                    "http://127.0.0.1:9", base=base_env, switch_path=switch
                )
                proc = subprocess.run(
                    [binary, "run", "--standalone", "--model", "mock/mock", "halo"],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0)
                primary = [r for r in requests if r.get("tools")]
                self.assertEqual(len(primary), 2)
                lines = [
                    json.loads(line)
                    for line in switch.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                self.assertEqual(len(lines), 1)
                self.assertEqual(lines[0].get("attempt"), 2)
        finally:
            server.shutdown()
            server.server_close()


class LauncherTests(unittest.TestCase):
    SESSIONS = [
        {"id": "ses_abc", "title": "Sesi pertama", "updated": 1797673466069},
        {"id": "ses_def", "title": "Sesi kedua", "updated": 1797672858295},
    ]

    def pick_input(self, values):
        queue = iter(values)

        def fake(_prompt):
            return next(queue)

        return fake

    def test_choose_interface(self) -> None:
        err = io.StringIO()
        self.assertEqual(
            launcher.choose_interface(self.pick_input(["1"]), output=err), "tui"
        )
        self.assertEqual(
            launcher.choose_interface(self.pick_input(["2"]), output=err), "mini"
        )
        self.assertEqual(
            launcher.choose_interface(self.pick_input([""]), output=err), "mini"
        )
        self.assertEqual(
            launcher.choose_interface(self.pick_input(["x", "tui"]), output=err),
            "tui",
        )
        self.assertIn("Pilih antarmuka OpenCode", err.getvalue())
        self.assertIn("Pilihan tidak valid", err.getvalue())

    def test_choose_session(self) -> None:
        err = io.StringIO()
        self.assertIsNone(
            launcher.choose_session(self.SESSIONS, self.pick_input(["0"]), output=err)
        )
        self.assertEqual(
            launcher.choose_session(self.SESSIONS, self.pick_input(["2"]), output=err),
            "ses_def",
        )
        self.assertEqual(
            launcher.choose_session(
                self.SESSIONS, self.pick_input(["ses_abc"]), output=err
            ),
            "ses_abc",
        )
        self.assertEqual(
            launcher.choose_session(
                self.SESSIONS, self.pick_input(["9", "1"]), output=err
            ),
            "ses_abc",
        )
        self.assertIn("Sesi pertama", err.getvalue())
        self.assertIn("+ Buat sesi baru", err.getvalue())

    def test_choose_session_empty(self) -> None:
        err = io.StringIO()
        self.assertIsNone(launcher.choose_session([], output=err))
        self.assertIn("membuat sesi baru", err.getvalue())

    def test_build_launch_args(self) -> None:
        self.assertEqual(launcher.build_launch_args("mini", None), ["mini"])
        self.assertEqual(
            launcher.build_launch_args("tui", "ses_abc"),
            ["tui", "--session", "ses_abc"],
        )
        self.assertEqual(
            launcher.build_launch_args(
                launcher.MODE_CLAUDE, model="opencode/big-pickle"
            ),
            [launcher.CLAUDE_SENTINEL, "opencode/big-pickle"],
        )
        self.assertEqual(
            launcher.build_launch_args(launcher.MODE_CLAUDE),
            [launcher.CLAUDE_SENTINEL, launcher.DEFAULT_FREE_MODEL],
        )

    def test_opencode2api_menu_uses_free_model_picker_without_configuration(self) -> None:
        models = ["opencode/deepseek-v4.1-flash-free", "opencode/nemotron-3.5-lightning-free"]
        with mock.patch.dict(os.environ, {"LINGLING_OC2_MODEL": "", "LINGLING_OC2_UPSTREAM": ""}), \
             mock.patch.object(launcher, "choose_interface", return_value=launcher.MODE_CLAUDE_OC2), \
             mock.patch.object(launcher, "find_opencode", return_value="opencode"), \
             mock.patch.object(launcher, "fetch_free_models", return_value=models), \
             mock.patch.object(launcher, "choose_free_model", return_value=models[1]) as picker, \
             contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(launcher.main(), 0)
        picker.assert_called_once_with(models)
        self.assertEqual(out.getvalue().strip(), "__claude_oc2__ opencode/nemotron-3.5-lightning-free")

    def test_choose_interface_claude(self) -> None:
        err = io.StringIO()
        for answer in ("3", "claude", "claude code", "CC"):
            self.assertEqual(
                launcher.choose_interface(self.pick_input([answer]), output=err),
                launcher.MODE_CLAUDE,
            )
        self.assertIn("3) Claude", err.getvalue())

    def test_choose_free_model(self) -> None:
        models = [
            "opencode/big-pickle",
            "opencode/deepseek-v4.1-flash-free",
            "opencode/mimo-v2.6-flash-free",
        ]
        err = io.StringIO()
        self.assertEqual(
            launcher.choose_free_model(models, self.pick_input([""]), output=err),
            "opencode/big-pickle",
        )
        self.assertEqual(
            launcher.choose_free_model(models, self.pick_input(["2"]), output=err),
            "opencode/deepseek-v4.1-flash-free",
        )
        self.assertEqual(
            launcher.choose_free_model(
                models, self.pick_input(["mimo-v2.6-flash-free"]), output=err
            ),
            "opencode/mimo-v2.6-flash-free",
        )
        self.assertEqual(
            launcher.choose_free_model(
                models, self.pick_input(["9", "3"]), output=err
            ),
            "opencode/mimo-v2.6-flash-free",
        )
        self.assertIn("Pilih model gratis OpenCode", err.getvalue())
        self.assertIn("Pilihan tidak valid", err.getvalue())
        self.assertEqual(
            launcher.choose_free_model([], self.pick_input([""]), output=err),
            launcher.FALLBACK_FREE_MODELS[0],
        )

    def test_is_free_model(self) -> None:
        self.assertTrue(launcher.is_free_model("opencode/deepseek-v4.1-flash-free"))
        self.assertTrue(launcher.is_free_model("opencode/big-pickle"))
        self.assertFalse(launcher.is_free_model("opencode/claude-sonnet-5"))
        self.assertFalse(launcher.is_free_model("opencode/gpt-5"))

    def test_fetch_free_models_parses_and_filters(self) -> None:
        output = (
            "\x1b[32mopencode/big-pickle\x1b[0m  stealth\n"
            "opencode/deepseek-v4.1-flash-free   free\n"
            "opencode/claude-sonnet-5   paid\n"
            "opencode/deepseek-v4.1-flash-free duplicate\n"
            "no-slash-model\n"
        )
        with mock.patch.object(
            launcher.subprocess, "run", return_value=subprocess_result(0, output)
        ) as run:
            models = launcher.fetch_free_models("/bin/opencode")
        self.assertEqual(
            models,
            [
                "opencode/big-pickle",
                "opencode/deepseek-v4.1-flash-free",
            ],
        )
        args = run.call_args.args[0]
        self.assertEqual(args, ["/bin/opencode", "--standalone", "models"])

    def test_fetch_free_models_fallback(self) -> None:
        with mock.patch.object(
            launcher.subprocess, "run", return_value=subprocess_result(1, "")
        ):
            self.assertEqual(
                launcher.fetch_free_models("/bin/opencode"),
                launcher.FALLBACK_FREE_MODELS,
            )
        with mock.patch.object(
            launcher.subprocess, "run", side_effect=OSError("missing")
        ):
            self.assertEqual(
                launcher.fetch_free_models("/bin/opencode"),
                launcher.FALLBACK_FREE_MODELS,
            )
        with mock.patch.object(
            launcher.subprocess, "run", return_value=subprocess_result(0, "")
        ):
            self.assertEqual(
                launcher.fetch_free_models("/bin/opencode"),
                launcher.FALLBACK_FREE_MODELS,
            )

    def test_fetch_sessions_parses_json(self) -> None:
        payload = [
            {"id": "ses_1", "title": "Satu", "updated": 1},
            {"title": "tanpa id"},
            "bukan objek",
        ]
        proc = subprocess_result(0, json.dumps(payload))
        with mock.patch.object(launcher.subprocess, "run", return_value=proc) as run:
            rows = launcher.fetch_sessions("/bin/opencode", limit=5)
        self.assertEqual([row["id"] for row in rows], ["ses_1"])
        args = run.call_args.args[0]
        self.assertEqual(args[:4], ["/bin/opencode", "--standalone", "session", "list"])
        self.assertIn("--format", args)
        self.assertIn("--max-count", args)
        self.assertEqual(args[-1], "5")

    def test_fetch_sessions_handles_failure(self) -> None:
        with mock.patch.object(
            launcher.subprocess, "run", return_value=subprocess_result(1, "")
        ):
            self.assertEqual(launcher.fetch_sessions("/bin/opencode"), [])
        with mock.patch.object(
            launcher.subprocess, "run", return_value=subprocess_result(0, "not json")
        ):
            self.assertEqual(launcher.fetch_sessions("/bin/opencode"), [])

    def test_build_opencode_command_tui_and_mini(self) -> None:
        self.assertEqual(
            build_opencode_command("/bin/opencode", []),
            ["/bin/opencode", "--standalone", "mini"],
        )
        self.assertEqual(
            build_opencode_command("/bin/opencode", ["mini", "--session", "ses_abc"]),
            ["/bin/opencode", "--standalone", "mini", "--session", "ses_abc"],
        )
        self.assertEqual(
            build_opencode_command("/bin/opencode", ["tui"]),
            ["/bin/opencode", "--standalone"],
        )
        self.assertEqual(
            build_opencode_command("/bin/opencode", ["tui", "--session", "ses_abc"]),
            ["/bin/opencode", "--standalone", "--session", "ses_abc"],
        )

    def test_lingling_menu_output_is_shell_quoted(self) -> None:
        self.assertEqual(
            launcher.build_launch_args("tui", "ses_abc"),
            ["tui", "--session", "ses_abc"],
        )
        import shlex

        self.assertEqual(
            shlex.split(shlex.join(["tui", "--session", "ses_abc"])),
            ["tui", "--session", "ses_abc"],
        )


class ClaudeStackTests(unittest.TestCase):
    def make_settings(self, tmp: Path):
        data = tmp / "data"
        data.mkdir()
        return claude.Settings(
            prefix=PREFIX,
            interface="wg0",
            proxy_host="127.0.0.1",
            proxy_port=8787,
            soft_cap=100,
            day_cap=200,
            watch_poll=0.5,
            host_offset=2,
            data=data,
            route_log=data / "route.log",
            state_path=data / "route-state.json",
            session_path=data / "session.json",
            opencode_db=data / "opencode.db",
            wg_helper="/usr/local/lib/lingling-wsl/wg-lane",
            prefix_file="/etc/lingling-wsl/prefix",
        )

    def test_command_and_env_model_and_no_proxy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self.make_settings(Path(tmp))
            stack = claude.ClaudeStack(
                settings,
                "opencode/big-pickle",
                "http://127.0.0.1:8787",
                ["--print", "hi"],
            )
            stack.claude_bin = "/home/test/.local/bin/claude"
            stack.port = 9999
            self.assertEqual(
                stack.command, ["/home/test/.local/bin/claude", "--print", "hi"]
            )
            with mock.patch.dict(
                os.environ,
                {
                    "ANTHROPIC_AUTH_TOKEN": "token-lama",
                    "ANTHROPIC_CUSTOM_HEADERS": "x: y",
                    "CLAUDE_CODE_USE_BEDROCK": "1",
                    "NO_PROXY": "example.com",
                    "CLAUDE_CODE_MAX_CONTEXT_TOKENS": "",
                },
                clear=False,
            ):
                env = stack.env
            self.assertEqual(env["ANTHROPIC_BASE_URL"], "http://127.0.0.1:9999")
            self.assertEqual(env["ANTHROPIC_API_KEY"], "sk-ant-api03-lingling-local")
            for key in (
                "ANTHROPIC_MODEL",
                "ANTHROPIC_DEFAULT_OPUS_MODEL",
                "ANTHROPIC_DEFAULT_SONNET_MODEL",
                "ANTHROPIC_DEFAULT_HAIKU_MODEL",
                "ANTHROPIC_SMALL_FAST_MODEL",
            ):
                self.assertEqual(env[key], "opencode/big-pickle")
            self.assertNotIn("ANTHROPIC_AUTH_TOKEN", env)
            self.assertNotIn("ANTHROPIC_CUSTOM_HEADERS", env)
            self.assertNotIn("CLAUDE_CODE_USE_BEDROCK", env)
            self.assertEqual(
                env["CLAUDE_CODE_MAX_CONTEXT_TOKENS"], "71600"
            )
            self.assertIn("localhost", env["NO_PROXY"])
            self.assertIn("127.0.0.1", env["NO_PROXY"])
            self.assertIn("::1", env["NO_PROXY"])
            self.assertIn("example.com", env["NO_PROXY"])
            self.assertEqual(env["NO_PROXY"], env["no_proxy"])
            self.assertEqual(env["CLAUDE_CODE_MAX_OUTPUT_TOKENS"], "32000")


class Opencode2ApiTests(unittest.TestCase):
    def test_default_upstream_uses_official_endpoint(self) -> None:
        binary = Path(os.environ.get("LINGLING_OC2_BINARY", str(ROOT / "bin" / "opencode2api-serve")))
        if not binary.is_file():
            self.skipTest("opencode2api-serve not installed")
        with mock.patch.dict(os.environ, {"LINGLING_CLAUDE_BRIDGE": "opencode2api", "LINGLING_OC2_BINARY": str(binary), "LINGLING_OC2_UPSTREAM": ""}):
            stack = claude.ClaudeStack(None, "opencode/deepseek-v4.1-flash-free", "http://127.0.0.1:8787")
            try:
                command, _ = stack._opencode2api_command({})
                self.assertEqual(command[command.index("--upstream-base-url") + 1], claude.OC2_DEFAULT_UPSTREAM)
                self.assertEqual(command[command.index("--model") + 1], "opencode/deepseek-v4.1-flash-free")
            finally:
                stack.stop()

    def test_opencode2api_command_enables_free_compat_env(self) -> None:
        binary = Path(os.environ.get("LINGLING_OC2_BINARY", str(ROOT / "bin" / "opencode2api-serve")))
        if not binary.is_file():
            self.skipTest("opencode2api-serve not installed")
        with mock.patch.dict(os.environ, {
            "LINGLING_CLAUDE_BRIDGE": "opencode2api",
            "LINGLING_OC2_BINARY": str(binary),
            "LINGLING_OC2_UPSTREAM": "",
            "LINGLING_OC2_API_KEY": "",
        }):
            stack = claude.ClaudeStack(None, "opencode/deepseek-v4.1-flash-free", "http://127.0.0.1:8787")
            try:
                env: dict[str, str] = {}
                stack._opencode2api_command(env)
                self.assertEqual(env["LINGLING_OC2_FREE_COMPAT"], "1")
                self.assertEqual(env["LINGLING_PROJECT_ID"], claude.hashlib.sha1(os.getcwd().encode()).hexdigest())
                self.assertTrue(env["LINGLING_OPENCODE_VERSION"])
                self.assertIn("lingling-rotate", env["LINGLING_ROTATE_BIN"])
                self.assertEqual(env["LINGLING_OC2_MAX_ROTATIONS"], "1")
                self.assertNotIn("OPENCODE_UPSTREAM_API_KEY", env)
            finally:
                stack.stop()

    def test_menu_and_proxy_preserve_large_tool_results(self) -> None:
        binary = Path(os.environ.get("LINGLING_OC2_BINARY", str(ROOT / "bin" / "opencode2api-serve")))
        if not binary.is_file():
            self.skipTest("opencode2api-serve not installed")
        self.assertEqual(launcher.choose_interface(lambda _prompt: "4", output=io.StringIO()), launcher.MODE_CLAUDE_OC2)
        self.assertEqual(launcher.build_launch_args(launcher.MODE_CLAUDE_OC2, model="test-model"), [launcher.CLAUDE_OC2_SENTINEL, "test-model"])
        received = []

        class ProxyHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                received.append((self.path, body))
                chunks = [
                    {"id": "chatcmpl-test", "choices": [{"index": 0, "delta": {"reasoning_content": "Need to edit."}}]},
                    {"id": "chatcmpl-test", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "call_edit", "type": "function", "function": {"name": "Edit", "arguments": '{"file_path":"/tmp/a","old_string":"before","new_string":"after"}'}}]}}]},
                    {"id": "chatcmpl-test", "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}], "usage": {"prompt_tokens": 65000, "completion_tokens": 20}},
                ]
                response = ("".join("data: " + json.dumps(chunk) + "\n\n" for chunk in chunks) + "data: [DONE]\n\n").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(response)))
                self.end_headers()
                self.wfile.write(response)

        proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
        thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {
                "LINGLING_CLAUDE_BRIDGE": "opencode2api",
                "LINGLING_OC2_BINARY": str(binary),
                "LINGLING_OC2_UPSTREAM": "http://model.example.invalid/v1",
                "LINGLING_OC2_API_KEY": "",
                "LINGLING_OC2_CONTEXT_TOKENS": "1000000",
                "LINGLING_OC2_MAX_INPUT_CHARS": "1000000",
                "CLAUDE_CODE_MAX_CONTEXT_TOKENS": "",
            }):
                stack = claude.ClaudeStack(None, "test-model", f"http://127.0.0.1:{proxy.server_port}")
                stack.log_path = Path(tmp) / "bridge.log"
                large = "head\n" + "middle code line\n" * 14000 + "tail"
                fresh = "before\nexact fresh content\n"
                body = {
                    "model": "test-model", "stream": True, "max_tokens": 1024,
                    "thinking": {"type": "enabled", "budget_tokens": 1024},
                    "messages": [
                        {"role": "user", "content": "Fix the failing test"},
                        {"role": "assistant", "content": [{"type": "thinking", "thinking": "read both files", "signature": "sig"},
                            {"type": "tool_use", "id": "a", "name": "Read", "input": {"file_path": "/tmp/a"}},
                            {"type": "tool_use", "id": "b", "name": "Read", "input": {"file_path": "/tmp/b"}}]},
                        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a", "content": large},
                            {"type": "tool_result", "tool_use_id": "b", "content": fresh}]},
                    ],
                    "tools": [{"name": "Edit", "description": "Edit file", "input_schema": {"type": "object", "properties": {"file_path": {"type": "string"}, "old_string": {"type": "string"}, "new_string": {"type": "string"}}}}],
                }
                try:
                    stack.start()
                    self.assertIsNotNone(stack.relay_proc)
                    self.assertIsNone(stack.relay_proc.poll())
                    self.assertEqual(stack.env["CLAUDE_CODE_MAX_CONTEXT_TOKENS"], "1000000")
                    conn = http.client.HTTPConnection("127.0.0.1", stack.port, timeout=30)
                    conn.request("POST", "/v1/messages", json.dumps(body), headers={"Content-Type": "application/json", "x-api-key": stack.env["ANTHROPIC_API_KEY"], "anthropic-version": "2023-06-01"})
                    response = conn.getresponse()
                    data = response.read().decode()
                    self.assertEqual(response.status, 200, data[:1000])
                    conn.close()
                    self.assertIn("tool_use", data)
                    self.assertIn("Edit", data)
                    self.assertIn("thinking", data)
                    self.assertEqual(len(received), 1)
                    path, forwarded = received[0]
                    self.assertEqual(path, "http://model.example.invalid/v1/chat/completions")
                    results = [m["content"] for m in forwarded["messages"] if m["role"] == "tool"]
                    self.assertEqual(results, [large, fresh])
                    assistant = next(m for m in forwarded["messages"] if m["role"] == "assistant")
                    self.assertEqual(assistant.get("reasoning_content"), "read both files")
                finally:
                    stack.stop()
                    self.assertIsNone(stack.relay_proc)
        finally:
            proxy.shutdown()
            proxy.server_close()
            thread.join(timeout=2)

    def test_opencode2api_relay_rotates_lane_on_429(self) -> None:
        binary = Path(os.environ.get("LINGLING_OC2_BINARY", str(ROOT / "bin" / "opencode2api-serve")))
        if not binary.is_file():
            self.skipTest("opencode2api-serve not installed")
        received = []

        class ProxyHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                received.append((self.path, body))
                if len(received) == 1:
                    payload = json.dumps({
                        "error": {"message": "FreeUsageLimitError", "type": "rate_limit_error"}
                    }).encode()
                    self.send_response(429)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                chunks = [
                    {"id": "chatcmpl-test", "choices": [{"index": 0, "delta": {"content": "ok"}}]},
                    {"id": "chatcmpl-test", "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                     "usage": {"prompt_tokens": 10, "completion_tokens": 1}},
                ]
                payload = ("".join("data: " + json.dumps(chunk) + "\n\n" for chunk in chunks) + "data: [DONE]\n\n").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
        thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                state_path = root / "route-state.json"
                marker = root / "rotate-args.jsonl"
                state_path.write_text(json.dumps({
                    "reset": "2099-01-01", "spent": [], "served": {"lane-a": 1},
                    "last": "lane-a", "active": "lane-a", "active_since": None,
                }))
                rotate = root / "fake-rotate"
                rotate.write_text(
                    "#!/usr/bin/env python3\n"
                    "import json, os, sys\n"
                    "with open(os.environ['ROTATE_MARKER'], 'a') as f:\n"
                    "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                    "p = os.environ['LINGLING_STATE_PATH']\n"
                    "data = json.load(open(p))\n"
                    "data['spent'] = sorted(set(data.get('spent', []) + ['lane-a']))\n"
                    "data['active'] = 'lane-b'\n"
                    "data['last'] = 'lane-b'\n"
                    "json.dump(data, open(p, 'w'))\n"
                )
                rotate.chmod(0o755)
                with mock.patch.dict(os.environ, {
                    "LINGLING_CLAUDE_BRIDGE": "opencode2api",
                    "LINGLING_OC2_BINARY": str(binary),
                    "LINGLING_OC2_UPSTREAM": "http://model.example.invalid/v1",
                    "LINGLING_OC2_API_KEY": "",
                    "LINGLING_OC2_CONTEXT_TOKENS": "1000000",
                    "LINGLING_STATE_PATH": str(state_path),
                    "LINGLING_ROTATE_BIN": str(rotate),
                    "LINGLING_ROTATE_SYNC_MS": "0",
                    "LINGLING_OC2_MAX_ROTATIONS": "1",
                    "ROTATE_MARKER": str(marker),
                    "CLAUDE_CODE_MAX_CONTEXT_TOKENS": "",
                }):
                    stack = claude.ClaudeStack(None, "test-model", f"http://127.0.0.1:{proxy.server_port}")
                    stack.log_path = root / "bridge.log"
                    body = {
                        "model": "test-model", "stream": True, "max_tokens": 64,
                        "messages": [{"role": "user", "content": "hello"}],
                    }
                    try:
                        stack.start()
                        conn = http.client.HTTPConnection("127.0.0.1", stack.port, timeout=30)
                        conn.request("POST", "/v1/messages", json.dumps(body), headers={
                            "Content-Type": "application/json",
                            "x-api-key": stack.env["ANTHROPIC_API_KEY"],
                            "anthropic-version": "2023-06-01",
                        })
                        response = conn.getresponse()
                        data = response.read().decode()
                        conn.close()
                        self.assertEqual(response.status, 200, data[:1000])
                        self.assertEqual(len(received), 2)
                        calls = [json.loads(line) for line in marker.read_text().splitlines() if line.strip()]
                        self.assertEqual(len(calls), 1)
                        self.assertIn("next", calls[0])
                        self.assertIn("--spend", calls[0])
                        self.assertIn("opencode2api-limit", calls[0])
                    finally:
                        stack.stop()
                        self.assertIsNone(stack.relay_proc)
        finally:
            proxy.shutdown()
            proxy.server_close()
            thread.join(timeout=2)


class ShutdownTests(unittest.TestCase):
    def make_settings(self, tmp: Path) -> claude.Settings:
        data = tmp / "data"
        data.mkdir()
        return claude.Settings(
            prefix=PREFIX,
            interface="wg0",
            proxy_host="127.0.0.1",
            proxy_port=8787,
            soft_cap=100,
            day_cap=200,
            watch_poll=0.5,
            host_offset=2,
            data=data,
            route_log=data / "route.log",
            state_path=data / "route-state.json",
            session_path=data / "session.json",
            opencode_db=data / "opencode.db",
            wg_helper="/usr/local/lib/lingling-wsl/wg-lane",
            prefix_file="/etc/lingling-wsl/prefix",
        )

    def test_run_session_sigint_stops_cleanly_without_lane_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings = self.make_settings(Path(tmp))
            flags = {"proxy": False, "watcher": False, "stack": False}

            class FakeProxy:
                def __init__(self, host, port, lane, emit):
                    self.url = f"http://{host}:{port}"

                def start(self):
                    pass

                def stop(self):
                    flags["proxy"] = True

            class FakeWatcher:
                def __init__(self, *args, **kwargs):
                    self.active = kwargs.get("initial_lane", "laneA")

                def start(self):
                    pass

                def stop(self):
                    flags["watcher"] = True

            class FakeStack:
                def __init__(self, settings, model, url, extra):
                    self.model = model
                    self.port = 9999
                    self.command = ["claude", *extra]
                    self.env = {}

                def start(self):
                    pass

                def stop(self):
                    flags["stack"] = True

            class FakeChild:
                def __init__(self):
                    self.returncode = None
                    self.terminated = False

                def poll(self):
                    return self.returncode

                def terminate(self):
                    self.terminated = True
                    self.returncode = -15

                def wait(self, timeout=None):
                    if self.returncode is None:
                        time.sleep(0.02)
                        self.returncode = 0
                    return self.returncode

                def kill(self):
                    self.returncode = -9

            child = FakeChild()
            fake_manager = mock.Mock()
            fake_manager.ensure_active.return_value = "laneA"
            fake_manager.pool = list(range(256))
            out = io.StringIO()
            err = io.StringIO()
            timer = threading.Timer(0.15, lambda: os.kill(os.getpid(), signal.SIGINT))
            timer.start()
            try:
                with mock.patch.object(cli, "interface_up", return_value=True), \
                    mock.patch.object(cli, "_manager", return_value=fake_manager), \
                    mock.patch.object(cli, "Proxy", FakeProxy), \
                    mock.patch.object(cli, "Watcher", FakeWatcher), \
                    mock.patch.object(cli, "ClaudeStack", FakeStack), \
                    mock.patch.object(cli.subprocess, "Popen", return_value=child), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = cli.run_session(
                        settings,
                        True,
                        [cli.CLAUDE_SENTINEL, "opencode/test-free", "--print", "hi"],
                    )
            finally:
                timer.cancel()
            self.assertEqual(code, 130)
            self.assertTrue(child.terminated)
            self.assertTrue(flags["proxy"])
            self.assertTrue(flags["watcher"])
            self.assertTrue(flags["stack"])
            text = (out.getvalue() + err.getvalue()).lower()
            self.assertNotIn("wg0 belum aktif", text)
            self.assertNotIn("lane habis", text)
            self.assertNotIn("semua lane", text)
            self.assertNotIn("spent=", text)

    def test_run_claude_stack_keyboardinterrupt_is_clean_cancel(self) -> None:
        flags = {"stopped": False}

        class FakeStack:
            def __init__(self, settings, model, proxy_url, claude_args):
                self.model = model
                self.port = 9998
                self.command = ["claude", *(claude_args or [])]
                self.env = {}

            def start(self):
                pass

            def stop(self):
                flags["stopped"] = True

        class FakeChild:
            def __init__(self):
                self.calls = 0
                self.terminated = False

            def wait(self, timeout=None):
                self.calls += 1
                if self.calls == 1:
                    raise KeyboardInterrupt
                return -15

            def terminate(self):
                self.terminated = True

        child = FakeChild()
        err = io.StringIO()
        with mock.patch.object(claude, "ClaudeStack", FakeStack), \
            mock.patch.object(claude.subprocess, "Popen", return_value=child), \
            contextlib.redirect_stderr(err):
            code = claude.run_claude_stack(
                None, "opencode/test-free", "http://127.0.0.1:8787", ["--print", "hi"]
            )
        self.assertEqual(code, 130)
        self.assertTrue(child.terminated)
        self.assertTrue(flags["stopped"])
        text = err.getvalue().lower()
        self.assertNotIn("wg0", text)
        self.assertNotIn("semua lane", text)


class BridgeTests(unittest.TestCase):
    """Uji bridge dengan upstream OpenAI tiruan (butuh runtime Bun/OpenCode)."""

    def setUp(self) -> None:
        try:
            self.runtime, self.runtime_env = claude._find_bridge_runtime()
        except RuntimeError as exc:
            self.skipTest(str(exc))
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.proc = None
        self.server = None
        self.requests: list[dict] = []
        self.rotations = []
        self.state_path = self.dir / "route-state.json"
        self.state_path.write_text(
            json.dumps({"active": "laneA", "spent": [], "served": {}}),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3)
                except Exception:
                    self.proc.kill()
            if self.proc.stdout is not None:
                self.proc.stdout.close()
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        self.tmp.cleanup()

    def start_mock(self, responder) -> int:
        requests = self.requests

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length)
                if (self.headers.get("Content-Encoding") or "").lower() == "gzip":
                    raw = gzip.decompress(raw)
                body = json.loads(raw.decode("utf-8"))
                requests.append(body)
                result = responder(len(requests), body, self.headers)
                status, headers, payload = result
                try:
                    self.send_response(status)
                    for key, value in headers.items():
                        self.send_header(key, value)
                    if isinstance(payload, str):
                        payload = payload.encode("utf-8")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                except OSError:
                    pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return port

    def free_port(self) -> int:
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        return port

    def start_bridge(self, upstream_port: int, extra_env: dict | None = None) -> None:
        port = self.free_port()
        env = dict(os.environ)
        env.update(self.runtime_env)
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            env.pop(key, None)
        env.update(
            {
                "LINGLING_BRIDGE_PORT": str(port),
                "LINGLING_BRIDGE_MODEL": "opencode/test-free",
                "LINGLING_BRIDGE_UPSTREAM": f"http://127.0.0.1:{upstream_port}/v1/chat/completions",
                "LINGLING_BRIDGE_PROXY": "",
                "LINGLING_STATE_PATH": str(self.state_path),
                "LINGLING_ROTATE_SYNC_MS": "40",
                "LINGLING_BRIDGE_MAX_ROTATIONS": "1",
            }
        )
        if extra_env:
            env.update(extra_env)
        proc = subprocess.Popen(
            [self.runtime, str(claude.BRIDGE_SCRIPT)],
            cwd=str(ROOT),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        self.proc = proc
        self.bridge_port = port
        deadline = time.time() + 8
        while time.time() < deadline:
            if proc.poll() is not None:
                output = proc.stdout.read().decode("utf-8", "replace")
                self.fail(f"bridge berhenti: {output}")
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=0.5)
                conn.request("GET", "/health")
                resp = conn.getresponse()
                resp.read()
                conn.close()
                if resp.status == 200:
                    return
            except OSError:
                time.sleep(0.05)
        self.fail("bridge tidak siap")

    def post_messages(self, body: dict) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.bridge_port, timeout=20)
        conn.request(
            "POST",
            "/v1/messages",
            body=json.dumps(body),
            headers={"content-type": "application/json"},
        )
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, data

    def parse_sse(self, data: bytes) -> list[tuple[str, dict]]:
        events = []
        for block in data.decode("utf-8").split("\n\n"):
            event = None
            payload = None
            for line in block.splitlines():
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:"):
                    payload = json.loads(line[5:].strip())
            if event and payload is not None:
                events.append((event, payload))
        return events

    def test_reasoning_round_trip_in_streaming_and_nonstreaming(self) -> None:
        def responder(_count, _body, _headers):
            chunks = [
                {"choices": [{"delta": {"reasoning_content": "inspect source"}}]},
                {"choices": [{"delta": {"reasoning_content": " then edit"}}]},
                {"choices": [{"delta": {"content": "ready"}}]},
                {"choices": [{"delta": {}, "finish_reason": "stop"}]},
            ]
            data = "".join(f"data: {json.dumps(chunk)}\n\n" for chunk in chunks) + "data: [DONE]\n\n"
            return 200, {"Content-Type": "text/event-stream"}, data

        self.start_bridge(self.start_mock(responder))
        body = {"model": "test-model", "max_tokens": 128, "messages": [
            {"role": "user", "content": "fix test"},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "previous reasoning"},
                {"type": "tool_use", "id": "call_read", "name": "Read", "input": {"file_path": "/tmp/a"}},
            ]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "call_read", "content": "source code"}]},
        ]}
        status, data = self.post_messages({**body, "stream": True})
        self.assertEqual(status, 200, data[:500])
        events = self.parse_sse(data)
        blocks = [ev["content_block"]["type"] for name, ev in events if name == "content_block_start"]
        self.assertEqual(blocks, ["thinking", "text"])
        thinking = "".join(ev["delta"]["thinking"] for name, ev in events if name == "content_block_delta" and ev["delta"]["type"] == "thinking_delta")
        self.assertEqual(thinking, "inspect source then edit")
        status, data = self.post_messages({**body, "stream": False})
        self.assertEqual(status, 200, data[:500])
        self.assertEqual(json.loads(data)["content"], [
            {"type": "thinking", "thinking": "inspect source then edit"},
            {"type": "text", "text": "ready"},
        ])
        for request in self.requests:
            assistant = next(m for m in request["messages"] if m["role"] == "assistant")
            self.assertEqual(assistant["reasoning_content"], "previous reasoning")

    def test_streaming_system_tools_and_tool_use_mapping(self) -> None:
        def responder(_count, _body, _headers):
            chunks = [
                {"choices": [{"delta": {"content": "hello"}}]},
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_1",
                                        "function": {
                                            "name": "read",
                                            "arguments": '{"path":"/tmp/a.txt",',
                                        },
                                    }
                                ]
                            }
                        }
                    ]
                },
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "function": {"arguments": '"offset":2}'},
                                    }
                                ]
                            }
                        }
                    ]
                },
                {
                    "choices": [{"delta": {}, "finish_reason": "tool_calls"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                },
            ]
            payload = "".join(
                f"data: {json.dumps(chunk)}\n\n" for chunk in chunks
            ) + "data: [DONE]\n\n"
            return (
                200,
                {"Content-Type": "text/event-stream"},
                payload,
            )

        port = self.start_mock(responder)
        self.start_bridge(port)
        body = {
            "model": "opencode/test-free",
            "stream": True,
            "max_tokens": 128,
            "system": [
                {
                    "type": "text",
                    "text": "You are Claude Code, Anthropic's official CLI for Claude.",
                }
            ],
            "messages": [
                {
                    "role": "user",
                    "content": [{"type": "text", "text": "halo"}],
                },
                {
                    "role": "system",
                    "content": [{"type": "text", "text": "env info"}],
                },
            ],
            "tools": [
                {
                    "name": "Read",
                    "description": "Read a file",
                    "input_schema": {
                        "type": "object",
                        "properties": {
                            "file_path": {"type": "string"},
                            "offset": {"type": "integer"},
                        },
                        "required": ["file_path"],
                    },
                },
                {
                    "name": "Edit",
                    "description": "Edit a file",
                    "input_schema": {
                        "type": "object",
                        "properties": {
                            "file_path": {"type": "string"},
                            "old_string": {"type": "string"},
                            "new_string": {"type": "string"},
                        },
                        "required": ["file_path", "old_string", "new_string"],
                    },
                },
            ],
        }
        status, data = self.post_messages(body)
        self.assertEqual(status, 200, data[:500])
        upstream = self.requests[-1]
        self.assertEqual(upstream["model"], "test-free")
        system = upstream["messages"][0]
        self.assertEqual(system["role"], "system")
        self.assertTrue(
            system["content"].startswith(
                "You are an AI agent running in OpenCode."
            )
        )
        self.assertIn("You are Claude Code", system["content"])
        self.assertTrue(
            all(m["role"] != "system" for m in upstream["messages"][1:])
        )
        tools = {t["function"]["name"]: t["function"] for t in upstream["tools"]}
        self.assertEqual(set(tools), {"read", "edit"})
        self.assertEqual(
            list(tools["read"]["parameters"]["properties"]), ["path", "offset"]
        )
        self.assertEqual(tools["read"]["parameters"]["required"], ["path"])
        self.assertEqual(
            list(tools["edit"]["parameters"]["properties"]),
            ["path", "old_text", "new_text"],
        )
        self.assertEqual(
            tools["edit"]["parameters"]["required"],
            ["path", "old_text", "new_text"],
        )

        events = self.parse_sse(data)
        self.assertEqual(events[0][0], "message_start")
        text = "".join(
            ev["delta"]["text"]
            for name, ev in events
            if name == "content_block_delta" and ev["delta"].get("type") == "text_delta"
        )
        self.assertEqual(text, "hello")
        starts = [
            ev["content_block"]
            for name, ev in events
            if name == "content_block_start"
            and ev["content_block"].get("type") == "tool_use"
        ]
        self.assertEqual(len(starts), 1)
        self.assertEqual(starts[0]["name"], "Read")
        self.assertEqual(starts[0]["id"], "call_1")
        input_delta = "".join(
            ev["delta"]["partial_json"]
            for name, ev in events
            if name == "content_block_delta"
            and ev["delta"].get("type") == "input_json_delta"
        )
        self.assertEqual(json.loads(input_delta), {"file_path": "/tmp/a.txt", "offset": 2})
        message_delta = [ev for name, ev in events if name == "message_delta"][-1]
        self.assertEqual(message_delta["delta"]["stop_reason"], "tool_use")

    def test_nonstreaming_tool_choice_history_and_input_mapping(self) -> None:
        def responder(_count, _body, _headers):
            payload = {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "done",
                            "tool_calls": [
                                {
                                    "id": "call_2",
                                    "type": "function",
                                    "function": {
                                        "name": "edit",
                                        "arguments": json.dumps(
                                            {
                                                "path": "/tmp/x",
                                                "old_text": "a",
                                                "new_text": "b",
                                            }
                                        ),
                                    },
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {"prompt_tokens": 12, "completion_tokens": 6},
            }
            return (200, {"Content-Type": "application/json"}, json.dumps(payload))

        port = self.start_mock(responder)
        self.start_bridge(port)
        body = {
            "model": "opencode/test-free",
            "stream": False,
            "max_tokens": 128,
            "messages": [
                {"role": "user", "content": "tolong edit"},
                {
                    "role": "assistant",
                    "content": [
                        {"type": "text", "text": "siap"},
                        {
                            "type": "tool_use",
                            "id": "call_1",
                            "name": "Read",
                            "input": {"file_path": "/tmp/x"},
                        },
                    ],
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "call_1",
                            "content": "isi file",
                        }
                    ],
                },
            ],
            "tools": [
                {
                    "name": "Read",
                    "description": "Read a file",
                    "input_schema": {
                        "type": "object",
                        "properties": {"file_path": {"type": "string"}},
                    },
                },
                {
                    "name": "Edit",
                    "description": "Edit a file",
                    "input_schema": {
                        "type": "object",
                        "properties": {
                            "file_path": {"type": "string"},
                            "old_string": {"type": "string"},
                            "new_string": {"type": "string"},
                        },
                    },
                },
            ],
            "tool_choice": {"type": "tool", "name": "Edit"},
        }
        status, data = self.post_messages(body)
        self.assertEqual(status, 200, data[:500])
        upstream = self.requests[-1]
        self.assertEqual(
            upstream["tool_choice"],
            {"type": "function", "function": {"name": "edit"}},
        )
        assistant_hist = [m for m in upstream["messages"] if m["role"] == "assistant"]
        self.assertEqual(
            assistant_hist[0]["tool_calls"][0]["function"]["name"], "read"
        )
        result = json.loads(data)
        self.assertEqual(result["stop_reason"], "tool_use")
        self.assertEqual(result["content"][0], {"type": "text", "text": "done"})
        tool = result["content"][1]
        self.assertEqual(tool["type"], "tool_use")
        self.assertEqual(tool["name"], "Edit")
        self.assertEqual(
            tool["input"],
            {"file_path": "/tmp/x", "old_string": "a", "new_string": "b"},
        )

    def test_upstream_always_streams_and_valid_opencode_session_id(self) -> None:
        seen_headers: list[dict] = []

        def responder(_count, _body, headers):
            seen_headers.append(dict(headers))
            chunks = [
                {"choices": [{"delta": {"content": "done"}}]},
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_2",
                                        "function": {
                                            "name": "edit",
                                            "arguments": '{"path":"/tmp/x","old_',
                                        },
                                    }
                                ]
                            }
                        }
                    ]
                },
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "function": {
                                            "arguments": 'text":"a","new_text":"b"}'
                                        },
                                    }
                                ]
                            }
                        }
                    ]
                },
                {
                    "choices": [{"delta": {}, "finish_reason": "tool_calls"}],
                    "usage": {"prompt_tokens": 12, "completion_tokens": 6},
                },
            ]
            payload = "".join(
                f"data: {json.dumps(chunk)}\n\n" for chunk in chunks
            ) + "data: [DONE]\n\n"
            return (200, {"Content-Type": "text/event-stream"}, payload)

        port = self.start_mock(responder)
        self.start_bridge(port)
        body = {
            "model": "opencode/test-free",
            "stream": False,
            "max_tokens": 128,
            "messages": [{"role": "user", "content": "tolong edit"}],
            "tools": [
                {
                    "name": "Edit",
                    "description": "Edit a file",
                    "input_schema": {
                        "type": "object",
                        "properties": {
                            "file_path": {"type": "string"},
                            "old_string": {"type": "string"},
                            "new_string": {"type": "string"},
                        },
                    },
                }
            ],
            "tool_choice": {"type": "tool", "name": "Edit"},
        }
        status, data = self.post_messages(body)
        self.assertEqual(status, 200, data[:500])
        upstream = self.requests[-1]
        # Gateway menolak stream:false (429), jadi upstream harus selalu stream.
        self.assertIs(upstream["stream"], True)
        self.assertEqual(upstream["stream_options"], {"include_usage": True})
        # Request non-streaming klien tetap dirakit dari SSE upstream.
        result = json.loads(data)
        self.assertEqual(result["content"][0], {"type": "text", "text": "done"})
        tool = result["content"][1]
        self.assertEqual(tool["type"], "tool_use")
        self.assertEqual(tool["name"], "Edit")
        self.assertEqual(
            tool["input"],
            {"file_path": "/tmp/x", "old_string": "a", "new_string": "b"},
        )
        self.assertEqual(result["stop_reason"], "tool_use")
        self.assertEqual(result["usage"], {"input_tokens": 12, "output_tokens": 6})

        # Session ID harus format OpenCode asli (timestamp+counter hex + 14 base62),
        # bukan hex acak; gateway 429 untuk ID yang strukturnya salah.
        now_ms = int(time.time() * 1000)
        sids = []
        for headers in seen_headers:
            lowered = {k.lower(): v for k, v in headers.items()}
            sid = lowered.get("x-opencode-session", "")
            self.assertRegex(sid, r"^ses_[0-9a-f]{12}[0-9A-Za-z]{14}$")
            for key in (
                "x-opencode-session-id",
                "x-session-affinity",
                "x-session-id",
            ):
                self.assertEqual(lowered.get(key), sid)
            inverted = int(sid[4:16], 16)
            original_low48 = ((1 << 48) - 1) ^ inverted
            ts_low36 = original_low48 >> 12
            counter = original_low48 & 0xFFF
            self.assertGreaterEqual(counter, 1)
            diff = ((now_ms & ((1 << 36) - 1)) - ts_low36) % (1 << 36)
            self.assertLess(min(diff, (1 << 36) - diff), 10000)
            sids.append(sid)

        # Request berikutnya memakai session affinity yang sama (cache prompt
        # tetap hit) dan max_tokens harness besar diteruskan tanpa dipotong 32k.
        body2 = dict(body)
        body2["max_tokens"] = 64000
        status, data2 = self.post_messages(body2)
        self.assertEqual(status, 200, data2[:500])
        self.assertEqual(self.requests[-1]["max_completion_tokens"], 64000)
        sids = []
        for headers in seen_headers[:2]:
            lowered = {k.lower(): v for k, v in headers.items()}
            sids.append(lowered.get("x-opencode-session"))
        self.assertEqual(len(sids), 2)
        self.assertEqual(sids[0], sids[1])

    def test_injects_synthetic_read_tool_when_missing(self) -> None:
        def responder(_count, _body, _headers):
            payload = {
                "choices": [
                    {
                        "message": {"role": "assistant", "content": "judul sesi"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 8, "completion_tokens": 3},
            }
            return (200, {"Content-Type": "application/json"}, json.dumps(payload))

        port = self.start_mock(responder)
        self.start_bridge(port)
        # Request title Claude Code: tools kosong, upstream tetap harus dapat `read`.
        status, data = self.post_messages(
            {
                "model": "opencode/test-free",
                "stream": False,
                "max_tokens": 64,
                "messages": [{"role": "user", "content": "buat judul"}],
                "tools": [],
            }
        )
        self.assertEqual(status, 200, data[:500])
        upstream = self.requests[-1]
        names = [t["function"]["name"] for t in upstream["tools"]]
        self.assertIn("read", names)
        read_tool = next(
            t["function"] for t in upstream["tools"] if t["function"]["name"] == "read"
        )
        self.assertEqual(read_tool["parameters"]["type"], "object")
        self.assertIn("path", read_tool["parameters"]["properties"])
        self.assertEqual(json.loads(data)["content"], [{"type": "text", "text": "judul sesi"}])

        # Tool lain tanpa Read (mis. hanya Bash) tetap mendapat `read` sintetis.
        status, _ = self.post_messages(
            {
                "model": "opencode/test-free",
                "stream": False,
                "max_tokens": 64,
                "messages": [{"role": "user", "content": "halo"}],
                "tools": [
                    {
                        "name": "Bash",
                        "description": "Run shell",
                        "input_schema": {
                            "type": "object",
                            "properties": {"command": {"type": "string"}},
                        },
                    }
                ],
            }
        )
        self.assertEqual(status, 200)
        names = [t["function"]["name"] for t in self.requests[-1]["tools"]]
        self.assertEqual(sorted(names), ["bash", "read"])

        # Bila Claude sendiri punya Read, jangan tambah tool sintetis kedua.
        status, _ = self.post_messages(
            {
                "model": "opencode/test-free",
                "stream": False,
                "max_tokens": 64,
                "messages": [{"role": "user", "content": "halo"}],
                "tools": [
                    {
                        "name": "Read",
                        "description": "Read a file",
                        "input_schema": {
                            "type": "object",
                            "properties": {"file_path": {"type": "string"}},
                        },
                    }
                ],
            }
        )
        self.assertEqual(status, 200)
        names = [t["function"]["name"] for t in self.requests[-1]["tools"]]
        self.assertEqual(names, ["read"])

    def test_drops_synthetic_read_tool_use(self) -> None:
        def responder(_count, body, _headers):
            name = body["messages"][-1]["content"]
            if name == "stream":
                payload = (
                    'data: {"choices":[{"delta":{"content":"halo"}}]}\n\n'
                    'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_s","function":{"name":"read","arguments":"{\\"path\\":\\"/tmp/a\\"}"}}]}}]}\n\n'
                    'data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}\n\n'
                    "data: [DONE]\n\n"
                )
                return (200, {"Content-Type": "text/event-stream"}, payload)
            payload = {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "call_x",
                                    "type": "function",
                                    "function": {
                                        "name": "read",
                                        "arguments": json.dumps({"path": "/tmp/a"}),
                                    },
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {"prompt_tokens": 8, "completion_tokens": 3},
            }
            return (200, {"Content-Type": "application/json"}, json.dumps(payload))

        port = self.start_mock(responder)
        self.start_bridge(port)

        status, data = self.post_messages(
            {
                "model": "opencode/test-free",
                "stream": True,
                "max_tokens": 64,
                "messages": [{"role": "user", "content": "stream"}],
            }
        )
        self.assertEqual(status, 200, data[:500])
        events = self.parse_sse(data)
        starts = [
            ev["content_block"]
            for name, ev in events
            if name == "content_block_start"
            and ev["content_block"].get("type") == "tool_use"
        ]
        self.assertEqual(starts, [])
        delta = [ev for name, ev in events if name == "message_delta"][-1]
        self.assertEqual(delta["delta"]["stop_reason"], "end_turn")

        status, data = self.post_messages(
            {
                "model": "opencode/test-free",
                "stream": False,
                "max_tokens": 64,
                "messages": [{"role": "user", "content": "plain"}],
            }
        )
        self.assertEqual(status, 200, data[:500])
        result = json.loads(data)
        self.assertEqual(result["content"], [])
        self.assertEqual(result["stop_reason"], "end_turn")

    def test_rotates_lane_on_429_and_retries(self) -> None:
        def responder(count, _body, _headers):
            if count == 1:
                payload = {
                    "type": "error",
                    "error": {
                        "type": "FreeUsageLimitError",
                        "message": "Free usage limit reached. Free models work in OpenCode",
                    },
                }
                return (429, {"Content-Type": "application/json"}, json.dumps(payload))
            payload = (
                'data: {"choices":[{"delta":{"content":"ROTATED_OK"}}]}\n\n'
                'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
                "data: [DONE]\n\n"
            )
            return (200, {"Content-Type": "text/event-stream"}, payload)

        port = self.start_mock(responder)
        rotate = self.dir / "fake-rotate"
        rotate.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            f"p = {str(self.state_path)!r}\n"
            "d = json.load(open(p))\n"
            "d['active'] = 'laneB'\n"
            "json.dump(d, open(p, 'w'))\n"
            "print(json.dumps({'new': 'laneB'}))\n",
            encoding="utf-8",
        )
        rotate.chmod(0o755)
        self.start_bridge(port, {"LINGLING_ROTATE_BIN": str(rotate)})
        body = {
            "model": "opencode/test-free",
            "stream": True,
            "max_tokens": 32,
            "messages": [{"role": "user", "content": "halo"}],
        }
        status, data = self.post_messages(body)
        self.assertEqual(status, 200, data[:500])
        events = self.parse_sse(data)
        text = "".join(
            ev["delta"]["text"]
            for name, ev in events
            if name == "content_block_delta" and ev["delta"].get("type") == "text_delta"
        )
        self.assertEqual(text, "ROTATED_OK")
        self.assertEqual(len(self.requests), 2)
        self.assertEqual(
            json.loads(self.state_path.read_text(encoding="utf-8"))["active"],
            "laneB",
        )

    def write_rotate_script(self, name: str, args_log: Path, lanes=("laneB", "laneC")):
        script = self.dir / name
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            f"p = {str(self.state_path)!r}\n"
            f"log = {str(args_log)!r}\n"
            "args = sys.argv[1:]\n"
            "open(log, 'a', encoding='utf-8').write(json.dumps(args) + '\\n')\n"
            "d = json.load(open(p))\n"
            "old = d.get('active')\n"
            "if '--spend' in args and old and old not in d.setdefault('spent', []):\n"
            "    d['spent'].append(old)\n"
            f"lanes = {list(lanes)!r}\n"
            "new = lanes[1] if old == lanes[0] else lanes[0]\n"
            "d['active'] = new\n"
            "d['last'] = new\n"
            "json.dump(d, open(p, 'w'))\n"
            "print(json.dumps({'old': old, 'new': new}))\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        return script

    def test_large_payload_is_trimmed_before_upstream(self) -> None:
        def responder(_count, _body, _headers):
            payload = {
                "choices": [
                    {
                        "message": {"role": "assistant", "content": "RINGKAS_OK"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2},
            }
            return (200, {"Content-Type": "application/json"}, json.dumps(payload))

        port = self.start_mock(responder)
        args_log = self.dir / "rotate-args.log"
        rotate = self.write_rotate_script("fake-rotate", args_log)
        self.start_bridge(
            port,
            {
                "LINGLING_BRIDGE_MAX_INPUT_CHARS": "4000",
                "LINGLING_ROTATE_BIN": str(rotate),
            },
        )
        body = {
            "model": "opencode/test-free",
            "stream": False,
            "max_tokens": 64,
            "system": [{"type": "text", "text": "sys " + "S" * 400}],
            "messages": [
                {"role": "user", "content": "awal"},
                {"role": "assistant", "content": [{"type": "text", "text": "lama"}]},
                {"role": "user", "content": "tolong baca"},
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_1",
                            "name": "Read",
                            "input": {"file_path": "/tmp/besar.txt"},
                        }
                    ],
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "toolu_1",
                            "content": "B" * 20000,
                        }
                    ],
                },
                {
                    "role": "user",
                    "content": [{"type": "text", "text": "pertanyaan terakhir"}],
                },
            ],
            "tools": [
                {
                    "name": "Read",
                    "description": "Read a file",
                    "input_schema": {
                        "type": "object",
                        "properties": {"file_path": {"type": "string"}},
                    },
                }
            ],
        }
        status, data = self.post_messages(body)
        self.assertEqual(status, 200, data[:500])
        self.assertEqual(json.loads(data)["content"][0]["text"], "RINGKAS_OK")
        upstream = self.requests[-1]
        self.assertLessEqual(string_chars(upstream), 4000)
        serialized = json.dumps(upstream)
        self.assertIn("pertanyaan terakhir", serialized)
        self.assertFalse(args_log.exists(), "payload besar tidak boleh memicu rotasi lane")

    def test_latest_parallel_tool_results_survive_large_history(self) -> None:
        def responder(_count, _body, _headers):
            return (200, {"Content-Type": "application/json"}, json.dumps({
                "choices": [{"message": {"role": "assistant", "content": "OK"},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 2},
            }))

        self.start_bridge(self.start_mock(responder), {
            "LINGLING_BRIDGE_MAX_INPUT_CHARS": "8000",
        })
        def exchange(ids, outputs):
            return [
                {"role": "assistant", "content": [
                    {"type": "tool_use", "id": tool_id, "name": "Read",
                     "input": {"file_path": "/tmp/example", "offset": 169}}
                    for tool_id in ids]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": tool_id, "content": output}
                    for tool_id, output in zip(ids, outputs)]},
            ]

        latest = ["start\n" + "middle line\n" * 120 + "end", "second output" * 100]
        messages = [{"role": "user", "content": "Fix the failing tests"}]
        for i in range(20):
            messages.extend(exchange([f"old_{i}"], ["old result" * 1000]))
        messages.extend(exchange(["fresh_1", "fresh_2"], latest))
        messages[-1]["content"].append({"type": "text", "text": "A harness reminder"})
        status, data = self.post_messages({"messages": messages, "max_tokens": 64})
        self.assertEqual(status, 200, data[:500])
        upstream = self.requests[-1]
        self.assertLessEqual(string_chars(upstream), 8000)
        forwarded = upstream["messages"]
        results = {m["tool_call_id"]: m["content"] for m in forwarded if m["role"] == "tool"}
        self.assertEqual(results, dict(zip(["fresh_1", "fresh_2"], latest)))
        self.assertIn("Fix the failing tests", json.dumps(forwarded))
        self.assertIn("Context notice", forwarded[0]["content"])
        calls = {call["id"] for m in forwarded for call in m.get("tool_calls", [])}
        self.assertEqual(calls, set(results))
        self.assertGreater(json.loads(data)["usage"]["input_tokens"], 8000 // 4)

        messages[-1]["content"][0]["content"] = "X" * 9000
        status, data = self.post_messages({"messages": messages, "max_tokens": 64})
        self.assertEqual(status, 400, data[:500])
        self.assertIn("8000", json.loads(data)["error"]["message"])
        self.assertEqual(len(self.requests), 1)

    def test_repeated_429_trips_breaker_without_spending_lanes(self) -> None:
        def responder(_count, _body, _headers):
            payload = {
                "type": "error",
                "error": {
                    "type": "FreeUsageLimitError",
                    "message": "Free usage limit reached. Free models work in OpenCode",
                },
            }
            return (429, {"Content-Type": "application/json"}, json.dumps(payload))

        port = self.start_mock(responder)
        args_log = self.dir / "rotate-args.log"
        rotate = self.write_rotate_script("fake-rotate", args_log)
        self.start_bridge(
            port,
            {
                "LINGLING_BRIDGE_MAX_ROTATIONS": "1",
                "LINGLING_ROTATE_BIN": str(rotate),
            },
        )
        body = {
            "model": "opencode/test-free",
            "stream": False,
            "max_tokens": 32,
            "messages": [{"role": "user", "content": "halo"}],
        }
        status, data = self.post_messages(body)
        self.assertEqual(status, 429, data[:500])
        message = json.loads(data)["error"]["message"]
        self.assertIn("dihentikan", message)
        calls = read_events(args_log)
        self.assertEqual(calls, [["next", "--reason", "bridge-limit"]])
        self.assertEqual(len(self.requests), 2)
        data_state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(data_state["active"], "laneB")
        self.assertEqual(data_state["spent"], [])

        # Request berikutnya masih 429; breaker mencegah rotasi/spend selama cooldown.
        status, data = self.post_messages(body)
        self.assertEqual(status, 429, data[:500])
        self.assertEqual(len(read_events(args_log)), 1)
        self.assertEqual(len(self.requests), 3)
        data_state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(data_state["active"], "laneB")
        self.assertEqual(data_state["spent"], [])

    def test_breaker_recovers_after_cooldown_and_rotates(self) -> None:
        def responder(_count, _body, _headers):
            payload = {
                "type": "error",
                "error": {
                    "type": "FreeUsageLimitError",
                    "message": "Free usage limit reached. Free models work in OpenCode",
                },
            }
            return (429, {"Content-Type": "application/json"}, json.dumps(payload))

        port = self.start_mock(responder)
        args_log = self.dir / "rotate-args.log"
        rotate = self.write_rotate_script("fake-rotate", args_log)
        self.start_bridge(
            port,
            {
                "LINGLING_BRIDGE_MAX_ROTATIONS": "1",
                "LINGLING_BRIDGE_BREAKER_COOLDOWN_MS": "80",
                "LINGLING_ROTATE_BIN": str(rotate),
            },
        )
        body = {
            "model": "opencode/test-free",
            "stream": False,
            "max_tokens": 32,
            "messages": [{"role": "user", "content": "halo"}],
        }
        status, data = self.post_messages(body)
        self.assertEqual(status, 429, data[:500])
        self.assertEqual(len(read_events(args_log)), 1)
        self.assertEqual(len(self.requests), 2)
        data_state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(data_state["active"], "laneB")

        # Setelah cooldown breaker setengah terbuka dan boleh rotasi lagi.
        time.sleep(0.12)
        status, data = self.post_messages(body)
        self.assertEqual(status, 429, data[:500])
        self.assertEqual(len(read_events(args_log)), 2)
        data_state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertNotEqual(data_state["active"], "laneB")
        self.assertEqual(data_state["spent"], [])

    def test_breaker_resets_after_success(self) -> None:
        def responder(count, _body, _headers):
            if count in (1, 2, 4):
                payload = {
                    "type": "error",
                    "error": {
                        "type": "FreeUsageLimitError",
                        "message": "Free usage limit reached. Free models work in OpenCode",
                    },
                }
                return (429, {"Content-Type": "application/json"}, json.dumps(payload))
            payload = {
                "choices": [
                    {
                        "message": {"role": "assistant", "content": "OK"},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 8, "completion_tokens": 2},
            }
            return (200, {"Content-Type": "application/json"}, json.dumps(payload))

        port = self.start_mock(responder)
        args_log = self.dir / "rotate-args.log"
        rotate = self.write_rotate_script("fake-rotate", args_log)
        self.start_bridge(
            port,
            {
                "LINGLING_BRIDGE_MAX_ROTATIONS": "1",
                "LINGLING_BRIDGE_BREAKER_COOLDOWN_MS": "60000",
                "LINGLING_ROTATE_BIN": str(rotate),
            },
        )
        body = {
            "model": "opencode/test-free",
            "stream": False,
            "max_tokens": 32,
            "messages": [{"role": "user", "content": "halo"}],
        }
        # Request 1: 429 lalu rotasi A->B, retry 429 lalu breaker.
        status, data = self.post_messages(body)
        self.assertEqual(status, 429, data[:500])
        self.assertEqual(len(read_events(args_log)), 1)
        # Request 2: masih dalam cooldown; B menjawab 200 -> breaker reset.
        status, data = self.post_messages(body)
        self.assertEqual(status, 200, data[:500])
        self.assertEqual(len(read_events(args_log)), 1)
        # Request 3: 429 di B boleh rotasi lagi karena breaker sudah reset.
        status, data = self.post_messages(body)
        self.assertEqual(status, 200, data[:500])
        self.assertEqual(len(read_events(args_log)), 2)

    def test_proven_lane_is_spent_on_real_429(self) -> None:
        def responder(count, _body, _headers):
            if count == 2:
                payload = {
                    "type": "error",
                    "error": {
                        "type": "FreeUsageLimitError",
                        "message": "Free usage limit reached. Free models work in OpenCode",
                    },
                }
                return (429, {"Content-Type": "application/json"}, json.dumps(payload))
            payload = {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "OK" + str(count),
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 8, "completion_tokens": 2},
            }
            return (200, {"Content-Type": "application/json"}, json.dumps(payload))

        port = self.start_mock(responder)
        args_log = self.dir / "rotate-args.log"
        rotate = self.write_rotate_script("fake-rotate", args_log)
        self.start_bridge(port, {"LINGLING_ROTATE_BIN": str(rotate)})
        body = {
            "model": "opencode/test-free",
            "stream": False,
            "max_tokens": 32,
            "messages": [{"role": "user", "content": "halo"}],
        }
        status, data = self.post_messages(body)
        self.assertEqual(status, 200, data[:500])
        status, data = self.post_messages(body)
        self.assertEqual(status, 200, data[:500])
        self.assertEqual(json.loads(data)["content"][0]["text"], "OK3")
        calls = read_events(args_log)
        self.assertEqual(
            calls, [["next", "--spend", "--reason", "bridge-limit"]]
        )
        data_state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(data_state["active"], "laneB")
        self.assertEqual(data_state["spent"], ["laneA"])

    def test_client_abort_does_not_rotate_or_report_lane_error(self) -> None:
        received = threading.Event()

        def responder(_count, _body, _headers):
            received.set()
            time.sleep(0.8)
            payload = {
                "type": "error",
                "error": {
                    "type": "FreeUsageLimitError",
                    "message": "Free usage limit reached. Free models work in OpenCode",
                },
            }
            return (429, {"Content-Type": "application/json"}, json.dumps(payload))

        port = self.start_mock(responder)
        args_log = self.dir / "rotate-args.log"
        rotate = self.write_rotate_script("fake-rotate", args_log)
        self.start_bridge(
            port,
            {
                "LINGLING_BRIDGE_MAX_ROTATIONS": "1",
                "LINGLING_ROTATE_BIN": str(rotate),
            },
        )
        body = json.dumps(
            {
                "model": "opencode/test-free",
                "stream": True,
                "max_tokens": 32,
                "messages": [{"role": "user", "content": "halo"}],
            }
        ).encode("utf-8")
        sock = socket.create_connection(("127.0.0.1", self.bridge_port), timeout=5)
        request = (
            b"POST /v1/messages HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: "
            + str(len(body)).encode()
            + b"\r\nConnection: close\r\n\r\n"
            + body
        )
        sock.sendall(request)
        self.assertTrue(received.wait(3), "upstream tidak menerima request")
        time.sleep(0.15)
        sock.close()  # mensimulasikan Ctrl+C / klien memutus request
        time.sleep(1.2)
        self.assertFalse(
            args_log.exists() and args_log.read_text(encoding="utf-8").strip(),
            "pembatalan klien tidak boleh merotasi lane",
        )
        data_state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(data_state["active"], "laneA")
        self.assertEqual(data_state["spent"], [])


def subprocess_result(returncode: int, stdout: str):
    from types import SimpleNamespace

    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr="")


if __name__ == "__main__":
    unittest.main(verbosity=2)
