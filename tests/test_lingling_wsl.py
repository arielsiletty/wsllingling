"""Unit and loopback tests for lingling-wsl (no root/WireGuard required)."""

from __future__ import annotations

import json
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "lib"))

from lingling_wsl import state  # noqa: E402
from lingling_wsl.events import EventLog  # noqa: E402
from lingling_wsl.lanes import LaneManager  # noqa: E402
from lingling_wsl.pool import Pool  # noqa: E402
from lingling_wsl.proxy import Proxy  # noqa: E402
from lingling_wsl.watcher import Watcher  # noqa: E402

PREFIX = "2a11:6c7:1107:6600::/56"


def read_events(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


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

    def test_limit_error_spends_lane_and_rotates_immediately(self) -> None:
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
        self.assertIn(self.active, data["spent"])
        self.assertEqual(data["active"], "2a11:6c7:1107:6601::2")
        self.assertEqual(data["served"].get(self.active, 0), 0)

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
