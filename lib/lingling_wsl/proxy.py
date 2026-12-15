"""Local HTTP/HTTPS CONNECT proxy binding each outbound socket to a /64 lane."""

from __future__ import annotations

import select
import socket
import threading
import time
from contextlib import suppress
from typing import NamedTuple
from urllib.parse import urlsplit

MAX_HEAD = 65536
HEAD_CHUNK = 4096
CHUNK = 65536
BACKLOG = 64
SELECT = 1.0

REPLY_431 = b"HTTP/1.1 431 Header Too Large\r\n\r\n"
REPLY_405 = b"HTTP/1.1 405 Method Not Allowed\r\n\r\n"
REPLY_400 = b"HTTP/1.1 400 Bad Request\r\n\r\n"
REPLY_200 = b"HTTP/1.1 200 Connection Established\r\n\r\n"
REPLY_502 = b"HTTP/1.1 502 Bad Gateway\r\n\r\n"
NO_IPV6 = "no IPv6 address to bind"


class Target(NamedTuple):
    host: str
    port: int


class Spot(NamedTuple):
    lane: str
    target: Target
    started: float


def cut(sock) -> None:
    with suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)


def close(sock) -> None:
    if sock is None:
        return
    with suppress(OSError):
        sock.close()


def ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)


class Proxy:
    """Accept local HTTP proxy requests and relay from the active lane."""

    def __init__(self, host: str, port: int, lane: str, emit) -> None:
        self.host = host
        self.requested_port = port
        self.lane = lane
        self.emit = emit
        self.server: socket.socket | None = None
        self.port: int | None = None
        self.lock = threading.Lock()
        self.active: set[tuple] = set()
        self.generation = 0
        self._stop = threading.Event()

    def start(self) -> None:
        family = (
            socket.AF_INET6 if ":" in self.host else socket.AF_INET
        )
        server = socket.socket(family, socket.SOCK_STREAM)
        try:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((self.host, self.requested_port))
            server.listen(BACKLOG)
        except OSError:
            server.close()
            raise
        self.server = server
        self.port = server.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        if self.server:
            with suppress(OSError):
                self.server.close()
            self.server = None
        self._cut_all()

    def switch(self, lane: str) -> None:
        """Move new connections to lane and cut in-flight ones on the old lane."""
        with self.lock:
            if lane == self.lane:
                return
            self.lane = lane
            self.generation += 1
        # Same behaviour as lingling: existing TLS tunnels would otherwise stay
        # pinned to the old source address. Cutting them forces OpenCode to
        # reconnect through the fresh lane.
        self._cut_all()

    @property
    def url(self) -> str:
        h = f"[{self.host}]" if ":" in self.host and not self.host.startswith("[") else self.host
        return f"http://{h}:{self.port}"

    def _cut_all(self) -> None:
        with self.lock:
            pairs = list(self.active)
            self.active.clear()
        for left, right in pairs:
            cut(left)
            cut(right)

    def _loop(self) -> None:
        server = self.server
        while server is not None and not self._stop.is_set():
            try:
                client, _ = server.accept()
            except OSError:
                return
            threading.Thread(
                target=self._handle, args=(client,), daemon=True
            ).start()

    def _note(self, kind: str, **fields) -> None:
        if self.emit is None:
            return
        try:
            self.emit(kind, **fields)
        except Exception:
            pass

    @staticmethod
    def _head(client) -> bytes | None:
        head = b""
        while True:
            if len(head) > MAX_HEAD:
                client.sendall(REPLY_431)
                return None
            if b"\r\n\r\n" in head:
                return head
            part = client.recv(HEAD_CHUNK)
            if not part:
                return None
            head += part

    @staticmethod
    def _parse_connect(head: bytes) -> Target:
        line = head.split(b"\r\n", 1)[0].decode("latin1")
        parts = line.split(" ", 2)
        if len(parts) < 3 or parts[0] != "CONNECT":
            raise ValueError("method")
        target = parts[1]
        if target.startswith("["):
            host, sep, rest = target[1:].partition("]")
            if not sep or not rest.startswith(":"):
                raise ValueError("target")
            port = rest[1:]
        else:
            host, _, port = target.rpartition(":")
        if not host or not port.isdigit():
            raise ValueError("target")
        number = int(port)
        if not 1 <= number <= 65535:
            raise ValueError("port")
        return Target(host.strip("[]"), number)

    @staticmethod
    def _parse_http(head: bytes) -> tuple[str, Target, bytes] | None:
        """Return (method, target, rewritten head) for absolute-form HTTP."""
        text = head.decode("latin1")
        lines = text.split("\r\n")
        parts = lines[0].split(" ", 2)
        if len(parts) != 3:
            return None
        method, url, version = parts
        if not url.lower().startswith(("http://", "https://")):
            return None
        parsed = urlsplit(url)
        if parsed.scheme.lower() != "http" or not parsed.hostname:
            # Plain https:// absolute-form without CONNECT is not supported.
            return None
        host = parsed.hostname
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        headers = []
        has_host = False
        for line in lines[1:]:
            if not line:
                continue
            name = line.split(":", 1)[0].lower()
            if name in ("proxy-connection", "proxy-authorization"):
                continue
            if name == "connection":
                continue
            if name == "host":
                has_host = True
            headers.append(line)
        if not has_host:
            headers.append(f"Host: {host}")
        headers.append("Connection: close")
        new_head = f"{method} {path} {version}\r\n" + "\r\n".join(headers) + "\r\n\r\n"
        return method, Target(host, port), new_head.encode("latin1")

    @staticmethod
    def _connect(host: str, port: int, lane: str) -> socket.socket:
        infos = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        fault: Exception | None = None
        last: Exception | None = None
        for family, kind, proto, _, addr in infos:
            if family != socket.AF_INET6:
                continue
            sock = socket.socket(family, kind, proto)
            try:
                sock.bind((lane, 0))
                sock.connect(addr)
                return sock
            except OSError as exc:
                last = exc
                sock.close()
        if last:
            raise last
        raise OSError(NO_IPV6)

    @staticmethod
    def _pipe(left, right) -> None:
        while True:
            ready, _, _ = select.select([left, right], [], [], SELECT)
            for sock in ready:
                data = sock.recv(CHUNK)
                if not data:
                    return
                other = right if sock is left else left
                other.sendall(data)

    def _handle(self, client) -> None:
        started = time.monotonic()
        try:
            head = self._head(client)
        except OSError as exc:
            self._note("fail", lane="", host="", port=0, ms=ms(started), note=str(exc))
            close(client)
            return
        if head is None:
            close(client)
            return
        first = head.split(b"\r\n", 1)[0]
        if first.startswith(b"CONNECT "):
            try:
                target = self._parse_connect(head)
            except ValueError:
                with suppress(OSError):
                    client.sendall(REPLY_405)
                close(client)
                return
            self._serve_connect(client, target, started)
            return
        parsed = self._parse_http(head)
        if parsed is None:
            with suppress(OSError):
                client.sendall(REPLY_400)
            close(client)
            return
        _, target, new_head = parsed
        self._serve_http(client, target, new_head, started)

    def _serve_connect(self, client, target: Target, started: float) -> None:
        remote = None
        opened = False
        failed = False
        with self.lock:
            spot = Spot(self.lane, target, started)
            generation = self.generation
        try:
            remote = self._connect(target.host, target.port, spot.lane)
            if not self._track(client, remote, generation):
                return
            opened = True
            self._note(
                "open",
                lane=spot.lane,
                host=target.host,
                port=target.port,
                note="ipv6",
            )
            client.sendall(REPLY_200)
            self._pipe(client, remote)
        except (OSError, ValueError) as exc:
            failed = True
            if not opened:
                with suppress(OSError):
                    client.sendall(REPLY_502)
                self._note(
                    "fail",
                    lane=spot.lane,
                    host=target.host,
                    port=target.port,
                    ms=ms(spot.started),
                    note=str(exc),
                )
            else:
                self._note(
                    "close",
                    lane=spot.lane,
                    host=target.host,
                    port=target.port,
                    ms=ms(spot.started),
                    note="reset",
                )
        finally:
            self._untrack(client, remote)
            close(client)
            close(remote)
            if opened and not failed:
                self._note(
                    "close",
                    lane=spot.lane,
                    host=target.host,
                    port=target.port,
                    ms=ms(spot.started),
                )

    def _serve_http(self, client, target: Target, new_head: bytes, started: float) -> None:
        remote = None
        opened = False
        failed = False
        with self.lock:
            spot = Spot(self.lane, target, started)
            generation = self.generation
        try:
            remote = self._connect(target.host, target.port, spot.lane)
            if not self._track(client, remote, generation):
                return
            opened = True
            self._note(
                "open",
                lane=spot.lane,
                host=target.host,
                port=target.port,
                note="ipv6",
            )
            remote.sendall(new_head)
            self._pipe(client, remote)
        except (OSError, ValueError) as exc:
            failed = True
            if not opened:
                with suppress(OSError):
                    client.sendall(REPLY_502)
                self._note(
                    "fail",
                    lane=spot.lane,
                    host=target.host,
                    port=target.port,
                    ms=ms(spot.started),
                    note=str(exc),
                )
            else:
                self._note(
                    "close",
                    lane=spot.lane,
                    host=target.host,
                    port=target.port,
                    ms=ms(spot.started),
                    note="reset",
                )
        finally:
            self._untrack(client, remote)
            close(client)
            close(remote)
            if opened and not failed:
                self._note(
                    "close",
                    lane=spot.lane,
                    host=target.host,
                    port=target.port,
                    ms=ms(spot.started),
                )

    def _track(self, client, remote, generation: int) -> bool:
        with self.lock:
            if generation != self.generation:
                return False
            self.active.add((client, remote))
            return True

    def _untrack(self, client, remote) -> None:
        with self.lock:
            self.active.discard((client, remote))
