#!/usr/bin/env python3
"""End-to-end checks of the built binary (CLOT_BIN, default ./clot) against tests/origin.py.

Arguments, if any, choose the checks: those with one of them in their name.
"""

import base64
import fcntl
import gzip
import hashlib
import json
import os
import pty
import random
import re
import resource
import select
import shlex
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
from collections import namedtuple
from pathlib import Path
from urllib.parse import quote, urlencode

from origin import Origin, noise

BIN = os.environ.get("CLOT_BIN") or str(Path(__file__).resolve().parent.parent / "clot")
HOST = "clot.test"
FRESH = "Cache-Control: max-age=60"
COOKIE = "Cookie: session=1"
LIMIT_S = 240

Response = namedtuple("Response", "status headers body")


def free_port():
    # below the ports that outgoing connections get: one of theirs could be taken again before Clot listens
    while True:
        port = random.randrange(20_000, 32_000)
        try:
            socket.create_server(("127.0.0.1", port)).close()
            return port
        except OSError:
            continue


def url(path, **params):
    return f"{path}?{urlencode(params, doseq=True)}" if params else path


def request(target, method="GET", headers=(), body=None, host=HOST):
    lines = [f"{method} {target} HTTP/1.1", f"Host: {host}", *headers]
    if body is not None:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + (body or b"")


def make_certificate(folder):
    """A self-signed certificate and its key."""
    cert, key = f"{folder}/cert.pem", f"{folder}/key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-days", "30", "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
                    # openssl makes a CA by default, which Clot does not take for a server
                    "-addext", "basicConstraints=critical,CA:FALSE",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    return cert, key


def tls_context(alpn=None):
    context = ssl.create_default_context(cafile=cert)
    if alpn:
        context.set_alpn_protocols([alpn])
    return context


class Client:
    """A connection to `port`, or to the server under test the way its group of checks wants it."""

    def __init__(self, port=None, tls=False, rcvbuf=None, alpn="http/1.1"):
        if port is None:
            port, tls = clot.front
        self.sock = socket.socket()
        if rcvbuf:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.settimeout(5)
        self.sock.connect(("127.0.0.1", port))
        if tls:
            # an end without close_notify is an error: the reply may have been cut there
            self.sock = tls_context(alpn).wrap_socket(self.sock, server_hostname=HOST, suppress_ragged_eofs=False)
        self.buf = bytearray()
        self.pause = 0

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()

    def send(self, data):
        self.sock.sendall(data)

    def reset(self):
        """Leaves with a RST, so the server sees an error, not a half-close."""
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.sock.close()

    def fill(self):
        time.sleep(self.pause)
        data = self.sock.recv(65536)
        if not data:
            raise EOFError(f"connection closed after {len(self.buf)} bytes")
        self.buf += data

    def take(self, n):
        while len(self.buf) < n:
            self.fill()
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def line(self, end=b"\r\n"):
        while (at := self.buf.find(end)) < 0:
            self.fill()
        return self.take(at + len(end))[: -len(end)]

    def head(self):
        return parse_head(self.line(b"\r\n\r\n"))

    def some(self, left):
        """The next bytes, as they arrive, up to `left` of them."""
        while left:
            if not self.buf:
                self.fill()
            piece = self.take(min(left, len(self.buf)))
            left -= len(piece)
            yield piece

    def body(self, status, headers, method="GET"):
        """The body in pieces, as they arrive. EOFError when it ends before it should."""
        if method == "HEAD" or status in (204, 304):
            return
        coding, length = headers.get("transfer-encoding"), headers.get("content-length")
        if coding is not None:
            eq((coding, length), ("chunked", None), "framing")
            while size := int(self.line(), 16):
                yield from self.some(size)
                eq(self.take(2), b"\r\n", "end of a chunk")
            eq(self.line(), b"", "end of the chunks")
        elif length is not None:
            yield from self.some(int(length))
        else:
            assert headers.get("connection") == "close", "response with no framing"
            while True:
                if self.buf:
                    yield self.take(len(self.buf))
                try:
                    self.fill()
                except EOFError:
                    return

    def response(self, method="GET"):
        status, headers = self.head()
        return Response(status, headers, b"".join(self.body(status, headers, method)))


def parse_head(head):
    status_line, *lines = head.decode("latin-1").split("\r\n")
    headers = {}
    for line in lines:
        name, _, value = line.partition(":")
        name, value = name.lower(), value.strip()
        headers[name] = f"{headers[name]}, {value}" if name in headers else value
    return int(status_line.split()[1]), headers


def read(pieces, n):
    """The next `n` bytes of a body, and not one more."""
    out = b""
    while len(out) < n:
        piece = next(pieces, None)
        assert piece is not None, f"the body ended {n - len(out)} bytes early"
        out += piece
    eq(len(out), n, "bytes that could have arrived")
    return out


class Clot:
    def __init__(self, origin_port, *extra, tls=False, origin="127.0.0.1", **popen):
        self.popen = popen
        self.port, self.admin = free_port(), free_port()
        self.args = [BIN, "--origin", f"{origin}:{origin_port}", "--listen", f"127.0.0.1:{self.port}",
                     "--admin", f"127.0.0.1:{self.admin}", *extra]
        self.ports = [self.port, self.admin]
        # where Client connects when it is not told, and whether to speak TLS there
        self.front = self.port, False
        if tls:
            self.front = free_port(), True
            self.ports.append(self.front[0])
            self.args += ["--tls-listen", f"127.0.0.1:{self.front[0]}", "--cert", cert, "--key", key]
        self.proc = None

    def start(self, stderr=subprocess.STDOUT):
        self.log = tempfile.TemporaryFile()
        self.proc = subprocess.Popen(self.args, stdout=self.log, stderr=stderr, **self.popen)
        deadline = time.monotonic() + 3
        for port in self.ports:
            while True:
                assert self.proc.poll() is None, f"clot exited with {self.proc.returncode}: {self.tail()}"
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    break
                except (ConnectionRefusedError, TimeoutError):
                    assert time.monotonic() < deadline, f"clot does not listen on {port}: {self.tail()}"
                    time.sleep(0.02)

    def said(self):
        # by position: Clot writes where this descriptor points
        return os.pread(self.log.fileno(), 1 << 24, 0).decode(errors="replace")

    def tail(self):
        return self.said()[-500:].strip()

    def stop(self):
        if self.proc:
            self.proc.kill()
            self.proc.wait()


def eq(got, want, what):
    assert got == want, f"{what}: got {got!r}, want {want!r}"


def get(target, headers=(), method="GET", body=None, port=None):
    with Client(port) as c:
        c.send(request(target, method, headers, body))
        return c.response(method)


def cached(response, state, what):
    eq((response.status, response.headers.get("x-cache")), (200, state), what)


def burst(target, n, port=None):
    """n requests in flight at the same time, each on its own connection."""
    clients = [Client(port) for _ in range(n)]
    try:
        for c in clients:
            c.send(request(target))
        return [c.response() for c in clients]
    finally:
        for c in clients:
            c.sock.close()


def count(path):
    with Client(origin.port) as c:
        c.send(request("/_count?path=" + quote(path)))
        return int(c.response().body)


def eventually(true, what, seconds=3):
    deadline = time.monotonic() + seconds
    while not true():
        assert time.monotonic() < deadline, f"no {what}"
        time.sleep(0.02)


def admin(target, method="POST", headers=()):
    return get(target, headers, method, b"" if method == "POST" else None, port=clot.admin)


def miss_then_hit():
    t = url("/hit", size=2000, h=FRESH)
    first, second = get(t), get(t)
    cached(first, "MISS", "first")
    cached(second, "HIT", "second")
    assert 0 <= int(second.headers["age"]) <= 2, second.headers["age"]
    eq(len(first.body), 2000, "body size")
    eq(second.body, first.body, "body")
    eq(count("/hit"), 1, "origin requests")


def origin_framings():
    for mode in ("chunked", "close"):
        t = url(f"/framing-{mode}", mode=mode, size=100_000, noise=1, h=FRESH)
        with Client() as c:
            for state in ("MISS", "HIT"):
                c.send(request(t))
                r = c.response()
                cached(r, state, mode)
                assert r.body == noise(0, 100_000), f"{mode}, {state}: body of {len(r.body)} bytes differs"
            eq(r.headers.get("content-length"), "100000", f"{mode}: length of the stored reply")


def streamed_piece_by_piece():
    size, pieces = 60_000, 4
    each = size // pieces
    for kind, headers, state in (("public", [], "MISS"), ("private", [COOKIE], "PASS")):
        for mode in ("sized", "chunked"):
            path = f"/stream-{kind}-{mode}"
            t = url(path, gate=pieces, mode=mode, size=size, noise=1, h=FRESH)
            with Client() as c:
                c.send(request(t, headers=headers))
                status, fields = c.head()
                eq((status, fields.get("x-cache")), (200, state), path)
                framing = fields.get("content-length"), fields.get("transfer-encoding")
                eq(framing, (str(size), None) if mode == "sized" else (None, "chunked"), f"{path} framing")
                body = c.body(status, fields)
                for i in range(pieces):
                    if i:
                        origin.release(path)
                    # the origin sends no more than this until it is released
                    assert read(body, each) == noise(i * each, (i + 1) * each), f"{path}: piece {i} differs"
                eq(next(body, None), None, f"{path}: after the last piece")
                c.send(request(url("/after-stream")))
                eq(c.response().status, 200, f"{path}: next request on the connection")
            if kind == "public":
                again = get(t)
                cached(again, "HIT", path)
                assert again.body == noise(0, size), f"{path}: the stored body differs"


def http_1_0_client_of_a_stream():
    path = "/stream-old"
    t = url(path, gate=2, mode="chunked", size=20_000, noise=1, h=FRESH)
    with Client() as c:
        c.send(request(t).replace(b"HTTP/1.1", b"HTTP/1.0", 1))
        status, fields = c.head()
        eq((status, fields.get("transfer-encoding"), fields.get("content-length"), fields.get("connection")),
           (200, None, None, "close"), "head")
        origin.release(path)
        body = b"".join(c.body(status, fields))
        assert body == noise(0, 20_000), f"the body of {len(body)} bytes differs"


def http_1_0_truncation():
    """Without a length, only a reset tells half a body from a whole one."""
    for kind, headers in (("public", []), ("private", [COOKIE])):
        path = f"/dies-old-{kind}"
        with Client() as c:
            t = url(path, gate=2, cut=1, mode="chunked", size=20_000, noise=1, h=FRESH)
            c.send(request(t, headers=headers).replace(b"HTTP/1.1", b"HTTP/1.0", 1))
            body = c.body(*c.head())
            read(body, 10_000)
            origin.release(path)
            assert cut_off(lambda: list(body)), f"{path}: half a body ended like a whole one"


def tls_truncation():
    path = "/dies-old"
    t = url(path, gate=2, cut=1, mode="chunked", size=20_000, noise=1)
    with Client() as c:
        c.send(request(t).replace(b"HTTP/1.1", b"HTTP/1.0", 1))
        body = c.body(*c.head())
        read(body, 10_000)
        origin.release(path)
        # only the missing close_notify tells it from a whole body
        assert cut_off(lambda: list(body)), "half a body ended with close_notify"


def waiter_on_a_streamed_page():
    path = "/stream-waiter"
    t = url(path, gate=2, size=50_000, noise=1, h=FRESH)
    with Client() as leader, Client() as waiter:
        leader.send(request(t))
        status, fields = leader.head()
        body = leader.body(status, fields)
        first = read(body, 25_000)
        waiter.send(request(t))
        time.sleep(0.1)
        origin.release(path)
        assert first + b"".join(body) == noise(0, 50_000), "the leader's body differs"
        r = waiter.response()
        eq(r.status, 200, "waiter")
        assert r.body == noise(0, 50_000), f"the waiter's body of {len(r.body)} bytes differs"
    eq(count(path), 1, "origin requests")


def peak_mb(pid):
    line = next(l for l in Path(f"/proc/{pid}/status").read_text().splitlines() if l.startswith("VmHWM:"))
    return int(line.split()[1]) / 1024


def huge_private_download():
    size = 300_000_000
    server = Clot(origin.port, "--workers", "1", tls=clot.front[1])
    try:
        server.start()
        with Client(*server.front) as c:
            c.send(request("/huge-warm"))
            eq(c.response().status, 200, "warm-up")
        before = peak_mb(server.proc.pid)
        # the second stops reading for a second, while the origin could send it all
        for pause in (0, 1):
            with Client(*server.front) as c:
                c.send(request(url("/huge", size=size, noise=1), headers=[COOKIE]))
                status, fields = c.head()
                eq((status, fields.get("content-length")), (200, str(size)), "head")
                time.sleep(pause)
                at = 0
                for piece in c.body(status, fields):
                    assert piece == noise(at, at + len(piece)), f"the body differs after byte {at}"
                    at += len(piece)
            eq(at, size, "body size")
            grown = peak_mb(server.proc.pid) - before
            assert grown < 64, f"Clot grew by {grown:.0f} MB with a pause of {pause}s"
    finally:
        server.stop()


def outgrown_object():
    size = 10_000_000
    for mode in ("chunked", "close"):
        path = f"/outgrow-{mode}"
        t = url(path, gate=2, mode=mode, size=size, noise=1, h=FRESH)
        with Client() as leader, Client() as waiter:
            leader.send(request(t))
            status, fields = leader.head()
            body = leader.body(status, fields)
            first = next(body)
            waiter.send(request(t))
            time.sleep(0.1)
            origin.release(path, 10)
            assert first + b"".join(body) == noise(0, size), f"{mode}: the leader's body differs"
            r = waiter.response()
            eq(r.status, 200, f"{mode}: waiter")
            assert r.body == noise(0, size), f"{mode}: the waiter's body of {len(r.body)} bytes differs"
        again = get(t)
        assert again.body == noise(0, size), f"{mode}: the next body of {len(again.body)} bytes differs"
        assert again.headers.get("x-cache") != "HIT", f"{mode}: it was cached"
        eq(count(path), 3, f"{mode}: origin requests")


def origin_dies_midway():
    size = 40_000
    for kind, headers, state in (("public", [], "MISS"), ("private", [COOKIE], "PASS")):
        for mode in ("sized", "chunked"):
            path = f"/dies-{kind}-{mode}"
            t = url(path, mode=mode, size=size, noise=1, h=FRESH)
            origin.overrides[path] = {"gate": ["2"], "cut": ["1"]}
            with Client() as c, Client() as waiter:
                c.send(request(t, headers=headers))
                status, fields = c.head()
                eq(status, 200, path)
                body = c.body(status, fields)
                assert read(body, size // 2) == noise(0, size // 2), f"{path}: the first half differs"
                waiter.send(request(t, headers=headers))
                time.sleep(0.1)
                origin.release(path, 5)
                assert cut_off(lambda: list(body)), f"{path}: the client took half a body for a whole one"
                replies = []
                if not cut_off(lambda: replies.append(waiter.response())):
                    eq(replies[0].status, 502, f"{path}: second client")
            del origin.overrides[path]
            r = get(t, headers)
            cached(r, state, f"{path} afterwards")
            assert r.body == noise(0, size), f"{path}: body of {len(r.body)} bytes afterwards"


def cut_off(work):
    """Whether the connection ended before `work` was done."""
    try:
        work()
    except (EOFError, ConnectionError, ssl.SSLError):
        return True
    return False


def leader_leaves_midway():
    path = "/leaves"
    t = url(path, gate=3, size=60_000, noise=1, h=FRESH)
    leader = Client()
    leader.send(request(t))
    read(leader.body(*leader.head()), 20_000)
    leader.reset()
    time.sleep(0.1)
    with Client() as waiter:
        waiter.send(request(t))
        origin.release(path, 2)
        r = waiter.response()
    eq(r.status, 200, "waiter")
    assert r.body == noise(0, 60_000), f"the waiter's body of {len(r.body)} bytes differs"
    cached(get(t), "HIT", "afterwards")
    eq(count(path), 1, "origin requests")


def abandoned_private_download():
    path = "/abandoned"
    c = Client()
    c.send(request(url(path, size=60_000_000, noise=1), headers=[COOKIE]))
    next(c.body(*c.head()))
    c.reset()
    deadline = time.monotonic() + 2
    while not origin.abandoned[path]:
        assert time.monotonic() < deadline, "Clot still reads a private reply nobody wants"
        time.sleep(0.02)


def slow_and_stalled_streams():
    """The origin's limit of 2s is for each read, not for the whole reply."""
    slow, stalled = "/stream-slow", "/stream-stalled"
    with Client() as a, Client() as b:
        start = time.monotonic()
        for c, path in ((a, slow), (b, stalled)):
            c.send(request(url(path, gate=4, size=40_000, noise=1, h=FRESH)))
        a_body, b_body = a.body(*a.head()), b.body(*b.head())
        read(b_body, 10_000)
        for _ in range(3):
            time.sleep(0.9)
            origin.release(slow)
        assert b"".join(a_body) == noise(0, 40_000), "the slow body differs"
        assert cut_off(lambda: list(b_body)), "a stalled reply looked complete"
        took = time.monotonic() - start
        assert took < 4, f"the stalled reply was given up after {took:.1f}s"


def ranged(response, first, last, whole, what):
    """`response` is a 206 with the bytes `first` to `last` of noise."""
    size = str(last - first + 1)
    eq((response.status, response.headers.get("content-range"), response.headers.get("content-length")),
       (206, f"bytes {first}-{last}/{whole}", size), what)
    assert response.body == noise(first, last + 1), f"{what}: the bytes differ"


DATED = "Wed, 01 Jan 2025 00:00:00 GMT"


def range_on_a_hit():
    size = 10_000
    t = url("/range-hit", size=size, noise=1, h=[FRESH, 'ETag: "v1"', f"Last-Modified: {DATED}"])
    whole = 0, size - 1
    get(t)
    with Client() as c:

        def ask(*headers, method="GET"):
            c.send(request(t, method, headers))
            r = c.response(method)
            eq(r.headers.get("x-cache"), "HIT", f"{headers} X-Cache")
            return r

        for asked, (first, last) in {
            "0-99": (0, 99), "5000-5999": (5000, 5999), "-100": (9900, 9999), "9900-": (9900, 9999), "0-": whole,
            "9000-99999": (9000, 9999), "-99999": whole, "9999-9999": (9999, 9999),
        }.items():
            r = ask(f"Range: bytes={asked}")
            ranged(r, first, last, size, asked)
            eq((r.headers.get("etag"), r.headers.get("cache-control")), ('"v1"', "max-age=60"), f"{asked}: headers")
        for asked in ("10000-", "10000-10005", "-0"):
            r = ask(f"Range: bytes={asked}")
            eq((r.status, r.headers.get("content-range")), (416, "bytes */10000"), asked)
        for asked in ("bytes=0-1,5-6", "lines=0-1", "bytes=5-1", "bytes=a-b", "bytes="):
            r = ask(f"Range: {asked}")
            eq((r.status, r.headers.get("content-range"), len(r.body)), (200, None, size), asked)
        for asked in ("99999999999999999999999-", "0-99999999999999999999999", "-99999999999999999999999"):
            assert ask(f"Range: bytes={asked}").status in (200, 206, 416), asked
        for tag in ('"v1"', DATED):
            ranged(ask("Range: bytes=5-9", f"If-Range: {tag}"), 5, 9, size, f"If-Range: {tag}")
        for tag in ('"v2"', 'W/"v1"', "Thu, 02 Jan 2025 00:00:00 GMT", "junk"):
            r = ask("Range: bytes=5-9", f"If-Range: {tag}")
            eq((r.status, len(r.body)), (200, size), f"If-Range: {tag}")
        eq(ask("Range: bytes=5-9", 'If-None-Match: "v1"').status, 304, "Range with If-None-Match")
        r = ask("Range: bytes=5-9", method="HEAD")
        eq((r.status, r.headers.get("content-length")), (200, str(size)), "HEAD with Range")
        r = ask()
        eq((r.status, r.headers.get("accept-ranges")), (200, "bytes"), "no Range")
        assert r.body == noise(0, size), "the whole body differs"
    eq(count("/range-hit"), 1, "origin requests")


def range_on_a_miss():
    size = 10_000
    for path, asked in (("/range-miss", "Range: bytes=100-199"), ("/match-miss", 'If-None-Match: "v1"')):
        # `range`: an origin that would answer the part, if it were asked for it
        t = url(path, range=1, size=size, noise=1, h=[FRESH, 'ETag: "v1"'])
        r = get(t, [asked])
        eq(r.headers.get("x-cache"), "MISS", asked)
        if path == "/range-miss":
            ranged(r, 100, 199, size, asked)
        else:
            eq((r.status, r.body), (304, b""), asked)
        whole = get(t)
        cached(whole, "HIT", f"{path} afterwards")
        assert whole.body == noise(0, size), f"{path}: the stored body of {len(whole.body)} bytes differs"
        eq(count(path), 1, f"{path} origin requests")


def range_passed_to_the_origin():
    for path, size, headers, control in (
        ("/range-cookie", 1_000_000, [COOKIE], FRESH),
        ("/range-private", 1_000_000, [], "Cache-Control: private"),
        # past the 8 MiB of the largest object
        ("/range-large", 9_000_000, [], FRESH),
    ):
        t = url(path, range=1, size=size, noise=1, h=control)
        first = size - 5000
        asked = f"bytes={first}-{first + 999}"
        for attempt in ("first", "second"):
            before = len(origin.seen[path])
            ranged(get(t, [*headers, f"Range: {asked}"]), first, first + 999, size, f"{path}, {attempt}")
            assert asked in [h.get("range") for h in origin.seen[path][before:]], f"{path}: the Range stopped at Clot"
        r = get(t, headers)
        eq((r.status, len(r.body)), (200, size), f"{path} without Range")


def coalescing():
    replies = burst(url("/coalesce", delay=500, size=5000, h=FRESH), 200)
    eq({r.status for r in replies}, {200}, "statuses")
    eq(len({r.body for r in replies}), 1, "distinct bodies")
    eq(count("/coalesce"), 1, "origin requests")


def stale_while_refreshing():
    t = url("/stale", h="Cache-Control: max-age=1, stale-while-revalidate=30")
    first = get(t)
    origin.overrides["/stale"] = {"delay": ["1000"]}
    time.sleep(1.2)
    start = time.monotonic()
    replies = burst(t, 20)
    took = time.monotonic() - start
    assert took < 0.5, f"stale replies took {took:.2f}s"
    for r in replies:
        cached(r, "STALE", "during the refresh")
        eq(r.body, first.body, "stale body")
    time.sleep(1.3)
    eq(count("/stale"), 2, "origin requests")
    after = get(t)
    cached(after, "HIT", "after the refresh")
    assert after.body != first.body, "the refreshed body was not stored"


def failed_refresh_keeps_stale():
    failures = {"/refresh-500": {"status": ["500"]}, "/refresh-cut": {"cut": ["1"]}}
    targets = {p: url(p, size=100, h="Cache-Control: max-age=1, stale-while-revalidate=30") for p in failures}
    first = {p: get(t) for p, t in targets.items()}
    origin.overrides.update(failures)
    time.sleep(1.2)
    for attempt in (1, 2):
        for path, t in targets.items():
            r = get(t)
            cached(r, "STALE", f"{path} request {attempt}")
            eq(r.body, first[path].body, f"{path} body")
        time.sleep(0.3)
    for path in targets:
        assert count(path) >= 2, f"{path}: no refresh reached the origin"


def expiry_after_grace():
    t = url("/expire", h="Cache-Control: max-age=1, stale-while-revalidate=1")
    first = get(t)
    time.sleep(2.3)
    second = get(t)
    cached(second, "MISS", "after grace")
    assert second.body != first.body, "served the expired body"
    eq(count("/expire"), 2, "origin requests")


def slower_than_it_expires():
    path, n = "/late", 6
    t = url(path, gate=2, size=2000, noise=1, h="Cache-Control: max-age=1, must-revalidate")
    clients = [Client() for _ in range(n)]
    try:
        clients[0].send(request(t))
        first = clients[0].body(*clients[0].head())
        for c in clients[1:]:
            c.send(request(t))
        time.sleep(1.2)
        origin.release(path)
        eq(len(b"".join(first)), 2000, "first body")
        # nobody's second half is released yet, so they must all be at the origin together
        deadline = time.monotonic() + 2
        while count(path) < n:
            assert time.monotonic() < deadline, f"{count(path)} of {n} requests at the origin: the others queue"
            time.sleep(0.02)
        origin.release(path, n)
        for c in clients[1:]:
            eq(len(c.response().body), 2000, "body")
    finally:
        for c in clients:
            c.sock.close()
    # one slow reply says nothing about the next
    time.sleep(1.1)
    origin.release(path, 2)
    cached(get(t), "MISS", "a second later")
    cached(get(t), "HIT", "after it")


def refresh_slower_than_the_timeout():
    path = "/slow-refresh"
    t = url(path, size=3000, noise=1, h="Cache-Control: max-age=1, stale-while-revalidate=60")
    cached(get(t), "MISS", "first")
    time.sleep(1.1)
    # more than --origin-timeout in all, never silent for that long
    origin.overrides[path] = {"gate": ["5"]}
    cached(get(t), "STALE", "starts the refresh")
    for _ in range(3):
        time.sleep(0.8)
        origin.release(path)
    time.sleep(0.2)
    cached(get(t), "STALE", "after the slow refresh")


def credentials_bypass():
    t = url("/bypass", h=FRESH)
    public = get(t)
    for header in ("Cookie: session=1", "Authorization: Basic eDp5"):
        one, two = get(t, [header]), get(t, [header])
        cached(one, "PASS", header)
        cached(two, "PASS", header)
        eq(len({public.body, one.body, two.body}), 3, f"distinct bodies with {header}")
    again = get(t)
    cached(again, "HIT", "without credentials")
    eq(again.body, public.body, "cached body")
    private = url("/bypass-first", echo=1, h=FRESH)
    echoed = json.loads(get(private, ["Cookie: session=1"]).body)["headers"]
    eq(echoed.get("cookie"), "session=1", "Cookie forwarded to the origin")
    cached(get(private), "MISS", "after an authenticated request")


def unshareable_never_shared():
    cases = {
        "/set-cookie": [FRESH, "Set-Cookie: id={n}"],
        "/private": [FRESH, "Cache-Control: private"],
    }
    for path, fields in cases.items():
        t = url(path, delay=200, h=fields)
        replies = burst(t, 5) + [get(t), get(t)]
        eq({r.status for r in replies}, {200}, f"{path} statuses")
        eq(len({r.body for r in replies}), 7, f"{path} distinct bodies")
        eq(count(path), 7, f"{path} origin requests")
        if path == "/set-cookie":
            for r in replies:
                eq(r.headers.get("set-cookie"), "id=" + r.body.split()[1].decode(), "own cookie")


def ignored_cookie():
    t = url("/tracked", echo=1, h=FRESH)
    first = get(t, ["Cookie: _ga=1; _ga_X=2"])
    cached(first, "MISS", "first")
    assert "cookie" not in json.loads(first.body)["headers"], "cookie sent upstream on a cacheable fetch"
    cached(get(t, ["Cookie: _ga=3"]), "HIT", "other ignored cookie")
    cached(get(t), "HIT", "no cookie")
    eq(count("/tracked"), 1, "origin requests")
    cached(get(t, ["Cookie: _ga=1; session=2"]), "PASS", "ignored plus real cookie")


def vary_on_accept_encoding():
    t = url("/vary", echo=1, h=[FRESH, "Vary: Accept-Encoding"])
    gzip = get(t, ["Accept-Encoding: gzip"])
    cached(gzip, "MISS", "gzip")
    cached(get(t, ["Accept-Encoding: br, gzip"]), "HIT", "br, gzip")
    plain = get(t)
    cached(plain, "MISS", "no Accept-Encoding")
    for header in ("Accept-Encoding: identity", "Accept-Encoding: gzip;q=0"):
        r = get(t, [header])
        cached(r, "HIT", header)
        eq(r.body, plain.body, f"body for {header}")
    eq(json.loads(gzip.body)["headers"].get("accept-encoding"), "gzip", "upstream Accept-Encoding")
    assert "accept-encoding" not in json.loads(plain.body)["headers"], "Accept-Encoding sent upstream"
    eq(count("/vary"), 2, "origin requests")


def head_from_get_object():
    for path, warm in (("/head-warm", True), ("/head-cold", False)):
        t = url(path, size=3000, h=FRESH)
        if warm:
            get(t)
        with Client() as c:
            c.send(request(t, "HEAD") + request(t))
            head, full = c.response("HEAD"), c.response()
        eq((head.status, head.headers.get("content-length")), (200, "3000"), f"{path} HEAD")
        eq(head.headers.get("x-cache"), "HIT" if warm else "MISS", f"{path} HEAD X-Cache")
        cached(full, "HIT", f"{path} GET after HEAD")
        eq(len(full.body), 3000, f"{path} body")
        eq(count(path), 1, f"{path} origin requests")


def conditional_requests():
    t = url("/etag", size=500, h=[FRESH, 'ETag: "v1"'])
    get(t)
    with Client() as c:
        for match in ('"v1"', 'W/"v1"', '"x", "v1"'):
            c.send(request(t, headers=[f"If-None-Match: {match}"]))
            r = c.response()
            eq((r.status, r.headers.get("etag"), r.headers.get("x-cache")), (304, '"v1"', "HIT"), match)
        c.send(request(t, headers=['If-None-Match: "x"']))
        r = c.response()
        eq((r.status, len(r.body)), (200, 500), "non-matching tag")
    eq(count("/etag"), 1, "origin requests")


def pipelining():
    targets = [url(f"/pipe{i}", delay=300 if i == 0 else 0, h=FRESH) for i in range(6)]
    get(targets[3])
    with Client() as c:
        for state in ("first", "second"):
            c.send(b"".join(request(t) for t in targets))
            for i in range(6):
                eq(c.response().body.split()[0], f"/pipe{i}".encode(), f"{state} round, reply {i}")


def byte_by_byte():
    data = request(url("/bytes", size=300, h=FRESH), headers=["X-Pad: abc"])
    with Client() as c:
        for state in ("MISS", "HIT"):
            for i in range(len(data)):
                c.send(data[i : i + 1])
                time.sleep(0.001)
            r = c.response()
            cached(r, state, state)
            eq(len(r.body), 300, "body size")


def post_bodies():
    t = url("/post", echo=1)
    payload = bytes(range(97, 123)) * 12_000
    pieces = [b"hello ", b"chunked " * 2000, b"world"]
    chunked = request(t, "POST", ["Transfer-Encoding: chunked"])
    chunked += b"".join(b"%x;ext=1\r\n%s\r\n" % (len(p), p) for p in pieces) + b"0\r\nX-Trailer: 1\r\n\r\n"
    with Client() as c:
        for name, data, sent in (
            ("Content-Length", request(t, "POST", body=payload), payload),
            ("chunked", chunked, b"".join(pieces)),
        ):
            c.send(data)
            r = c.response()
            cached(r, "PASS", name)
            echoed = json.loads(r.body)
            eq(echoed["method"], "POST", "method")
            assert echoed["body"].encode("latin-1") == sent, f"{name}: origin got {len(echoed['body'])} bytes"
            eq(echoed["headers"].get("content-length"), str(len(sent)), f"{name}: upstream Content-Length")
    eq(count("/post"), 2, "origin requests")


def leader_disconnects():
    t = url("/abandon", delay=500, size=4000, h=FRESH)
    leader = Client()
    leader.send(request(t))
    time.sleep(0.1)
    others = [Client() for _ in range(5)]
    for c in others:
        c.send(request(t))
    time.sleep(0.1)
    leader.reset()
    for c in others:
        with c:
            r = c.response()
            eq((r.status, len(r.body)), (200, 4000), "waiter")
    cached(get(t), "HIT", "afterwards")
    eq(count("/abandon"), 1, "origin requests")


def origin_down():
    start = time.monotonic()
    replies = burst("/down", 10, port=down.port)
    eq({r.status for r in replies}, {502}, "statuses")
    assert time.monotonic() - start < 3, "waiters were slow to get the error"
    eq(get("/down", port=down.port).status, 502, "next request")
    assert down.proc.poll() is None, f"clot died: {down.tail()}"


def origin_silent():
    start = time.monotonic()
    replies = burst(url("/silent", hang=1), 10)
    took = time.monotonic() - start
    eq({r.status for r in replies}, {504}, "statuses")
    assert took < 4, f"504 after {took:.1f}s"
    eq(count("/silent"), 1, "origin requests")


def hup_without_a_certificate():
    down.proc.send_signal(signal.SIGHUP)
    time.sleep(0.2)
    eq(get("/after-hup", port=down.port).status, 502, "after SIGHUP")


def errors_are_logged():
    get("/logged?token=secret", port=down.port)
    line = f"clot: 502 GET {HOST}/logged: cannot connect to the origin\n"
    eventually(lambda: line in down.said(), "a line for the error")
    before = len(down.said())
    for i in range(200):
        get(f"/flood{i}", port=down.port)
    time.sleep(1.1)
    # both workers have a turn, which is when they tell
    for _ in range(20):
        get("/last", port=down.port)
    eventually(lambda: "more error" in down.said()[before:], "how many errors were left out")
    said = down.said()[before:]
    # two workers, ten lines a second each
    assert said.count("/flood") < 200, "every error of the flood got a line"
    assert "secret" not in down.said(), "a query reached the log"


def kept_alive_connection_closed():
    before = origin.drops
    for i in range(20):
        eq(get(url(f"/retry{i}", drop=1)).status, 200, f"request {i}")
    assert origin.drops > before, "no origin connection was ever reused"


def large_body_slow_reader():
    size = 7_000_000
    t = url("/large", size=size, h=FRESH)
    line = b"/large 1\n"
    want = (line * (size // len(line) + 1))[:size]
    for state in ("MISS", "HIT"):
        # smaller than the body plus the server's send buffer, so its writes come up short
        with Client(rcvbuf=262_144) as c:
            c.send(request(t))
            time.sleep(0.3)
            eq(get(url("/meanwhile")).status, 200, "another client during the slow read")
            c.pause = 0.001
            r = c.response()
            cached(r, state, state)
            assert r.body == want, f"{state}: body of {len(r.body)} bytes differs"


def purging():
    a, b = url("/purge-a", h=FRESH), url("/purge-b", h=FRESH)
    old = get(a)
    get(b)
    cached(get(a), "HIT", "before the purge")
    status = admin("/purge", headers=[f"X-Host: {HOST}", f"X-Target: {a}"]).status
    assert 200 <= status < 300, f"purge answered {status}"
    new = get(a)
    cached(new, "MISS", "purged key")
    assert new.body != old.body, "purged body came back"
    cached(get(b), "HIT", "other key")
    status = admin("/purge-all").status
    assert 200 <= status < 300, f"purge-all answered {status}"
    cached(get(a), "MISS", "a after purge-all")
    cached(get(b), "MISS", "b after purge-all")
    stats = json.loads(admin("/stats", "GET").body)
    missing = {"hits", "stale", "misses", "passes", "errors", "objects", "bytes", "evicted"} - set(stats)
    eq(missing, set(), "keys missing from /stats")
    assert stats["hits"] > 0 and stats["misses"] > 0 and stats["objects"] >= 2, stats


class Ruled:
    """A Clot of its own with this configuration; `clot` is that one until the end of the block."""

    def __init__(self, rules, *flags, tls=False):
        self.file = tempfile.NamedTemporaryFile("w", suffix=".conf")
        self.write(rules)
        self.server = Clot(origin.port, "--workers", "4", "--config", self.file.name, *flags, tls=tls)

    def write(self, rules):
        self.file.seek(0)
        self.file.truncate()
        self.file.write(rules)
        self.file.flush()

    def reload(self, rules, answer):
        self.write(rules)
        before = clot.said().count(answer)
        clot.proc.send_signal(signal.SIGHUP)
        eventually(lambda: clot.said().count(answer) > before, f"word of the reload: {answer}")

    def __enter__(self):
        global clot
        self.outer = clot
        self.server.start()
        clot = self.server
        return self

    def __exit__(self, *_):
        global clot
        clot = self.outer
        self.server.stop()
        self.file.close()


def lines_of(path, name):
    """What the last request for `path` said in header `name`: a list of one value, or empty."""
    return [v for k, v in origin.seen[path][-1].items() if k.lower() == name]


def purge_method(target, *headers, host=HOST):
    with Client(clot.admin) as c:
        c.send(request(target, "PURGE", headers, host=host))
        return c.response()


RULES = """
if cookie member* then set X-Member yes
if header User-Agent *phone* then set X-Device phone
if path /account/* /login then pass
if query preview=1 then pass
unset Cookie
drop-query utm_*
if host www.clot.test then set Host clot.test
ttl-from X-Cache-TTL
if path /long/* then ttl 1h
if status 404 then ttl 1
"""


def rules_decide_who_shares():
    with Ruled(RULES):
        t = url("/ruled", size=100, h=["Cache-Control: max-age=60", "N: {n}"])
        cached(get(t), "MISS", "a visitor")
        eq(lines_of("/ruled", "x-member"), [], "X-Member of a visitor")
        cached(get(t, [COOKIE, "Cookie: _ga=1"]), "HIT", "a visitor with cookies")
        member = get(t, ["Cookie: a=1; member_id=7"])
        cached(member, "MISS", "a member")
        eq(lines_of("/ruled", "x-member"), ["yes"], "X-Member of a member")
        eq(lines_of("/ruled", "cookie"), [], "cookies of a request for the cache")
        eq(member.headers["n"], "2", "the member's page")
        eq(get(t, ["Cookie: member_id=8"]).headers["n"], "2", "another member's page")
        eq(get(t).headers["n"], "1", "a visitor's page after the member's")
        for forged in ("X-Member: yes", "x-member: yes", "X_Member: yes"):
            eq(get(t, [forged]).headers["n"], "1", f"a visitor who says {forged}")
        # a member cannot hide it from the site either, which would store the visitor's page as the member's
        third = url("/listed", h=["Cache-Control: max-age=60"])
        get(third, ["Cookie: member_id=7", "Connection: keep-alive, X-Member"])
        eq(lines_of("/listed", "x-member"), ["yes"], "X-Member named in Connection")
        for agent in ("Some Phone 1", "Other PHONE 2"):
            phone = get(t, [f"User-Agent: {agent}"])
            eq(phone.headers["n"], "3", f"the page for {agent}")
        eq(sorted(v.strip() for v in phone.headers["vary"].split(",")), ["cookie", "user-agent"], "Vary")


def rules_pass():
    with Ruled(RULES):
        for path in ("/account/me", "/login"):
            t = url(path, h=FRESH)
            for _ in range(2):
                r = get(t, [COOKIE, "X-Member: yes", "X_Member: yes"])
                eq((r.status, r.headers["x-cache"]), (200, "PASS"), path)
            eq(lines_of(path, "cookie"), ["session=1"], f"cookies of {path}")
            eq(lines_of(path, "x-member") + lines_of(path, "x_member"), [], f"a forged X-Member on {path}")
            get(t, ["Cookie: member=1"])
            eq(lines_of(path, "x-member"), ["yes"], f"X-Member on {path}")
        eq(get(url("/q", h=FRESH) + "&preview=1").headers["x-cache"], "PASS", "a query that passes")
        body = b"x" * 100_000
        r = get(url("/login", echo=1), [COOKIE], "POST", body)
        eq((r.status, count("/login")), (200, 4), "a POST through the rules")
        # pipelined: the rewritten heads differ in length from what came
        with Client() as c:
            a, b = url("/pipe-a", size=10, h=FRESH), url("/pipe-b", size=2000, h=FRESH)
            c.send(b"".join(request(t, headers=h) for t, h in
                            ((a, [COOKIE]), (b + "&utm_x=1", ["Cookie: member=1"]), (a, []), (b, ["Cookie: member=2"]))))
            got = [c.response() for _ in range(4)]
        eq([len(r.body) for r in got], [10, 2000, 10, 2000], "pipelined bodies")
        eq([r.headers["x-cache"] for r in got], ["MISS", "MISS", "HIT", "HIT"], "pipelined states")


def rules_times():
    with Ruled(RULES, "--ttl", "0"):
        def states(t):
            return [get(t).headers["x-cache"] for _ in range(2)]

        eq(states(url("/none")), ["MISS", "PASS"], "a page nobody gives a time")
        eq(states(url("/from", h="X-Cache-TTL: 90s")), ["MISS", "HIT"], "ttl-from")
        eq(states(url("/junk", h="X-Cache-TTL: soon")), ["MISS", "PASS"], "ttl-from with junk")
        eq(states(url("/long/a", h="Cache-Control: max-age=0")), ["MISS", "HIT"], "ttl over max-age=0")
        for private in ("Cache-Control: private", "Cache-Control: no-store", "Set-Cookie: a=1"):
            got = states(url("/long/" + quote(private), h=private))
            assert "HIT" not in got, f"ttl made {private} shared: {got}"
        lost = url("/long/lost", status=404)
        eq(states(lost), ["MISS", "HIT"], "a 404")
        time.sleep(1.1)
        eq(get(lost).headers["x-cache"], "STALE", "a 404 after its second")


def rules_keys():
    with Ruled(RULES):
        t = url("/keys", h=FRESH)
        cached(get(t), "MISS", "plain")
        cached(get(t + "&utm_source=a&utm_medium=b"), "HIT", "with utm parameters")
        with Client() as c:
            c.send(request(t, host="WWW.clot.test"))
            cached(c.response(), "HIT", "with www")
        cached(get(t + "&other=1"), "MISS", "with another parameter")
        eq(json.loads(purge_method(t + "&utm_source=z", host="www.clot.test").body), {"purged": True}, "PURGE by another name")
        cached(get(t), "MISS", "after PURGE")
        get(t, ["Cookie: member=1"])
        eq(purge_method(t).status, 200, "PURGE")
        cached(get(t), "MISS", "a visitor after PURGE")
        cached(get(t, ["Cookie: member=1"]), "MISS", "a member after PURGE")
        eq(json.loads(purge_method("/nothing").body), {"purged": False}, "PURGE of nothing")
        # one byte at a time, then another request on the same connection
        with Client(clot.admin) as c:
            for b in request(t, "PURGE"):
                c.send(bytes([b]))
            eq(c.response().status, 200, "PURGE in single bytes")
            c.send(request("/stats"))
            eq(c.response().status, 200, "stats after PURGE")
    with Client() as c:
        c.send(request(t, "PURGE"))
        assert c.response().status >= 400, "the public port took a PURGE"


def rules_over_h2():
    with Ruled(RULES, tls=True):
        t = url("/h2-ruled", h=["Cache-Control: max-age=60", "N: {n}"])
        agent = ["-A", "a phone", "-b", "member=1"]
        first, second = h2(t, *agent), h2(t, *agent)
        eq((first.headers["x-cache"], second.headers["x-cache"]), ("MISS", "HIT"), "two members on a phone")
        eq((lines_of("/h2-ruled", "x-member"), lines_of("/h2-ruled", "x-device")), (["yes"], ["phone"]), "what the site got")
        eq(h2(t, "-H", "X-Member: yes").headers["n"], "2", "a visitor who forges X-Member")
        eq(get(t).headers["n"], "2", "a visitor over HTTP/1.1")


def rules_reload():
    with Ruled("ttl 60\n") as ruled:
        t = url("/reload", h="N: {n}")
        cached(get(t), "MISS", "before")
        cached(get(t), "HIT", "before, again")
        ruled.reload("ttl 60\nttl-from nowhere\n", "clot: reloaded\n")
        cached(get(t), "HIT", "after a reload that sets no header")
        ruled.reload("ttl 60\nif nonsense then pass\n", "Nothing was changed")
        assert ":2: " in clot.said(), clot.tail()
        cached(get(t), "HIT", "after rules that are wrong")
        # a page asked for under the old rules, which comes back under the new ones
        slow = url("/reload-slow", h="N: {n}", delay=1000)
        with Client() as c:
            c.send(request(slow, headers=["X-Member: yes"]))
            time.sleep(0.2)
            ruled.reload("ttl 60\nif cookie member then set X-Member yes\nunset cookie\n", "with an empty cache")
            eq(c.response().status, 200, "the page that was on its way")
        cached(get(t), "MISS", "after rules that set a header")
        cached(get(slow), "MISS", "the page made under the old rules")
        cached(get(slow), "HIT", "the page made under the new rules")
        wait = [Client() for _ in range(3)]
        for c in wait:
            c.send(request(url("/reload-wait", h="N: {n}", delay=700), headers=["Cookie: member=1"]))
        time.sleep(0.2)
        ruled.reload("ttl 60\nunset cookie\n", "with an empty cache")
        eq([c.response().status for c in wait], [200] * 3, "those who wait through a reload")
        for c in wait:
            c.sock.close()
        cached(get(url("/reload-wait", h="N: {n}", delay=700)), "MISS", "a member's page once nobody sets X-Member")


def rules_refused():
    for rules, wrong in (("path /a pass", ":1: this is no setting, and an action"), ("\n# fine\nif path /a pass", ":3: an if needs"),
                         ("set Cookie a=1", "cannot be set"), ("if header X a then ttl 5", "every visitor"),
                         ('set X-A "a', "quote"), ("ttl soon", "ttl wants"), ("workers many", ":1: workers wants"),
                         ("origin", "wants one value"), ("tls-listen 127.0.0.1:1", "go together")):
        ruled = Ruled(rules)
        for check in ([], ["--check"]):
            run = subprocess.run(ruled.server.args + check, capture_output=True, text=True, timeout=5)
            eq(run.returncode, 2, f"exit code for {rules!r}")
            assert wrong in run.stderr, f"{rules!r}: {run.stderr}"
    ruled = Ruled(RULES)
    fine = subprocess.run(ruled.server.args + ["--check"], capture_output=True, text=True, timeout=5)
    eq((fine.returncode, fine.stdout, fine.stderr), (0, "clot: no mistakes found\n", ""), "a file without mistakes")


def config_alone():
    """No flag but the file, and each thing that a reload can change."""
    def text(port, **more):
        lines = {"origin": f"127.0.0.1:{port}", "listen": f"127.0.0.1:{ports[0]}", "admin": f"127.0.0.1:{ports[1]}",
                 "workers": 2, "memory-mb": 64, "default-ttl": "1h", **{k.replace("_", "-"): v for k, v in more.items()}}
        return "".join(f"{k} {v}\n" for k, v in lines.items())

    ports = free_port(), free_port()
    other = Origin()
    other.start()
    with Ruled("") as ruled:
        clot.stop()
        ruled.write(text(origin.port))
        clot.args = [BIN, "--config", ruled.file.name]
        clot.port, clot.admin = clot.ports = ports
        clot.front = ports[0], False
        clot.start()
        cached(get("/alone"), "MISS", "first")
        cached(get("/alone"), "HIT", "a page kept for the default time")
        for i in range(30):
            get(url(f"/fat{i}", size=500_000))
        before = json.loads(admin("/stats", "GET").body)
        assert before["bytes"] > 10_000_000, before
        ruled.reload(text(other.port, memory_mb=2, default_ttl=0), "clot: reloaded\n")
        after = json.loads(admin("/stats", "GET").body)
        assert after["bytes"] <= 2 << 20, f"a smaller cache still holds {after}"
        get("/moved-origin")
        eq((origin.hits["/moved-origin"], other.hits["/moved-origin"]), (0, 1), "requests to the old and the new site")
        cached(get("/untimed"), "MISS", "a page without a time")
        cached(get("/untimed"), "PASS", "the same page with a default time of 0")
        ruled.reload(text(origin.port).replace("127.0.0.1:%d\nlisten" % origin.port, "localhost:%d\nlisten" % origin.port),
                     "clot: reloaded\n")
        eventually(lambda: get(f"/named{random.random()}").status == 200 and any(p.startswith("/named") for p in origin.hits),
                   "requests to a site that now has a name")
        ruled.reload(text(origin.port).replace("127.0.0.1:%d\nlisten" % origin.port, "nowhere.invalid:80\nlisten"),
                     "cannot find nowhere.invalid")
        eq(get("/still-there").status, 200, "a page while the new name cannot be found")
        ruled.reload(text(origin.port, workers=1), "cache-dir need a restart")
        eq(get("/after-all").status, 200, "a page after all the reloads")


def metrics(headers=()):
    """Every sample of /metrics by its name and labels."""
    text = admin("/metrics", "GET", headers).body.decode()
    return {k: float(v) for k, v in (line.rsplit(" ", 1) for line in text.splitlines() if not line.startswith("#"))}


def counted():
    """The metrics and the access log tell what clients saw."""
    with tempfile.TemporaryDirectory() as folder, Ruled(f"access-log {folder}/access.log\n", "--workers", "1") as ruled:
        log = Path(folder, "access.log")

        def lines(path=log):
            return [json.loads(line) for line in path.read_text().splitlines()]

        t = url("/seen", size=50_000, h=FRESH) + "&secret=1"
        cached(get(t), "MISS", "first")
        cached(get(t), "HIT", "second")
        eq(get(t, ["Range: bytes=0-9"]).status, 206, "a range")
        eq(get(url("/lost", status=404), [COOKIE]).status, 404, "a page that is not there")
        eq(get(url("/late", delay=300)).status, 200, "a slow page")
        with Client() as c:
            c.send(b"NONSENSE\r\n\r\n")
            assert c.response().status >= 400, "nonsense got an answer"
        with Client(rcvbuf=4096) as c:
            c.send(request(url("/left", size=30_000_000), headers=[COOKIE]))
            c.fill()
        eventually(lambda: len(lines()) == 7, "seven lines")
        got = lines()
        eq([(x["status"], x["cache"]) for x in got], [(200, "MISS"), (200, "HIT"), (206, "HIT"), (404, "PASS"), (200, "MISS"),
                                                     (got[5]["status"], "PASS"), (200, "PASS")], "statuses")
        eq([x.get("path") for x in got], ["/seen"] * 3 + ["/lost", "/late", None, "/left"], "paths")
        eq({x["host"] for x in got if "host" in x}, {HOST}, "hosts")
        assert "secret" not in log.read_text() and "session" not in log.read_text(), "the log has a query or a cookie"
        assert got[0]["bytes"] > 50_000 and got[2]["bytes"] < 1_000, got
        assert 300 <= got[4]["ms"] < 1_500, got[4]
        eq([x.get("cut", False) for x in got], [False] * 6 + [True], "cut answers")
        m = metrics()
        eq([m[f'clot_requests_total{{cache="{k}"}}'] for k in ("hit", "miss", "pass")], [2, 2, 2], "requests")
        eq([m[f'clot_answers_total{{code="{k}"}}'] for k in ("cut", "2xx")], [1, 4], "answers")
        eq(m['clot_request_seconds_count{cache="miss"}'], 2, "timed misses")
        assert 0.3 <= m['clot_request_seconds_sum{cache="miss"}'] < 1.5, m
        assert m['clot_origin_seconds_bucket{le="0.25"}'] < m["clot_origin_seconds_count"], "the slow page looks fast"
        # as logrotate does it
        log.rename(f"{folder}/old.log")
        get("/between")
        eventually(lambda: len(lines(Path(folder, "old.log"))) == 8, "a line in the file that was moved")
        clot.proc.send_signal(signal.SIGHUP)
        eventually(log.exists, "a new file")
        get("/after")
        eventually(lambda: [x["path"] for x in lines()] == ["/after"], "a line in the new file")
        eq(metrics()["clot_reloads_total"], 1, "reloads")
        # what was answered last is written before Clot is gone
        for i in range(50):
            get(f"/last{i}")
        clot.proc.send_signal(signal.SIGTERM)
        eq(clot.proc.wait(timeout=3), 0, "exit code")
        eq(len(lines()), 51, "lines at the end")
        os.mkfifo(f"{folder}/pipe")
        for bad in (f"{folder}/pipe", f"{folder}/no/such", folder):
            ruled.write(f"access-log {bad}\n")
            run = subprocess.run(clot.args, capture_output=True, text=True, timeout=5)
            assert run.returncode == 2 and "access-log" in run.stderr, f"{bad}: {run}"


def unread_access_log():
    """The standard output is a pipe that nobody reads: Clot must answer, and stop, all the same."""
    out, into = os.pipe()
    fcntl.fcntl(into, fcntl.F_SETPIPE_SZ, 4096)
    server = Clot(origin.port, "--workers", "1", "--access-log", "-")
    server.log = tempfile.TemporaryFile()
    server.proc = subprocess.Popen(server.args, stdout=into, stderr=server.log)
    os.close(into)
    try:
        eventually(lambda: server.proc.poll() is None and not socket.socket().connect_ex(("127.0.0.1", server.port)), "a server")
        with Client(server.port) as c:
            for i in range(300):
                c.send(request(f"/{'x' * 300}{i % 3}"))
                eq(c.response().status, 200, f"request {i}")
        time.sleep(0.5)
        server.proc.send_signal(signal.SIGTERM)
        eq(server.proc.wait(timeout=3), 0, "exit code")
        first = os.read(out, 4096).split(b"\n")[0]
        eq(json.loads(first)["status"], 200, "the first line")
    finally:
        os.close(out)
        server.stop()


def old_pages_for_a_failing_site():
    """Past its grace a page is only for a site that fails, and then nobody waits for the site twice."""
    with Ruled("default-ttl 1\ngrace 0\nkeep 1m\norigin-timeout 1\n"):
        fine = {p: get(url(p, size=100)) for p in ("/keep-500", "/keep-hang", "/keep-cut", "/keep-gone", "/keep-strict")}
        strict = url("/keep-strict-2", h="Cache-Control: max-age=1, must-revalidate")
        get(strict)
        time.sleep(1.2)
        cached(get(url("/keep-gone", size=100)), "MISS", "a page past its time from a site that is well")
        time.sleep(1.2)
        origin.overrides.update({"/keep-500": {"status": ["503"]}, "/keep-hang": {"hang": ["1"]}, "/keep-cut": {"cut": ["1"]},
                                 "/keep-gone": {"status": ["404"]}, "/keep-strict-2": {"status": ["500"]}})
        for path in ("/keep-500", "/keep-hang"):
            got = burst(url(path, size=100), 5)
            for r in got:
                cached(r, "STALE", path)
                eq(r.body, fine[path].body, f"{path}: the old page")
            begin = time.monotonic()
            cached(get(url(path, size=100)), "STALE", f"{path} again")
            assert time.monotonic() - begin < 0.5, "a visitor waited for a site known to fail"
        eq(get(url("/keep-gone", size=100)).status, 404, "a page that the site removed")
        eq(get(strict).status, 500, "a page that must be right")
        origin.overrides.clear()
        time.sleep(1.2)
        get(url("/keep-500", size=100))
        eventually(lambda: get(url("/keep-500", size=100)).headers["x-cache"] == "HIT", "a fresh page once the site is back")


def several_origins():
    """Requests go to each origin that is well, and nobody notices when one is not."""
    a, b = Origin(), Origin()
    for o in (a, b):
        o.start()
    with Ruled(f"origin 127.0.0.1:{a.port}\norigin 127.0.0.1:{b.port}\nhealth {HOST}/health\n") as ruled:
        clot.stop()
        clot.args = [BIN, "--config", ruled.file.name, "--listen", f"127.0.0.1:{clot.port}", "--admin", f"127.0.0.1:{clot.admin}"]
        clot.start()

        def share(tag):
            for i in range(40):
                # its own connection to the site: a POST never gets a used one
                eq(get(f"/{tag}{i}", [COOKIE], "POST", b"x").status, 200, f"{tag}{i}")
            return [sum(n for p, n in o.hits.items() if p.startswith(f"/{tag}")) for o in (a, b)]

        both = share("both")
        assert min(both) >= 10, f"not shared out: {both}"
        eventually(lambda: a.hits["/health"] and b.hits["/health"], "checks of both")
        eq(a.seen["/health"][0].get("Host") or a.seen["/health"][0].get("host"), HOST, "Host of a check")
        b.overrides["/health"] = {"status": ["503"]}
        deadline = time.monotonic() + 15
        while metrics()["clot_origins_down"] != 1:
            assert time.monotonic() < deadline, "the sick origin still counts as well"
            time.sleep(0.2)
        eq(share("one"), [40, 0], "requests while one is down")
        assert "does not answer" in clot.said(), clot.tail()
        b.overrides.clear()
        deadline = time.monotonic() + 10
        while metrics()["clot_origins_down"]:
            assert time.monotonic() < deadline, "the origin that is well again counts as down"
            time.sleep(0.2)
        assert min(share("again")) >= 10, "not shared out again"
        # one that refuses connections costs nobody an error, before any check has seen it
        dead = free_port()
        ruled.reload(f"origin 127.0.0.1:{dead}\norigin 127.0.0.1:{a.port}\n", "clot: reloaded")
        eq(share("dead")[0], 40, "requests next to a dead origin")


def admin_token():
    with tempfile.TemporaryDirectory() as folder:
        token = Path(folder, "token")
        token.write_text("correct horse battery\n")
        with Ruled(f"admin-token-file {token}\n") as ruled:
            t = url("/token", h=FRESH)
            get(t)
            for wrong in ([], ["Authorization: Bearer wrong"], ["Authorization: Bearer correct horse batter"], ["Authorization: Bearer "],
                          ["Authorization: Basic correct horse battery"], ["Authorization: correct horse battery"]):
                for path, method in (("/stats", "GET"), ("/metrics", "GET"), ("/advice", "GET"), ("/purge-all", "POST"),
                                     ("/purge-tag", "POST"), ("/nothing", "GET")):
                    eq(admin(path, method, wrong).status, 401, f"{path} with {wrong}")
                eq(purge_method(t, *wrong).status, 401, f"PURGE with {wrong}")
            cached(get(t), "HIT", "a page that nobody was allowed to purge")
            right = "Authorization: bearer correct horse battery"
            eq(metrics([right])["clot_cache_objects"], 1, "objects")
            eq(json.loads(purge_method(t, right).body), {"purged": True}, "PURGE with the token")
            eq(json.loads(admin("/purge-tag", headers=[right, "X-Tag: none"]).body), {"purged": 0}, "purge-tag with the token")
            token.write_text("another one, just as long")
            clot.proc.send_signal(signal.SIGHUP)
            eventually(lambda: admin("/stats", "GET", [right]).status == 401, "the old token refused")
            token.write_text("short")
            run = subprocess.run(clot.args, capture_output=True, text=True, timeout=5)
            assert run.returncode == 2 and "at least 16" in run.stderr and "short" not in run.stderr, run
            assert "horse" not in clot.said(), "a token in the log"


class Panel:
    """`clot panel` in a terminal of its own."""

    def __init__(self, *args):
        self.tty, self.inner = pty.openpty()
        fcntl.ioctl(self.inner, termios.TIOCSWINSZ, struct.pack("HHHH", 36, 120, 0, 0))
        self.before = termios.tcgetattr(self.inner)
        self.proc = subprocess.Popen([BIN, "panel", *args], stdin=self.inner, stdout=self.inner, stderr=self.inner,
                                     env={**os.environ, "TERM": "xterm-256color"})
        self.seen = ""

    def shows(self, text, seconds=6):
        deadline = time.monotonic() + seconds
        while text not in self.seen:
            left = deadline - time.monotonic()
            assert left > 0, f"no {text!r} in {self.seen[-600:]!r}"
            if select.select([self.tty], [], [], left)[0]:
                # without what moves the cursor and colors the text
                self.seen += re.sub(r"\x1b(\[[0-9;?<>=]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\\\)|[@-Z\\\\^_])", "", os.read(self.tty, 65536).decode(errors="replace"))

    def press(self, keys):
        self.seen = ""
        os.write(self.tty, keys)

    def ends(self, code):
        eq(self.proc.wait(5), code, "exit status of the panel")
        eq(termios.tcgetattr(self.inner), self.before, "the terminal after the panel")

    def close(self):
        self.proc.kill()
        self.proc.wait()
        os.close(self.tty)
        os.close(self.inner)


def panel():
    with tempfile.TemporaryDirectory() as folder:
        token, other = Path(folder, "token"), Path(folder, "other")
        token.write_text("correct horse battery\n")
        other.write_text("another one, just as long")
        with Ruled(f"admin-token-file {token}\n"):
            get(url("/panel", h=FRESH))
            place = f"127.0.0.1:{clot.admin}"
            for args, wrong in (([], "add --admin-token-file"), (["--admin-token-file", other], "another token")):
                run = subprocess.run([BIN, "panel", place, *args], capture_output=True, text=True, timeout=5)
                assert run.returncode == 2 and wrong in run.stderr and "just as long" not in run.stderr, run
            run = subprocess.run([BIN, "panel", place, "--admin-token-file", token], capture_output=True, text=True, timeout=5, stdin=subprocess.DEVNULL)
            assert run.returncode == 2 and "needs a terminal" in run.stderr, run
            run = subprocess.run([BIN, "panel", f"127.0.0.1:{clot.port}"], capture_output=True, text=True, timeout=5)
            assert run.returncode == 2 and "not the --admin address" in run.stderr, run
            for leave in (b"q", b"\x03"):
                shown = Panel("--admin-token-file", token, place)
                try:
                    shown.shows("Visitors")
                    shown.press(b"\t")
                    shown.shows("Awaiting site")
                    shown.press(b"\t")
                    shown.shows("connected")
                    shown.press(leave)
                    shown.ends(0)
                finally:
                    shown.close()
            shown = Panel(place, "--admin-token-file", token)
            try:
                shown.shows("Visitors")
                clot.stop()
                shown.shows("does not answer")
                shown.seen = ""
                clot.start()
                shown.shows("Visitors")
                token.write_text("a new one, just as long")
                clot.proc.send_signal(signal.SIGHUP)
                shown.shows("another token")
                shown.ends(2)
            finally:
                shown.close()


def panel_and_a_trickle():
    """A byte now and then must not keep the panel from its keys."""
    with socket.create_server(("127.0.0.1", 0)) as slow:
        def drip():
            while True:
                try:
                    peer, _ = slow.accept()
                    with peer:
                        while True:
                            peer.sendall(b"H")
                            time.sleep(0.2)
                except OSError:
                    if slow.fileno() < 0:
                        return
        threading.Thread(target=drip, daemon=True).start()
        shown = Panel(f"127.0.0.1:{slow.getsockname()[1]}")
        try:
            shown.shows("does not answer")
            shown.press(b"q")
            shown.ends(0)
        finally:
            shown.close()
    run = subprocess.run([BIN, "panel", "\x1b[2J"], capture_output=True, text=True, timeout=5)
    assert run.returncode == 2 and "\x1b" not in run.stderr, run


def flags_win():
    with Ruled("workers 1\ndefault-ttl 0\norigin 127.0.0.1:1\n", "--ttl", "1m"):
        cached(get("/flags"), "MISS", "first")
        cached(get("/flags"), "HIT", "a page kept as the flag says")


def client_address():
    t = url("/address")
    get(t, [COOKIE])
    eq(lines_of("/address", "x-forwarded-for"), ["127.0.0.1"], "X-Forwarded-For")
    get(t, [COOKIE, "X-Forwarded-For: 10.0.0.1", "x-forwarded-for: 10.0.0.2"])
    eq(lines_of("/address", "x-forwarded-for"), ["10.0.0.1, 10.0.0.2, 127.0.0.1"], "X-Forwarded-For of a proxy")
    get(url("/address-cached", h=FRESH))
    eq(lines_of("/address-cached", "x-forwarded-for"), [], "X-Forwarded-For of a page for everybody")


def many_headers():
    many = [f"X-H{i}: {'v' * 200}" for i in range(110)]
    eq(get(url("/many"), many).status, 200, "110 headers in 23 KB")


def refused(data):
    def check():
        with Client() as c:
            c.send(data)
            status = c.response().status
        assert 400 <= status < 500, f"answered {status}"
        eq(get(url("/survive", h=FRESH)).status, 200, "next request")
        eq(count("/refused"), 0, "requests forwarded to the origin")

    return check


def bad_requests():
    def post(*headers, body):
        lines = ["POST /refused HTTP/1.1", f"Host: {HOST}", *headers]
        return ("\r\n".join(lines) + "\r\n\r\n").encode() + body

    chunked = "Transfer-Encoding: chunked"
    return {
        "Content-Length with Transfer-Encoding": post("Content-Length: 5", chunked, body=b"0\r\n\r\n"),
        "conflicting Content-Length": post("Content-Length: 3", "Content-Length: 5", body=b"abcde"),
        "bad chunk size": post(chunked, body=b"zz\r\nabc\r\n0\r\n\r\n"),
        "huge header": request("/refused", headers=["X-Big: " + "a" * 40_000]),
        "garbage request line": b"NONSENSE\r\n\r\n",
        "missing Host": b"GET /refused HTTP/1.1\r\n\r\n",
    }


def momentary_failure_is_not_remembered():
    for status in (503, 429):
        path = f"/flaky-{status}"
        t = url(path, h=FRESH)
        origin.overrides[path] = {"status": [str(status)]}
        eq(get(t).status, status, "the failing request")
        del origin.overrides[path]
        cached(get(t), "MISS", f"after the {status}")
        cached(get(t), "HIT", f"second request after the {status}")
        eq(count(path), 2, f"{path} origin requests")


def redirected_variant_keeps_the_page():
    t = url("/proto", h=FRESH)
    https, http = ["X-Forwarded-Proto: https"], ["X-Forwarded-Proto: http"]
    page = get(t, https)
    cached(page, "MISS", "https")
    origin.overrides["/proto"] = {"status": ["302"], "h": ["Location: https://clot.test/proto"]}
    eq(get(t, http).status, 302, "http")
    again = get(t, https)
    cached(again, "HIT", "https after the redirect")
    eq(again.body, page.body, "body")
    eq(count("/proto"), 2, "origin requests")


def refusal_of_one_request():
    t = url("/forbidden", h=FRESH)
    origin.overrides["/forbidden"] = {"status": ["403"]}
    eq(get(t, ["User-Agent: blocked"]).status, 403, "the refused request")
    del origin.overrides["/forbidden"]
    cached(get(t), "MISS", "another client")
    cached(get(t), "HIT", "a third client")


def made_up_protocols():
    t = url("/junk-proto", h=FRESH)
    https = ["X-Forwarded-Proto: https"]
    page = get(t, https)
    for i in range(1, 21):
        eq(get(t, [f"X-Forwarded-Proto: junk{i}"]).status, 200, f"junk{i}")
    again = get(t, https)
    cached(again, "HIT", "https after 20 junk values")
    eq(again.body, page.body, "body")


def forwarded_host_not_cached():
    t = url("/forwarded", echo=1, h=FRESH)
    get(t, ["X-Forwarded-Host: evil.example"])
    other = get(t)
    cached(other, "HIT", "another client")
    assert b"evil.example" not in other.body, "the stored body has the other client's X-Forwarded-Host"


def slow_readers_of_private_bodies():
    server = Clot(origin.port, "--workers", "1", "--memory-mb", "16")
    readers = []
    try:
        server.start()
        # 100 MB of answers: more than the 64 MiB (max_body) a worker may hold in flight
        for i in range(20):
            c = Client(server.port, rcvbuf=4096)
            readers.append(c)
            c.send(request(url(f"/slow{i}", size=5_000_000), headers=["Cookie: session=1"]))
            try:
                c.sock.recv(64)  # its answer is under way before the next one is asked for
            except ConnectionError:
                pass
        # as big as the others: the room left by the readers must not be enough for it
        size = 5_000_000
        cached(get(url("/slow-miss", h=FRESH, size=size), port=server.port), "MISS", "another client's miss")
        cached(get(url("/slow-cookie", size=size), ["Cookie: session=2"], port=server.port), "PASS", "a cookie request")
        assert server.proc.poll() is None, f"clot exited with {server.proc.returncode}: {server.tail()}"
    finally:
        for c in readers:
            c.sock.close()
        server.stop()


def many_readers_of_one_page():
    size = 7_000_000
    t = url("/film", size=size, noise=1, h=FRESH)
    server = Clot(origin.port, "--workers", "1", "--memory-mb", "512")
    readers = []
    try:
        server.start()
        get(t, port=server.port)
        # 168 MB of answers from 7 MB of memory: more than the 128 MiB a worker may hold for slow clients
        for _ in range(24):
            c = Client(server.port, rcvbuf=65_536)
            readers.append(c)
            c.send(request(t))
        time.sleep(0.3)
        for i, c in enumerate(readers):
            r = c.response()
            cached(r, "HIT", f"reader {i}")
            assert r.body == noise(0, size), f"reader {i}: body of {len(r.body)} bytes differs"
    finally:
        for c in readers:
            c.sock.close()
        server.stop()


def endless_streams():
    """No Cache-Control: only its type, or its age, tells that it never ends. The origin's limit is 2s."""
    for path, fields in (("/events", ["Content-Type: text/event-stream"]), ("/endless", [])):
        t = url(path, gate=1000, size=10_000, mode="chunked", h=fields)
        with Client() as first, Client() as second:
            first.send(request(t))
            a = first.body(*first.head())
            read(a, 10)
            second.send(request(t))
            deadline = time.monotonic() + 4
            while count(path) < 2:
                assert time.monotonic() < deadline, f"{path}: the second reader still waits"
                time.sleep(0.2)
                origin.release(path)
            b = second.body(*second.head())
            read(b, 10)
            # one at a time: the two replies take them in turn
            for _ in range(10):
                origin.release(path)
                time.sleep(0.01)
            next(a), next(b)
        deadline = time.monotonic() + 4
        while origin.abandoned[path] < 2:
            assert time.monotonic() < deadline, f"{path}: {origin.abandoned[path]} of 2 fetches ended with their readers"
            origin.release(path)
            time.sleep(0.05)


def cpu_seconds(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def raises_its_own_limit():
    server = Clot(origin.port, "--workers", "2",
                  preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (200, 4096)))
    waiting = []
    try:
        server.start()
        for i in range(400):
            waiting.append(Client(server.port))
            waiting[-1].send(request(url(f"/patient{i}", delay=1500, h="Cache-Control: private")))
        for i, c in enumerate(waiting):
            eq(c.response().status, 200, f"request {i} of 400 at once, with a soft limit of 200")
    finally:
        for c in waiting:
            c.sock.close()
        server.stop()


def nobody_reads_the_log():
    """The pipe is full after a few lines, and Clot must not wait for it."""
    out, into = os.pipe()
    fcntl.fcntl(into, fcntl.F_SETPIPE_SZ, 4096)
    server = Clot(free_port(), "--workers", "1")
    server.start(stderr=into)
    os.close(into)
    try:
        for i in range(12):
            for j in range(15):
                eq(get(f"/{'x' * 190}{i}-{j}", port=server.port).status, 502, "with nobody reading")
            time.sleep(0.25)
        os.set_blocking(out, False)
        text = b""
        deadline = time.monotonic() + 5
        # what was kept comes once somebody reads, and then how many more there were
        while b"more error" not in text:
            assert time.monotonic() < deadline, f"nothing of what was left out in {text[-300:]}"
            get("/again", port=server.port)
            try:
                text += os.read(out, 65536)
            except BlockingIOError:
                time.sleep(0.02)
        for line in text.splitlines()[:-1]:
            assert line.startswith(b"clot: ") and (line.endswith(b"origin") or b" more error" in line), f"a torn line: {line}"
    finally:
        os.close(out)
        server.stop()


def site_by_name():
    """`localhost` may be ::1 first, where nobody listens."""
    server = Clot(origin.port, "--workers", "2", origin="localhost")
    try:
        server.start()
        for i in range(4):
            eq(get(url(f"/named{i}", size=300), port=server.port).status, 200, f"request {i}")
    finally:
        server.stop()
    for wrong in ("localhost", "localhost:", ":80", "localhost:0", "localhost:99999", "http://localhost:80", "a b:80"):
        done = subprocess.run([BIN, "--origin", wrong], capture_output=True, text=True, timeout=5)
        eq(done.returncode, 2, f"exit code for {wrong!r}")
        assert done.stderr.startswith("clot: --origin wants"), done.stderr
    done = subprocess.run([BIN, "--origin", "nowhere.invalid:80"], capture_output=True, text=True, timeout=20)
    eq((done.returncode, done.stderr), (1, "clot: cannot find nowhere.invalid\n"), "a name that does not exist")


def more_clients_than_descriptors():
    def limit():
        resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))

    server = Clot(origin.port, "--workers", "1", preexec_fn=limit)
    idle = []
    try:
        server.start()
        # close-delimited, so that no pooled origin connection is left for the miss below
        warm = url("/fd-warm", mode="close", h=FRESH)
        with Client(server.port) as first:
            first.send(request(warm))
            first.response()
            for _ in range(300):
                c = Client(server.port)
                idle.append(c)
                c.send(request(warm))
            time.sleep(0.3)
            start, spent = time.monotonic(), cpu_seconds(server.proc.pid)
            time.sleep(0.5)
            busy = (cpu_seconds(server.proc.pid) - spent) / (time.monotonic() - start)
            assert busy < 0.5, f"{busy:.0%} of a CPU used while idle"
            miss = url("/fd-miss", h=FRESH)
            try:
                first.send(request(miss))
                reply = first.response()
            except (ConnectionError, EOFError):
                # closed to make room: then a new client must get in
                reply = get(miss, port=server.port)
            cached(reply, "MISS", "a miss with every client slot taken")
    finally:
        for c in idle:
            c.sock.close()
        server.stop()


def options_on_a_closing_connection():
    before = origin.drops
    for i in range(3):
        # one client connection, so both requests use the same worker's pool
        with Client() as c:
            c.send(request(url(f"/options-warm{i}", drop=1)))
            eq(c.response().status, 200, "warm-up")
            c.send(request(url(f"/options{i}"), "OPTIONS"))
            eq(c.response("OPTIONS").status, 200, f"OPTIONS {i}")
    assert origin.drops > before, "no origin connection was ever reused"


def tls_requests():
    t = url("/tls", size=20_000, noise=1, h=FRESH)
    big = url("/tls-big", size=7_000_000, noise=1, h=FRESH)
    with Client() as c:
        eq((c.sock.version(), c.sock.selected_alpn_protocol()), ("TLSv1.3", "http/1.1"), "handshake")
        for target, size in ((t, 20_000), (big, 7_000_000)):
            for state in ("MISS", "HIT", "HIT"):
                c.send(request(target))
                r = c.response()
                cached(r, state, target)
                assert r.body == noise(0, size), f"{target}, {state}: body of {len(r.body)} bytes differs"
        c.send(request(url("/tls-post", echo=1), "POST", body=b"a=1&b=2"))
        r = c.response()
        cached(r, "PASS", "POST")
        echoed = json.loads(r.body)
        eq((echoed["method"], echoed["body"]), ("POST", "a=1&b=2"), "POST at the origin")
        eq(echoed["headers"].get("x-forwarded-proto"), "https", "X-Forwarded-Proto of the POST")
    with Client(alpn=None) as c:
        c.send(request(t))
        cached(c.response(), "HIT", "a client without ALPN")


def tls_forwarded_proto():
    games = (
        ["X-Forwarded-Proto: http"],
        ["X-Forwarded-Proto: https", "x-forwarded-proto: http"],
        ["Connection: X-Forwarded-Proto"],
        ["X-Forwarded-Proto: http", "Connection: close, x-forwarded-proto"],
        ["Connection: keep-alive", "X-Forwarded-Proto: junk", "Connection:X-FORWARDED-PROTO"],
    )
    for i, game in enumerate(games):
        t = url(f"/proto-game{i}", echo=1, h=FRESH)
        private = get(t, [*game, COOKIE])
        cached(private, "PASS", f"{game} with a cookie")
        first = get(t, game)
        cached(first, "MISS", f"{game}")
        for r in (private, first):
            eq(json.loads(r.body)["headers"].get("x-forwarded-proto"), "https", f"{game} at the origin")
        honest = get(t)
        cached(honest, "HIT", f"a client after {game}")
        eq(honest.body, first.body, f"body after {game}")


def tls_half_close_after_two_requests():
    """The first answer does not fit in one write, so the second request waits when the client says goodbye."""
    first, second = url("/bye-1", size=300_000, noise=1, h=FRESH), url("/bye-2", size=20, noise=1)
    get(first)  # from the cache, it is all there to send at once
    received, to_send = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = tls_context("http/1.1").wrap_bio(received, to_send, server_hostname=HOST)
    with socket.create_connection(("127.0.0.1", clot.front[0]), 5) as s:
        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                s.sendall(to_send.read())
                received.write(s.recv(65536))
        tls.write(request(first) + request(second))
        try:
            tls.unwrap()
        except ssl.SSLWantReadError:
            pass
        s.sendall(to_send.read())
        while data := s.recv(65536):
            received.write(data)
    got = b""
    try:
        while data := tls.read(65536):
            got += data
    except ssl.SSLZeroReturnError:
        pass  # close_notify
    eq(got.count(b"HTTP/1.1 200"), 2, "answers")
    assert got.endswith(b"\r\n\r\n" + noise(0, 20)), "the second body differs"


# The largest upload, and the memory that leaves a worker room for just one of them.
LARGEST = 64 * 1024 * 1024
LEAST_MEMORY = "--workers", "1", "--memory-mb", "16"


def upload(front, size, held=0):
    c = Client(*front)
    c.send(request("/upload", "POST", [f"Content-Length: {size}"]) + bytes(size - held))
    return c


def pages_during_an_upload():
    server = Clot(origin.port, *LEAST_MEMORY, tls=True)
    try:
        server.start()
        with upload((server.port, False), LARGEST - 20, held=1):
            time.sleep(0.3)
            for i in range(3):
                with Client(*server.front) as c:
                    c.send(request(url("/upload-page", h=FRESH)))
                    eq(c.response().status, 200, f"page {i} while an upload is held")
    finally:
        server.stop()


def largest_uploads():
    server = Clot(origin.port, *LEAST_MEMORY, tls=True)
    try:
        server.start()
        for size in (LARGEST - 1000, LARGEST):
            with upload(server.front, size) as c:
                eq(c.response().status, 200, f"upload of {size} bytes")
    finally:
        server.stop()


def renewed_certificate():
    folder = Path(cert).parent
    target = url("/renewed", h=FRESH)
    with Client() as early:
        early.send(request(target))
        cached(early.response(), "MISS", "before")
        old = Path(cert).read_bytes()
        make_certificate(folder)
        new = Path(cert).read_bytes(), Path(key).read_bytes()
        assert new[0] != old, "openssl made the same certificate twice"
        clot.proc.send_signal(signal.SIGHUP)
        eventually(lambda: "clot: reloaded" in clot.said(), "word of the new certificate")
        # Client trusts nothing but what is in `cert` now
        cached(get(target), "HIT", "a new connection, with the cache as it was")
        early.send(request(target))
        cached(early.response(), "HIT", "a connection from before")
        for broken in (b"nonsense", b""):
            Path(key).write_bytes(broken)
            seen = clot.said().count("Nothing was changed")
            clot.proc.send_signal(signal.SIGHUP)
            eventually(lambda: clot.said().count("Nothing was changed") > seen, "word of the bad key")
            cached(get(target), "HIT", f"after a key that says {broken}")
        Path(key).write_bytes(new[1])


def wrong_protocol_on_the_tls_port():
    hello = b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + noise(0, 506)
    for what, data in (
        ("plain HTTP", request("/refused")),
        ("noise", noise(0, 5000)),
        ("a record too long", b"\x16\x03\x01\xff\xff" + noise(0, 20_000)),
        ("a malformed ClientHello", hello),
    ):
        with Client(clot.front[0]) as c:
            reply = b""
            try:
                c.send(data)
                while piece := c.sock.recv(4096):
                    reply += piece
            except ConnectionError:
                pass
            except TimeoutError:
                raise AssertionError(f"the connection stays open after {what}") from None
            assert b" 200 " not in reply, f"{what} was answered: {reply[:100]!r}"
    with Client(clot.front[0]) as c:
        c.send(hello[:100])
    context = tls_context()
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
    with socket.create_connection(("127.0.0.1", clot.front[0]), 5) as s:
        try:
            context.wrap_socket(s, server_hostname=HOST)
        except (ssl.SSLError, ConnectionError):
            pass
        else:
            raise AssertionError("TLS 1.2 was accepted")
    eq(get(url("/survive")).status, 200, "the next client")
    eq(count("/refused"), 0, "requests forwarded to the origin")


def curl_line(*args):
    """A curl command that knows the certificate and where HOST is."""
    port = clot.front[0]
    return ["curl", "-sSg", "--http2", "--max-time", "10", "--cacert", cert, "-H", f"Host: {HOST}",
            "--resolve", f"{HOST}:{port}:127.0.0.1", *args]


def curl(*args, stdin=None):
    return subprocess.run(curl_line(*args), stdin=stdin, capture_output=True)


def h2_url(target):
    return f"https://{HOST}:{clot.front[0]}{target}"


def h2(target, *args, stdin=None):
    done = curl("-i", *args, h2_url(target), stdin=stdin)
    eq((done.returncode, done.stderr), (0, b""), f"curl {target}")
    out = done.stdout
    while True:
        head, _, out = out.partition(b"\r\n\r\n")
        assert head.startswith(b"HTTP/2 "), f"{target}: not HTTP/2 but {head[:20]!r}"
        status, headers = parse_head(head)
        if status >= 200:
            return Response(status, headers, out)


def h2_requests():
    size = 20_000
    t = url("/h2", size=size, noise=1, h=[FRESH, 'ETag: "v1"'])
    for state in ("MISS", "HIT"):
        r = h2(t)
        cached(r, state, state)
        assert r.body == noise(0, size), f"{state}: body of {len(r.body)} bytes differs"
    r = h2(t, "-I")
    cached(r, "HIT", "HEAD")
    eq((r.headers.get("content-length"), r.body), (str(size), b""), "HEAD")
    r = h2(t, "-H", 'If-None-Match: "v1"')
    eq((r.status, r.headers.get("etag"), r.body), (304, '"v1"', b""), "If-None-Match")
    ranged(h2(t, "-H", "Range: bytes=5000-5999"), 5000, 5999, size, "Range")
    eq(h2(t, "-H", "Range: bytes=20000-").status, 416, "Range past the end")
    eq(count("/h2"), 1, "origin requests")

    # larger than the first flow-control window
    payload = bytes(range(97, 123)) * 12_000
    with tempfile.NamedTemporaryFile() as file:
        file.write(payload)
        file.flush()
        for name, args in (("sized", ["--data-binary", f"@{file.name}"]), ("unsized", ["-X", "POST", "-T", "-"])):
            with open(file.name) as stdin:
                r = h2(url("/h2-post", echo=1), *args, "-H", "Cookie: a=1; b=2", "-H", "X-Forwarded-Proto: http",
                       stdin=stdin)
            cached(r, "PASS", f"{name} POST")
            echoed = json.loads(r.body)
            eq((echoed["method"], len(echoed["body"])), ("POST", len(payload)), f"{name} POST at the origin")
            assert echoed["body"].encode() == payload, f"{name} POST: the body differs"
            got = {n: echoed["headers"].get(n) for n in ("host", "cookie", "x-forwarded-proto")}
            eq(got, {"host": HOST, "cookie": "a=1; b=2", "x-forwarded-proto": "https"}, f"{name} POST headers")


def h2_parallel():
    size, slow = 30_000, 7
    targets = [url(f"/h2-many{i}", size=size, h=FRESH, delay=1500 if i == slow else 0) for i in range(50)]
    with tempfile.TemporaryDirectory() as folder:
        args = [a for i, t in enumerate(targets) for a in ("-o", f"{folder}/{i}", h2_url(t))]
        done = curl("-Z", "--parallel-max", "50", "-w",
                    "%{urlnum} %{http_version} %{http_code} %{num_connects} %{time_total}\n", *args)
        eq((done.returncode, done.stderr), (0, b""), "curl")
        rows = [line.split() for line in done.stdout.decode().splitlines()]
        eq(len(rows), 50, "answers")
        eq({(version, code) for _, version, code, _, _ in rows}, {("2", "200")}, "versions and statuses")
        eq(sum(int(connects) for *_, connects, _ in rows), 1, "connections")
        for i, *_, took in rows:
            if int(i) != slow:
                assert float(took) < 1, f"/h2-many{i} took {took}s behind the slow page"
            line = f"/h2-many{i} 1\n".encode()
            eq(Path(folder, i).read_bytes() == (line * size)[:size], True, f"/h2-many{i} has its own body")


def h2_large_bodies():
    # too large to be stored, then not
    for path, size, state in (("/h2-20mb", 20_000_000, None), ("/h2-7mb", 7_000_000, "HIT")):
        t = url(path, size=size, noise=1, h=FRESH)
        h2(t)
        r = h2(t)
        eq(r.status, 200, path)
        assert r.body == noise(0, size), f"{path}: body of {len(r.body)} bytes differs"
        if state:
            cached(r, state, path)


def h2_origin_dies_midway():
    for mode in ("sized", "chunked"):
        path = f"/h2-dies-{mode}"
        t = url(path, mode=mode, size=200_000, noise=1, h=FRESH)
        origin.overrides[path] = {"cut": ["1"]}
        done = curl(h2_url(t))
        assert done.returncode, f"{path}: curl took {len(done.stdout)} bytes for the whole body"
        del origin.overrides[path]
        r = h2(t)
        cached(r, "MISS", f"{path} afterwards")
        eq(len(r.body), 200_000, f"{path} afterwards")


class H2:
    """Just enough of HTTP/2 to stop midway: GETs, and the DATA of one stream at a time."""

    DATA, HEADERS, RST_STREAM, SETTINGS, PING, GOAWAY = 0, 1, 3, 4, 6, 7

    def __init__(self, port=None):
        self.client = Client(port, tls=True, alpn="h2")
        eq(self.client.sock.selected_alpn_protocol(), "h2", "ALPN")
        self.client.send(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        self.frame(self.SETTINGS)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.client.sock.close()

    def frame(self, kind, flags=0, stream=0, payload=b""):
        self.client.send(struct.pack(">I", len(payload))[1:] + struct.pack(">BBI", kind, flags, stream) + payload)

    def get(self, stream, target, method="GET", headers=()):
        """Asks for `target`; the body of any method but GET is still to be sent."""
        block = b""
        for pair in ((":method", method), (":scheme", "https"), (":authority", HOST), (":path", target), *headers):
            block += b"\0"  # a literal that is not indexed
            for text in pair:
                assert len(text) < 127, f"{text} needs a longer length"
                block += bytes([len(text)]) + text.encode()
        self.frame(self.HEADERS, 0x5 if method == "GET" else 0x4, stream, block)  # END_HEADERS, with END_STREAM

    def data(self, stream, size, end=False):
        """Reads `size` bytes of the stream, with `end` on to its END_STREAM; more than 65,535 in all would need
        WINDOW_UPDATE."""
        out, ended = b"", False
        while len(out) < size or end and not ended:
            head = self.client.take(9)
            length = int.from_bytes(head[:3])
            kind, flags, on = struct.unpack(">BBI", head[3:])
            payload = self.client.take(length)
            if kind in (self.SETTINGS, self.PING) and not flags & 1:
                self.frame(kind, 1, 0, payload if kind == self.PING else b"")
            if kind == self.GOAWAY:  # without an error, and with this stream still to be answered, it may go on
                last, error = struct.unpack(">II", payload[:8])
                assert not error and last >= stream, f"GOAWAY {payload!r}"
            if on == stream:
                assert kind != self.RST_STREAM, f"stream {stream} was reset: {payload!r}"
                out += payload if kind == self.DATA else b""
                ended = kind in (self.DATA, self.HEADERS) and bool(flags & 1)
        eq(len(out), size, "bytes that could have arrived")
        return out

    def reset(self, stream):
        self.frame(self.RST_STREAM, 0, stream, struct.pack(">I", 8))  # CANCEL


EARLY = "</style.css>; rel=preload; as=style"


def hinted(path):
    """A page whose origin sends a 103 first, and the rest once `path` is released."""
    return url(path, early=[f"Link: {EARLY}", "Set-Cookie: interim=1"], h=FRESH)


def unhinted(path, port, version="1.1"):
    """The first head that the client gets is the final one."""
    origin.release(path)
    with Client(port) as c:
        c.send(request(hinted(path)).replace(b"HTTP/1.1", f"HTTP/{version}".encode(), 1))
        cached(c.response(), "MISS", path)


def early_hints():
    # off unless asked for
    unhinted("/unhinted-plain", clot.port)
    unhinted("/unhinted-tls", None)
    origin.release("/unhinted-h2")
    eq(curl("-i", h2_url(hinted("/unhinted-h2"))).stdout[:10], b"HTTP/2 200", "HTTP/2 without --early-hints")
    with Ruled("ttl 60\n", "--early-hints", "on", tls=True):
        for name, port in (("plain", clot.port), ("tls", None)):
            path = f"/hinted-{name}"
            with Client(port) as c:
                c.send(request(hinted(path)))
                # the origin holds the final head: this one cannot have waited for it
                eq(c.head(), (103, {"link": EARLY}), f"{name}: early head")
                origin.release(path)
                first = c.response()
                c.send(request(hinted(path)))
                for r, state in ((first, "MISS"), (c.response(), "HIT")):
                    cached(r, state, f"{name}: final head")
                    got = r.headers.get("set-cookie"), r.headers.get("link"), r.body
                    eq(got, (None, None, f"{path} 1\n".encode()), f"{name} {state}")
            unhinted(f"/hinted-1.0-{name}", port, "1.0")

        path = "/hinted-h2"
        # curl -v tells of each head as it arrives; unbuffered, so that communicate() misses nothing
        with subprocess.Popen(curl_line("-v", "-i", h2_url(hinted(path))), bufsize=0, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as asking:
            said = b""
            # not every curl ends a 1xx head with a blank line: its last field is what to wait for
            for line in asking.stderr:
                said += line
                if line.strip() == f"< link: {EARLY}".encode():
                    break
            origin.release(path)
            out, err = asking.communicate()
        eq(asking.returncode, 0, "curl")
        said += err
        heads = [line[2:].strip() for line in said.splitlines() if line.startswith(b"< ")]
        early = [line for line in heads[:heads.index(b"HTTP/2 200")] if line]
        eq(early, [b"HTTP/2 103", f"link: {EARLY}".encode()], "HTTP/2: early head")
        assert b"set-cookie:" not in out + said and b"x-cache: MISS" in out, out
        assert out.endswith(f"\r\n\r\n{path} 1\n".encode()), out
        r = h2(hinted(path))
        cached(r, "HIT", "HTTP/2: stored")
        got = r.headers.get("set-cookie"), r.headers.get("link"), r.body
        eq(got, (None, None, f"{path} 1\n".encode()), "HTTP/2 HIT")


def h2_expect_continue():
    with H2() as c:
        c.client.sock.settimeout(1)  # less than --origin-timeout, which would answer 408
        c.get(1, "/expect", "POST", [("expect", "100-continue"), ("content-length", "5")])
        kind = None
        while kind != c.HEADERS:
            head = c.client.take(9)
            kind = head[3]
            c.client.take(int.from_bytes(head[:3]))
        c.frame(c.DATA, 1, 1, b"hello")
        eq(c.data(1, 10), b"/expect 1\n", "body")


def h2_reset_while_leading():
    path, each = "/h2-reset", 10_000
    t = url(path, gate=3, size=3 * each, noise=1, h=FRESH)
    with H2() as leader, Client() as waiter:
        leader.get(1, t)
        for i in (0, 1):
            if i:
                origin.release(path)
            assert leader.data(1, each) == noise(i * each, (i + 1) * each), f"piece {i} differs"
        waiter.send(request(t))
        leader.reset(1)
        leader.get(3, url("/h2-after-reset", size=5000, noise=1))
        assert leader.data(3, 5000) == noise(0, 5000), "the next stream's body differs"
        origin.release(path)
        r = waiter.response()
        eq(r.status, 200, "waiter")
        assert r.body == noise(0, 3 * each), f"the waiter's body of {len(r.body)} bytes differs"
        leader.get(5, t)
        assert leader.data(5, 3 * each) == noise(0, 3 * each), "the stored body differs"
    eq(count(path), 1, "origin requests")


def one_page_for_every_protocol():
    def plain(t, *headers):
        return get(t, headers, port=clot.port)

    ways = {
        "HTTP/1.1": lambda t: plain(t, "X-Forwarded-Proto: https"),
        "TLS": get,
        "HTTP/2": h2,
    }
    for i, first in enumerate(ways):
        t = url(f"/shared{i}", size=5000, h=FRESH)
        page = ways[first](t)
        cached(page, "MISS", f"{first} first")
        for name, way in ways.items():
            r = way(t)
            cached(r, "HIT", f"{name} after {first}")
            eq(r.body, page.body, f"{name}: body")
        cached(plain(t), "MISS", f"plain HTTP after {first}")
        eq(count(f"/shared{i}"), 2, "origin requests")


def hot_upgrade():
    """SIGUSR2 to clot-run starts the file at the binary's path on the same sockets; the old one ends its requests."""
    supervisor = str(Path(__file__).resolve().parent.parent / "clot-run")
    other = Origin()
    other.start()
    with tempfile.TemporaryDirectory() as folder:
        binary, config, cache = Path(folder, "clot"), Path(folder, "clot.conf"), Path(folder, "cache")
        cache.mkdir()

        def install(content):
            new = Path(folder, "new")
            new.write_bytes(content)
            new.chmod(0o755)
            os.replace(new, binary)

        server = Clot(origin.port, tls=True, start_new_session=True)
        server.args = [supervisor, str(binary), "--config", str(config)]

        def configure(port, cache_dir=cache):
            config.write_text(f"origin 127.0.0.1:{port}\nlisten 127.0.0.1:{server.port}\n"
                              f"tls-listen 127.0.0.1:{server.front[0]}\ncert {cert}\nkey {key}\n"
                              f"admin 127.0.0.1:{server.admin}\ncache-dir {cache_dir}\nworkers 2\n")

        def says(words, times=1):
            eventually(lambda: server.said().count(words) >= times, f"{words!r} from clot-run or Clot", 10)

        def upgrade(word, times=1):
            server.proc.send_signal(signal.SIGUSR2)
            says(word, times)

        def fetched(path, site, tls=False):
            with Client(server.front[0] if tls else server.port, tls=tls) as c:
                c.send(request(url(path, h="Cache-Control: no-store")))
                eq(c.response().status, 200, path)
            return site.hits[path] > 0

        good = Path(BIN).read_bytes()
        install(good)
        configure(origin.port)
        try:
            server.start()
            says("clot-run: generation 1 ready")
            kept = url("/upgrade/kept", h=KEPT)
            page = get(kept, port=server.port)
            cached(page, "MISS", "first")

            install(b"#!/bin/sh\nexit 3\n")
            upgrade("generation 1 keeps serving")
            cached(get(kept, port=server.port), "HIT", "after a binary that does not start")
            install(good)
            config.write_text("nonsense\n")
            upgrade("generation 1 keeps serving", 2)
            assert fetched("/upgrade/still", origin, tls=True), "no request after a config that is wrong"
            cached(get(kept, port=server.port), "HIT", "after a config that is wrong")

            # says which sockets it needs, then does not come up
            configure(origin.port)
            real = shlex.quote(str(Path(BIN).resolve())).encode()
            install(b'#!/bin/sh\n[ "$CLOT_PLAN" = "?" ] && exec ' + real + b' "$@"\nexit 3\n')
            upgrade("it exited with status 3; generation 1 keeps serving")
            cached(get(kept, port=server.port), "HIT", "after a Clot that exits while it starts")
            install(good)
            # a directory that another Clot has, and will not let go of
            with OnDisk() as stranger:
                configure(origin.port, stranger.folder.name)
                upgrade("generation 1 keeps serving", 4)
                says(f"another Clot uses {stranger.folder.name}")
                cached(get(kept, port=server.port), "HIT", "after a cache-dir that is taken")
            configure(origin.port)
            purged = url("/upgrade/purged", h=KEPT)
            cached(get(purged, port=server.port), "MISS", "a page to purge during the upgrade")

            with Client(server.front[0], tls=True) as streaming, Client(server.port) as waiting, \
                    H2(server.front[0]) as multiplexed:
                multiplexed.get(1, url("/upgrade/h2", size=20_000, noise=1, gate=2, h="Cache-Control: no-store"))
                assert multiplexed.data(1, 10_000) == noise(0, 10_000), "HTTP/2: first half differs"
                streaming.send(request(url("/upgrade/stream", size=100_000, gate=2, h="Cache-Control: no-store")))
                status, headers = streaming.head()
                eq(status, 200, "a streamed page")
                pieces = streaming.body(status, headers)
                first = read(pieces, 50_000)
                waiting.send(request(url("/upgrade/waiting", delay=1500, h="Cache-Control: no-store")))
                eventually(lambda: origin.hits["/upgrade/waiting"], "request that waits for the site")

                configure(other.port)
                upgrade("clot-run: generation 2 ready")
                # at once: the purge must reach the new one, and the disk must not bring the page back afterwards
                headers = [f"X-Host: {HOST}", f"X-Target: {purged}"]
                eq(get("/purge", headers, "POST", b"", server.admin).status, 200, "purge when generation 2 is ready")
                eventually(lambda: fetched("/upgrade/new", other), "request to the new config")
                assert fetched("/upgrade/new-tls", other, tls=True), "TLS still has the old config"
                time.sleep(0.8)
                assert "generation 1 drained" not in server.said(), "the old one left with requests in flight"
                origin.release("/upgrade/stream")
                eq(len(first + b"".join(pieces)), 100_000, "the streamed page, whole")
                eq(waiting.response().status, 200, "the page that was on its way")
                origin.release("/upgrade/h2")
                rest = multiplexed.data(1, 10_000, end=True)
                assert rest == noise(10_000, 20_000), "HTTP/2: second half differs"
            says("clot-run: generation 1 drained")

            says("pages back from")
            back = get(kept, port=server.port)
            cached(back, "STALE", "a page from the disk of the old one")
            eq(back.body, page.body, "body from disk")
            cached(get(purged, port=server.port), "MISS", "a page purged from the new one, after the disk was read")

            configure(origin.port)
            upgrade("clot-run: generation 3 ready")
            eventually(lambda: fetched("/upgrade/third", origin, tls=True), "request to the third generation")
            says("clot-run: generation 2 drained")
            says("pages back from", 2)
            cached(get(kept, port=server.port), "STALE", "a page from the disk of the second one")

            server.proc.send_signal(signal.SIGTERM)
            eq(server.proc.wait(5), 0, "exit code")
            for port in server.ports:
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                except ConnectionRefusedError:
                    continue
                raise AssertionError(f"port {port} is still open after clot-run ended")
        finally:
            if server.proc:
                try:
                    os.killpg(server.proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                server.stop()


def upgrade_with_broken_stderr():
    """Nobody reads the standard error of clot-run any more: upgrades fail and succeed as they would otherwise."""
    supervisor = str(Path(__file__).resolve().parent.parent / "clot-run")
    other = Origin()
    other.start()
    with tempfile.TemporaryDirectory() as folder:
        binary, config, failed = Path(folder, "clot"), Path(folder, "clot.conf"), Path(folder, "failed")

        def install(content):
            new = Path(folder, "new")
            new.write_bytes(content)
            new.chmod(0o755)
            os.replace(new, binary)

        server = Clot(origin.port, start_new_session=True)
        server.args = [supervisor, str(binary), "--config", str(config)]

        def configure(port):
            config.write_text(f"origin 127.0.0.1:{port}\nlisten 127.0.0.1:{server.port}\n"
                              f"admin 127.0.0.1:{server.admin}\nworkers 1\n")

        def fetched(path, site):
            eq(get(url(path, h="Cache-Control: no-store"), port=server.port).status, 200, path)
            return site.hits[path] > 0

        def reaped(pid):
            eventually(lambda: not Path(f"/proc/{pid}").exists(), f"the end of process {pid}", 10)

        good = Path(BIN).read_bytes()
        install(good)
        configure(origin.port)
        out, into = os.pipe()
        os.set_blocking(out, False)
        try:
            try:
                server.start(stderr=into)
                os.close(into)
                said = bytearray()

                def ready():
                    try:
                        said.extend(os.read(out, 65536))
                    except BlockingIOError:
                        pass
                    return re.search(rb"clot-run: generation 1 ready, pid (\d+)\n", said)

                eventually(ready, "generation 1", 10)
                first_pid = int(ready()[1])
            finally:
                os.close(out)

            with Client(server.port) as streaming:
                streaming.send(request(url("/broken/stream", size=100_000, gate=2, h="Cache-Control: no-store")))
                status, headers = streaming.head()
                eq(status, 200, "a streamed page")
                pieces = streaming.body(status, headers)
                first = read(pieces, 50_000)

                # says which sockets it needs, then does not come up
                real = shlex.quote(str(Path(BIN).resolve())).encode()
                install(b'#!/bin/sh\n[ "$CLOT_PLAN" = "?" ] && exec ' + real + b' "$@"\necho $$ > '
                        + shlex.quote(str(failed)).encode() + b"\nexit 3\n")
                server.proc.send_signal(signal.SIGUSR2)
                eventually(lambda: failed.exists() and failed.read_text().endswith("\n"), "the new binary to run", 10)
                reaped(int(failed.read_text()))
                assert fetched("/broken/still", origin), "no request after a failed upgrade"

                install(good)
                configure(other.port)
                server.proc.send_signal(signal.SIGUSR2)
                eventually(lambda: fetched("/broken/new", other), "request to generation 2", 10)
                origin.release("/broken/stream")
                eq(len(first + b"".join(pieces)), 100_000, "the streamed page, whole")
            # clot-run has seen generation 1 end: it has had both "ready" and "drained" to say
            reaped(first_pid)

            server.proc.send_signal(signal.SIGTERM)
            eq(server.proc.wait(5), 0, "exit code")
            for port in server.ports:
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                except ConnectionRefusedError:
                    continue
                raise AssertionError(f"port {port} is still open after clot-run ended")
        finally:
            if server.proc:
                try:
                    os.killpg(server.proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                server.stop()


def sigterm():
    with Client() as idle, Client() as waiting:
        idle.send(request(url("/idle")))
        idle.response()
        waiting.send(request(url("/in-flight", delay=5000)))
        streams = H2() if clot.front[1] else None
        if streams:
            streams.get(1, url("/idle-h2", size=100))
            streams.data(1, 100)
            streams.get(3, url("/in-flight-h2", delay=5000))
        time.sleep(0.1)
        clot.proc.send_signal(signal.SIGTERM)
        try:
            code = clot.proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            raise AssertionError("still running 2s after SIGTERM") from None
        if streams:
            streams.client.sock.close()
    eq(code, 0, "exit code")


class Deadline(BaseException):
    pass


def out_of_time(*_):
    raise Deadline


KEPT = "Cache-Control: max-age=600"


class OnDisk:
    """A Clot that keeps a copy of its cache in `folder`; `clot` is that one until the end of the block."""

    def __init__(self, *flags, **popen):
        self.folder = tempfile.TemporaryDirectory()
        self.server = Clot(origin.port, "--workers", "2", "--cache-dir", self.folder.name, *flags, **popen)

    def __enter__(self):
        global clot
        self.outer = clot
        self.server.start()
        clot = self.server
        return self

    def __exit__(self, *_):
        global clot
        clot = self.outer
        self.server.stop()
        self.folder.cleanup()

    def files(self):
        return sorted(Path(self.folder.name).glob("pages-*"))

    def crash(self, early=False):
        """Dies as with a bug, a moment after the last page. `early`: so soon that the pages it read may be why."""
        time.sleep(0.5)
        clot.proc.kill()
        clot.proc.wait()
        if not early:
            (Path(self.folder.name) / "trial").unlink(missing_ok=True)

    def back(self, word="pages back"):
        clot.start()
        if word:
            eventually(lambda: word in clot.said(), f"word of it: {word}")


def disk_after_a_crash():
    with OnDisk() as disk:
        pages = [url(f"/disk/{n}", size=50_000, h=KEPT) for n in range(40)]
        phone = url("/disk/vary", size=100, h=[KEPT, "Vary: User-Agent", "N: {n}"])
        before = [get(p) for p in pages]
        for agent in "a", "b":
            get(phone, [f"User-Agent: {agent}"])
        gone, twice = url("/disk/gone", h=KEPT), url("/disk/twice", h=[KEPT, "N: {n}"])
        get(gone), get(twice)
        assert purge_method(gone).body.startswith(b'{"purged":true'), "purge"
        purge_method(twice)
        get(twice)
        time.sleep(1.1)
        disk.crash()
        disk.back()
        assert f"{disk.folder.name}: 43\n" in clot.said(), clot.said()
        origin.overrides.update({f"/disk/{n}": {"delay": ["300"], "h": [KEPT]} for n in range(40)})
        for p, old in zip(pages, before):
            start = time.monotonic()
            now = get(p)
            cached(now, "STALE", "after the crash")
            eq(now.body, old.body, "body after the crash")
            assert int(now.headers["age"]) >= 1, "its age began again"
            assert time.monotonic() - start < 0.25, "it waited for the site"
        eventually(lambda: get(pages[0]).headers["x-cache"] == "HIT", "refresh")
        eq(count("/disk/0"), 2, "requests to the site")
        eq([get(phone, [f"User-Agent: {a}"]).headers["n"] for a in "ab"], ["1", "2"], "variants")
        cached(get(gone), "MISS", "a page purged before the crash")
        eq(get(twice).headers["n"], "2", "a page purged and fetched again")
        metrics = get("/metrics", port=clot.admin).body.decode()
        assert int(re.search(r"clot_disk_bytes (\d+)", metrics)[1]) > 40 * 50_000, "disk bytes"


def disk_and_purge_all():
    with OnDisk() as disk:
        old, new = url("/disk/old", h=KEPT), url("/disk/new", h=KEPT)
        get(old)
        time.sleep(0.3)
        admin("/purge-all")
        get(new)
        disk.crash()
        disk.back(f"{disk.folder.name}: 1\n")
        cached(get(new), "STALE", "a page newer than the purge")
        cached(get(old), "MISS", "a page older than the purge")
        # purged while it is only on disk: the crash comes before anybody asked for it
        disk.crash()
        disk.back()
        purge_method(new)
        disk.crash()
        disk.back()
        cached(get(new), "MISS", "a page purged after it came back")


def disk_after_a_stop():
    with OnDisk() as disk:
        t = url("/disk/stop", h=KEPT)
        get(t)
        clot.proc.terminate()
        eq(clot.proc.wait(5), 0, "exit code")
        eq([p.name for p in Path(disk.folder.name).glob("trial")], [], "mark of the trial")
        disk.back()
        cached(get(t), "STALE", "a page from just before the stop")
        # the site is gone, and its pages are not
        disk.crash()
        port, clot.args[2] = clot.args[2], f"127.0.0.1:{free_port()}"
        disk.back()
        cached(get(t), "STALE", "a page of a site that is down")
        time.sleep(0.2)
        cached(get(t), "STALE", "the same page after a failed refresh")
        clot.args[2] = port


def disk_that_is_damaged():
    with OnDisk() as disk:
        pages = [url(f"/disk/bad/{n}", size=20_000, h=KEPT) for n in range(10)]
        for p in pages:
            get(p)
            time.sleep(0.15)
        disk.crash()
        file = disk.files()[-1]
        whole = file.read_bytes()
        file.write_bytes(whole[:-5_000])
        disk.back(f"{disk.folder.name}: 9\n")
        cached(get(pages[0]), "STALE", "a page before the damage")
        cached(get(pages[9]), "MISS", "the page cut in two")
        disk.crash()
        for f in disk.files():
            f.unlink()
        # one byte in the middle: that page and those after it are not used
        file.write_bytes(whole[:100_000] + bytes([whole[100_000] ^ 1]) + whole[100_001:])
        disk.back(f"{disk.folder.name}: 4\n")
        disk.crash()
        for damage in b"", b"clot pages 0.0.1 \n" + whole, os.urandom(100_000), whole[:40] + b"\xff" * 5_000:
            for f in disk.files():
                f.unlink()
            file.write_bytes(damage)
            disk.back("")
            cached(get(url("/disk/bad/after", h="Cache-Control: no-store")), "MISS", "a request")
            time.sleep(0.2)
            assert "pages back" not in clot.said(), clot.said()
            disk.crash()


def disk_that_crashes_clot():
    with OnDisk() as disk:
        get(url("/disk/trial", h=KEPT))
        disk.crash(early=True)
        disk.back()
        disk.crash(early=True)
        disk.back("are not used")
        cached(get(url("/disk/trial", h=KEPT)), "MISS", "a page that may crash Clot")


def disk_and_other_rules():
    with tempfile.NamedTemporaryFile("w+", suffix=".conf") as file, OnDisk("--config", file.name) as disk:
        t = url("/disk/rules", h=KEPT)
        get(t)
        time.sleep(0.4)
        clot.proc.terminate()
        clot.proc.wait()
        file.write("if header User-Agent *phone* then set X-Device phone\n")
        file.flush()
        disk.back("")
        cached(get(t), "MISS", "a page made without the new header")


def disk_that_is_full():
    def small():
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (300_000, 300_000))

    with OnDisk(preexec_fn=small) as disk:
        pages = [url(f"/disk/full/{n}", size=50_000, h=KEPT) for n in range(20)]
        for p in pages:
            get(p)
        eventually(lambda: "a restart begins with an empty cache" in clot.said(), "word of the full disk")
        eq(disk.files(), [], "files that miss something")
        for p in pages:
            cached(get(p), "HIT", "a page with a full disk")


def disk_for_one_clot():
    with OnDisk() as disk:
        other = Clot(origin.port, "--cache-dir", disk.folder.name)
        got = subprocess.run(other.args, capture_output=True, text=True, timeout=5)
        eq(got.returncode, 1, "exit code of the second")
        assert "another Clot uses" in got.stderr, got.stderr
        got = subprocess.run([*other.args[:-1], "/nowhere", "--check"], capture_output=True, text=True, timeout=5)
        assert got.returncode == 2 and "cannot write to /nowhere" in got.stderr, got.stderr


def disk_stays_small():
    with OnDisk("--memory-mb", "64") as disk:
        for n in range(500):
            get(url(f"/disk/big/{n}", size=500_000, h=KEPT))
            time.sleep(0.01)
        time.sleep(0.5)
        size = sum(f.stat().st_size for f in disk.files())
        assert 60_000_000 < size < 215_000_000, f"{size} bytes for a cache of 64 MB"
        disk.crash()
        disk.back()


def checks_found():
    metrics = get("/metrics", port=clot.admin).body.decode()
    return {k: int(n) for k, n in re.findall(r'clot_checks_total\{result="(\w+)"\} (\d+)', metrics)}


def self_check():
    rules = "unset Cookie\ndrop-query utm_*\nset X-Device desktop\nif header User-Agent *phone* then set X-Device phone\nself-check 1s\n"

    def look(path, headers=(), change=None, **params):
        """The page as a hit for the visitor who sent `headers`, and what the check of that found."""
        t = url(path, h=KEPT, **params)
        first = get(t)
        before = checks_found()
        if change:
            origin.overrides[path] = {"page": [change]}
        time.sleep(1.1)
        eq(get(t, headers).body, first.body, "the page from the cache")
        eventually(lambda: checks_found() != before, "result of a check", 20)
        now = checks_found()
        return [k for k in now if now[k] != before[k]]

    with Ruled(rules):
        noisy = "<p>a page</p><input value={any}><b>x</b><i>y</i>"
        eq(look("/check/same", [COOKIE], page="<p>a page</p>"), ["same"], "a page for everybody")
        eq(count("/check/same"), 4, "requests for a page that is right: one for the visitor, three for the check")
        eq(look("/check/noise", [COOKIE], page=noisy), ["same"], "a page with a token")
        eq(look("/check/each", [COOKIE], size=300), ["same"], "a page that is another each time")
        for n in range(3):
            eq(look(f"/check/few/{n}", [COOKIE], page=noisy + "<u>{few}</u>"), ["same"], "a page with one of a few banners")
        eq(look("/check/streak", [COOKIE], page="<p>a page</p><u>{streak}</u>"), ["same"], "a page with the same banner several times")
        eq(clot.said(), "", "lines about pages that are right")
        eq(look("/check/mine", ["Cookie: session=secret; a=1"], page=noisy + "<p>hello {cookie}"), ["personal"], "a page with a name")
        said = clot.said()
        assert "another clot.test/check/mine for a visitor with the cookies session, a and the parameters h, page than" in said, said
        assert "secret" not in said, said
        sent = [r.get("cookie") for r in origin.seen["/check/mine"]]
        eq((sent[0], sent[1], sent[2]), (None, None, "session=secret; a=1"), "cookies of the first requests")
        eq({r.get("x-device") for r in origin.seen["/check/mine"]}, {"desktop"}, "header that a rule sets")
        eq(look("/check/mine", [COOKIE], page=noisy + "<p>hello {cookie}"), ["personal"], "the same page again")
        eq(clot.said(), said, "a second line about the same page")
        eq(look("/check/old", page="<p>one</p>", change="<p>two</p>"), ["outdated"], "a page that changed")
        phone = ["User-Agent: phone", "Accept-Encoding: gzip", 'If-None-Match: "x"', "Range: bytes=0-1"]
        t = url("/check/phone", h=KEPT, page="<p>phone</p>")
        get(t, ["User-Agent: phone"])
        time.sleep(1.1)
        before = checks_found()["same"]
        get(t, phone)
        eventually(lambda: checks_found()["same"] > before, "result for a phone", 20)
        seen = origin.seen["/check/phone"][1:]
        eq([(r["x-device"], r["accept-encoding"], "range" in r, "if-none-match" in r) for r in seen], [("phone", "identity", False, False)] * 3, "requests for a phone")
        # a site that hangs holds up nobody
        t = url("/check/hang", h=KEPT)
        get(t)
        origin.overrides["/check/hang"] = {"hang": ["1"]}
        time.sleep(1.1)
        for _ in range(3):
            start = time.monotonic()
            cached(get(t), "HIT", "a page while its check hangs")
            assert time.monotonic() - start < 0.2, "it waited for the check"
        clot.proc.terminate()
        eq(clot.proc.wait(3), 0, "exit code during a check")


def undiff(body, old):
    """What a browser makes of a `dcz` answer when it has the page `old`."""
    eq(body[:8], bytes.fromhex("5e2a4d1820000000"), "frame before the hash")
    eq(body[8:40], hashlib.sha256(old).digest(), "hash of the dictionary")
    try:
        from compression import zstd
    except ImportError:
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "old").write_bytes(old)
            return subprocess.run(["zstd", "-dc", f"--patch-from={folder}/old"], input=body[40:], capture_output=True, check=True).stdout
    return zstd.decompress(body[40:], zstd_dict=zstd.ZstdDict(old, is_raw=True).as_prefix)


def has(old, encodings="gzip, deflate, br, zstd, dcb, dcz"):
    """The headers of a browser that has the page `old`."""
    return [f"Accept-Encoding: {encodings}", f"Available-Dictionary: :{base64.b64encode(hashlib.sha256(old).digest()).decode()}:"]


def refresh_ahead():
    """A popular page is fetched again before it expires; one asked for once in its last second is not."""
    hot, cold = (url(path, h="Cache-Control: max-age=4") for path in ("/ahead/hot", "/ahead/cold"))
    with Ruled("", "--refresh-ahead", "1s"):
        filled = time.monotonic()
        first = get(hot)
        cached(first, "MISS", "first")
        cached(get(cold), "MISS", "first of the cold page")
        for n in 1, 2:
            cached(get(hot), "HIT", f"hit {n}")
        eq(count("/ahead/hot"), 1, "requests to the site before the last second")
        origin.overrides["/ahead/hot"] = {"delay": ["300"]}
        time.sleep(3.2)
        r = get(hot)
        cached(r, "HIT", "a popular page in its last second")
        eq(r.body, first.body, "body during the refresh")
        cached(get(cold), "HIT", "a cold page in its last second")
        eventually(lambda: count("/ahead/hot") == 2, "refresh before expiry", filled + 3.9 - time.monotonic())
        eventually(lambda: get(hot).body != first.body, "refreshed page")
        cached(get(hot), "HIT", "the refreshed page")
        eq((count("/ahead/hot"), count("/ahead/cold")), (2, 1), "requests to the site")


def same_body_kept_once():
    """Variants of a key with the same body take its memory once, and keep their own headers and times."""
    path, size = "/dedup", 1_000_000
    fields = ["Vary: User-Agent", "N: {n}"]
    t = url(path, size=size, noise=1, h=[*fields, "Cache-Control: max-age=2, stale-while-revalidate=30"])
    old, new = noise(0, size), noise(1, size + 1)

    def variant(agent, *headers):
        return get(t, [f"User-Agent: {agent}", *headers])

    def held():
        return json.loads(admin("/stats", "GET").body)["bytes"]

    with Ruled(""):
        cached(variant("a"), "MISS", "first variant")
        one = held()
        assert one >= size, f"{one} bytes for a page of {size}"
        origin.overrides[path] = {"h": [*fields, "Cache-Control: max-age=60"]}
        cached(variant("b"), "MISS", "second variant")
        assert held() - one < 10_000, f"{held() - one} more bytes for the same body"
        for agent, n in ("a", "1"), ("b", "2"):
            r = variant(agent)
            eq((r.headers["n"], r.body == old), (n, True), f"variant {agent}")
            ranged(variant(agent, "Range: bytes=500000-500999"), 500_000, 500_999, size, f"range of variant {agent}")
        r = variant("b", f"Range: bytes={size}-")
        eq((r.status, r.headers.get("content-range")), (416, f"bytes */{size}"), "a range past the end of the second variant")
        # only the first has expired, and what replaces it differs in every part
        time.sleep(2.2)
        origin.overrides[path] = {"noise": [""], "page64": [base64.b64encode(new).decode()], "h": [*fields, "Cache-Control: max-age=60"]}
        cached(variant("b"), "HIT", "the variant that lasts longer")
        r = variant("a")
        cached(r, "STALE", "the variant that expired")
        eq(r.body, old, "its old body")
        eventually(lambda: variant("a").body == new, "replaced variant")
        r = variant("b")
        eq((r.headers["n"], r.body == old), ("2", True), "the other variant after the replacement")
        ranged(variant("b", "Range: bytes=0-999"), 0, 999, size, "range of the variant that stayed")
        assert held() - one > size - 10_000, f"{held()} bytes for two bodies of {size}"
        eq(purge_method(t).status, 200, "purge")
        eq(held(), 0, "bytes after the purge")


def purge_tag(tag):
    r = admin("/purge-tag", headers=[f"X-Tag: {tag}"])
    eq(r.status, 200, f"purge of the tag {tag}")
    return json.loads(r.body)["purged"]


def restart():
    """Stops `clot` in good order, starts it again and waits for the pages from its disk."""
    clot.proc.terminate()
    eq(clot.proc.wait(5), 0, "exit code")
    clot.start()
    eventually(lambda: "pages back" in clot.said(), "pages back")


def purge_by_tag():
    """POST /purge-tag takes every key whose Surrogate-Key has exactly that word, also after a restart."""
    def page(path, tags, *fields):
        return url(path, h=[KEPT, f"Surrogate-Key: {tags}", *fields])

    news, both = page("/tag/news", "news"), page("/tag/both", "home news")
    vary = page("/tag/vary", "news", "Vary: User-Agent")
    longer, sport = page("/tag/longer", "news-archive newsroom"), page("/tag/sport", "sport extra")
    none = url("/tag/none", h=KEPT)
    asked = [(news, ()), (both, ()), (vary, ["User-Agent: a"]), (vary, ["User-Agent: b"]), (longer, ()), (sport, ()), (none, ())]

    with OnDisk() as disk:
        old = [get(t, headers) for t, headers in asked]
        eq([purge_tag("new"), purge_tag("news")], [0, 3], "keys purged")
        for t, headers in asked[4:]:
            cached(get(t, headers), "HIT", f"a page without the tag: {t}")
        disk.crash()
        disk.back()
        eq(purge_tag("sport"), 1, "keys purged among pages from the disk")
        for (t, headers), before in zip(asked, old):
            now = get(t, headers)
            if t in (longer, none):
                cached(now, "STALE", f"a page without the tag after the restart: {t}")
                eq(now.body, before.body, "its body")
            else:
                cached(now, "MISS", f"a purged page after the restart: {t}")


def purge_by_tag_then_fill():
    """A page fetched right after the purge of its tag is not forgotten with the older ones."""
    stays, t = url("/tag/stays", h=KEPT), url("/tag/again", h=[KEPT, "Surrogate-Key: news"])
    with OnDisk():
        get(stays), get(t)
        eq(purge_tag("news"), 1, "keys purged")
        new = get(t)
        cached(new, "MISS", "after the purge")
        restart()
        cached(get(stays), "STALE", "a page without the tag")
        r = get(t)
        cached(r, "STALE", "a page fetched after the purge")
        eq(r.body, new.body, "its body")


def purge_by_tag_out_of_memory():
    """A tag purge of a page that is only on disk does not bring back an older one that did not have the tag."""
    path = "/tag/moved"
    stays, t = url("/tag/sentinel", h=KEPT), url(path, size=60_000, h=[KEPT, "Surrogate-Key: article"])
    with tempfile.TemporaryDirectory() as folder, Ruled("memory-mb 64\n", "--cache-dir", folder) as ruled:
        get(stays)
        old = get(t).body
        origin.overrides[path] = {"h": [KEPT, "Surrogate-Key: article front"]}
        restart()
        r = get(t)
        cached(r, "STALE", "after the first restart")
        eq(r.body, old, "its body")
        eventually(lambda: get(t).headers["x-cache"] == "HIT", "refresh")
        assert get(t).body != old, "the refresh brought the same body"
        ruled.reload("memory-mb 1\n", "clot: reloaded\n")
        eq(purge_tag("front"), 0, "keys purged: the page is not in memory")
        ruled.reload("memory-mb 64\n", "clot: reloaded\n")
        restart()
        cached(get(stays), "STALE", "a page without the tag")
        cached(get(t), "MISS", "a page whose newest copy was purged")


def advisor():
    """--advisor suggests a drop-query rule where other values got the same answer, never otherwise, and applies none."""
    def advice():
        return json.loads(admin("/advice", "GET").body)

    def fill(path, query, body="<p>the same page</p>", state="MISS", headers=()):
        origin.overrides[path] = {"page": [body]}
        target = f"{path}?{query}" if query else path
        cached(get(target, headers), state, target)

    for v in "abcd":
        fill("/advice/off", f"utm_source={v}")
    eq(advice(), {"suggestions": []}, "without the advisor")
    with Ruled("", "--advisor", "on"):
        for v in "abc":
            fill("/advice/page", f"utm_source=visitor-{v}")
        fill("/advice/page", "utm_source=visitor-a", state="HIT")
        # neither answers that are not stored nor names that may carry a secret count
        for v in "abcd":
            fill("/advice/passed", f"ref={v}", state="PASS", headers=[COOKIE])
            fill("/advice/secret", f"session_token={v}")
        eq(advice(), {"suggestions": []}, "two matches")
        fill("/advice/page", "utm_source=visitor-d")
        # the whole answer, so no value or address is in it
        eq(advice(), {"suggestions": [{"rule": "drop-query utm_source", "matches": 3}]}, "three matches")
        fill("/advice/page", "utm_source=visitor-e")
        eq(count("/advice/page"), 5, "requests to the site: the rule is not applied")

        for v in "1234":
            fill("/advice/list", f"page={v}", body=f"<p>page {v}</p>")
        for v in "abcd":
            fill("/advice/ref", f"ref={v}")
            fill("/advice/lang", f"lang={v}")
        eq({s["rule"] for s in advice()["suggestions"]}, {"drop-query utm_source", "drop-query ref", "drop-query lang"}, "names")
        # one value that matters, and a page that is another without the name
        fill("/advice/ref", "ref=e", body="<p>another page</p>")
        fill("/advice/lang", "", body="<p>the page without it</p>")
        eq(advice(), {"suggestions": [{"rule": "drop-query utm_source", "matches": 4}]}, "names that made a difference")
        assert "visitor-" not in clot.said(), "a value in the log"
    # 1 MB leaves a shard 16 KB: the cache takes none of these, so there is nothing to compare
    with Ruled("", "--advisor", "on", "--memory-mb", "1"):
        for v in "abcd":
            fill("/advice/big", f"utm_source={v}", body="x" * 45_000)
        eq(json.loads(admin("/stats", "GET").body)["objects"], 0, "objects")
        eq(advice(), {"suggestions": []}, "answers too big to store")


def dictionaries():
    frame = "".join(f"<li><a href='/section/{n * 7919 % 10_007}'>{n * 104_729 % 1_299_709:x}</a>" for n in range(2_000))
    html = "Content-Type: text/html; charset=utf-8"

    def page(path, text, *headers):
        """Puts a page on the site and in the cache."""
        body = f"<html>{frame}<p>{text}</p></html>"
        origin.overrides[path] = {"page": [body], "h": [html, *headers]}
        get(path)
        return body.encode()

    def diff(path, old):
        time.sleep(0.01)
        return get(path, has(old))

    with tempfile.TemporaryDirectory() as folder, Ruled("dictionary-mb 4\ndefault-ttl 100\n", "--cache-dir", folder):
        one, two = page("/dict/1", "one", 'ETag: "abc"'), page("/dict/2", "two" * 50, 'ETag: "abc"', "Cache-Control: max-age=60")
        plain = get("/dict/1")
        cached(plain, "HIT", "a browser without a page")
        eq(plain.body, one, "the page")
        eq(plain.headers["use-as-dictionary"], 'match="/*", match-dest=("document")', "mark")
        eq(plain.headers["cache-control"], "max-age=0, stale-while-revalidate=3700", "how long it may be a dictionary")
        eq(get("/dict/2").headers["cache-control"], "max-age=60", "what the site says about it")
        r = diff("/dict/2", one)
        cached(r, "HIT", "a browser with a page")
        eq(undiff(r.body, one), two, "the page it makes")
        assert len(r.body) < len(two) / 50, f"{len(r.body)} bytes for a page of {len(two)}"
        eq((r.headers["content-encoding"], r.headers["etag"], r.headers["content-length"]), ("dcz", 'W/"abc"', str(len(r.body))), "headers")
        assert "Available-Dictionary" in r.headers["vary"] and "accept-ranges" not in r.headers, r.headers
        eq(undiff(diff("/dict/1", one).body, one), one, "the page that it has")
        eq(count("/dict/2"), 1, "requests to the site")

        # answers that must stay whole
        for headers, what in (
            (has(b"some other page"), "a page that Clot does not have"),
            (has(one, "gzip, br"), "a browser that does not take dcz"),
            (has(one, "dcz;q=0"), "a browser that refuses dcz"),
            (["Accept-Encoding: dcz", "Available-Dictionary: :::"], "a hash that is none"),
            (["Accept-Encoding: dcz", "Available-Dictionary: x"], "another hash that is none"),
        ):
            time.sleep(0.01)
            r = get("/dict/2", headers)
            eq((r.body, "content-encoding" in r.headers), (two, False), what)
        time.sleep(0.01)
        r = get("/dict/2", [*has(one), "Range: bytes=0-9"])
        eq((r.status, r.body), (206, two[:10]), "a range")
        time.sleep(0.01)
        eq(get("/dict/2", [*has(one), 'If-None-Match: W/"abc"']).status, 304, "a page that has not changed")
        time.sleep(0.01)
        eq(get("/dict/2", has(one), "HEAD").headers["content-length"], str(len(two)), "HEAD")

        # compressed by the site
        packed = gzip.compress(two)
        origin.overrides["/dict/gz"] = {"page64": [base64.b64encode(packed).decode()], "h": [html, "Content-Encoding: gzip"]}
        eq(get("/dict/gz", ["Accept-Encoding: gzip"]).body, packed, "a compressed page")
        r = diff("/dict/gz", one)
        eq(r.headers["content-encoding"], "dcz", "a compressed page for who has another")
        eq(undiff(r.body, one), two, "the page it makes")

        # what is no page, or not for keeping, is no dictionary
        origin.overrides["/dict/js"] = {"page": [frame], "h": ["Content-Type: text/javascript"]}
        origin.overrides["/dict/ask"] = {"page": [frame], "h": [html, "Cache-Control: no-cache"]}
        for path in "/dict/js", "/dict/ask":
            get(path)
            r = diff(path, one)
            eq(("use-as-dictionary" in r.headers, r.body), (False, frame.encode()), path)

        # a page that has changed since, and one that was purged: visitors still have the old one
        purge_method("/dict/1")
        fresh = page("/dict/1", "one, but newer")
        eq(undiff(diff("/dict/1", one).body, one), fresh, "the new page for who has the old one")
        # until there are 4 MB of newer ones
        for n in range(80):
            page("/dict/many", f"{n}")
            purge_method("/dict/many")
        r = diff("/dict/2", one)
        eq((r.headers.get("content-encoding"), r.body), (None, two), "after many others")
        eq(undiff(diff("/dict/2", fresh).body, fresh), two, "a page still in the cache")
        eq(undiff(diff("/dict/2", page("/dict/new", "new")).body, page("/dict/new", "new")), two, "a page after many others")

        # one at a time: the others get it whole rather than late
        replies = pipelined(["/dict/2"] * 20, has(fresh))
        assert any("content-encoding" not in r.headers for r in replies), "twenty differences in one turn"
        for r in replies:
            eq(undiff(r.body, fresh) if "content-encoding" in r.headers else r.body, two, "one of twenty")

        metrics = get("/metrics", port=clot.admin).body.decode()
        assert int(re.search(r"clot_dictionary_answers_total (\d+)", metrics)[1]) >= 7, metrics
        assert int(re.search(r"clot_dictionary_spared_bytes_total (\d+)", metrics)[1]) > 6 * len(one), metrics
        # it comes back from the disk
        time.sleep(0.5)
        clot.proc.terminate()
        clot.proc.wait()
        clot.start()
        eventually(lambda: "pages back" in clot.said(), "word of the pages")
        r = diff("/dict/2", fresh)
        cached(r, "STALE", "after a restart")
        eq(undiff(r.body, fresh), two, "the page it makes after a restart")


def pipelined(targets, headers):
    with Client() as c:
        c.send(b"".join(request(t, "GET", headers) for t in targets))
        return [c.response() for _ in targets]


def main():
    global origin, clot, down, cert, key
    signal.signal(signal.SIGALRM, out_of_time)
    signal.alarm(LIMIT_S)
    origin = Origin()
    origin.start()
    folder = tempfile.TemporaryDirectory()
    servers = []
    failed = 0
    name = "start"
    try:
        cert, key = make_certificate(folder.name)
        flags = "--workers", "4", "--ignore-cookie", "_ga", "--origin-timeout", "2"
        plain, secure = Clot(origin.port, *flags), Clot(origin.port, *flags, tls=True)
        down = Clot(free_port(), "--workers", "2")
        servers += [plain, secure, down]
        down.start()
        # each of these runs on its own server over HTTP/1.1, then on another over TLS
        both = [
            ("a stream reaches its client piece by piece", streamed_piece_by_piece),
            ("a stream for an HTTP/1.0 client", http_1_0_client_of_a_stream),
            ("a waiter on a streamed page gets it whole", waiter_on_a_streamed_page),
            ("a 300 MB private download in little memory", huge_private_download),
            ("a body that outgrows the object limit", outgrown_object),
            ("an origin that dies midway cuts the client", origin_dies_midway),
            ("a leader that leaves midway fills the cache", leader_leaves_midway),
            ("a private download ends with its client", abandoned_private_download),
            ("slow streams live, stalled ones end", slow_and_stalled_streams),
            ("Range on a hit", range_on_a_hit),
            ("Range and If-None-Match on a miss", range_on_a_miss),
            ("Range passed to the origin", range_passed_to_the_origin),
            ("pipelined requests answered in order", pipelining),
            ("request split into single bytes", byte_by_byte),
            ("POST bodies forwarded", post_bodies),
            ("leader disconnects, waiters are served", leader_disconnects),
            ("large body to a slow reader", large_body_slow_reader),
        ]
        plain_checks = [
            ("miss then hit", miss_then_hit),
            ("chunked and close-delimited origin replies", origin_framings),
            ("200 parallel requests reach the origin once", coalescing),
            ("stale served at once during one refresh", stale_while_refreshing),
            ("failed refresh keeps the stale object", failed_refresh_keeps_stale),
            ("expiry after grace", expiry_after_grace),
            ("a page slower than it expires", slower_than_it_expires),
            ("a refresh slower than the timeout", refresh_slower_than_the_timeout),
            ("a cut stream for an HTTP/1.0 client", http_1_0_truncation),
            ("Cookie and Authorization bypass", credentials_bypass),
            ("Set-Cookie and private are never shared", unshareable_never_shared),
            ("ignored cookie still hits", ignored_cookie),
            ("Vary on Accept-Encoding", vary_on_accept_encoding),
            ("HEAD from a GET object", head_from_get_object),
            ("If-None-Match gives 304", conditional_requests),
            ("origin down gives 502", origin_down),
            ("silent origin gives 504", origin_silent),
            ("SIGHUP without a certificate changes nothing", hup_without_a_certificate),
            ("errors are logged, but not all of a flood", errors_are_logged),
            ("closed kept-alive connection is retried", kept_alive_connection_closed),
            ("purge and purge-all", purging),
            ("rules: who shares a page", rules_decide_who_shares),
            ("rules: pages that pass", rules_pass),
            ("rules: how long pages last", rules_times),
            ("rules: one key, and PURGE", rules_keys),
            ("rules: read again on SIGHUP", rules_reload),
            ("rules: a wrong file is refused", rules_refused),
            ("config: a file alone, and what a reload changes", config_alone),
            ("config: a flag counts more than the file", flags_win),
            ("metrics and access log", counted),
            ("an access log that nobody reads", unread_access_log),
            ("old pages for a failing site", old_pages_for_a_failing_site),
            ("several origins", several_origins),
            ("dictionaries: only what is new in a page", dictionaries),
            ("refresh ahead: popular pages before they expire", refresh_ahead),
            ("memory: the same body of two variants is kept once", same_body_kept_once),
            ("purge by tag", purge_by_tag),
            ("purge by tag: a page fetched right after", purge_by_tag_then_fill),
            ("purge by tag: a page that left memory", purge_by_tag_out_of_memory),
            ("advisor: query names that change nothing", advisor),
            ("self-check: pages that visitors must not share", self_check),
            ("disk: pages are back after a crash", disk_after_a_crash),
            ("disk: purge-all", disk_and_purge_all),
            ("disk: a stop, and a site that is down", disk_after_a_stop),
            ("disk: damaged files", disk_that_is_damaged),
            ("disk: pages that crash Clot", disk_that_crashes_clot),
            ("disk: other rules", disk_and_other_rules),
            ("disk: a full disk", disk_that_is_full),
            ("disk: only one Clot", disk_for_one_clot),
            ("disk: at most twice the memory", disk_stays_small),
            ("a token for the admin port", admin_token),
            ("clot panel shows what happens and leaves the terminal as it was", panel),
            ("clot panel: a trickle, and an address that is not one", panel_and_a_trickle),
            ("the site learns the client's address", client_address),
            ("a request with many headers", many_headers),
            *[(f"{what} gets 4xx", refused(data)) for what, data in bad_requests().items()],
            ("a 503 or 429 does not turn caching off", momentary_failure_is_not_remembered),
            ("a redirected variant leaves the https page", redirected_variant_keeps_the_page),
            ("a 403 for one request does not turn caching off", refusal_of_one_request),
            ("made-up protocols do not push out the page", made_up_protocols),
            ("forwarded host does not reach a cached body", forwarded_host_not_cached),
            ("slow readers do not starve other requests", slow_readers_of_private_bodies),
            ("many slow readers of one page", many_readers_of_one_page),
            ("streams that never end", endless_streams),
            ("more clients than descriptors", more_clients_than_descriptors),
            ("400 requests at once with a low soft limit", raises_its_own_limit),
            ("a log that nobody reads", nobody_reads_the_log),
            ("a site given by name", site_by_name),
            ("OPTIONS on a closed pooled connection is retried", options_on_a_closing_connection),
            *both,
            ("hot upgrade with clot-run and SIGUSR2", hot_upgrade),
            ("clot-run goes on when its stderr breaks", upgrade_with_broken_stderr),
            ("SIGTERM stops the server", sigterm),
        ]
        secure_checks = [
            ("TLS: miss, hit, keep-alive, POST", tls_requests),
            ("TLS: the client does not choose X-Forwarded-Proto", tls_forwarded_proto),
            ("TLS: a certificate renewed on SIGHUP", renewed_certificate),
            ("TLS: other protocols on its port", wrong_protocol_on_the_tls_port),
            ("TLS: a cut body has no close_notify", tls_truncation),
            ("TLS: goodbye right after two requests", tls_half_close_after_two_requests),
            ("TLS: pages while an upload is held", pages_during_an_upload),
            ("TLS: the largest uploads", largest_uploads),
            *[(f"TLS: {what}", check) for what, check in both],
            ("HTTP/2: miss, hit, HEAD, 304, Range, POST", h2_requests),
            ("HTTP/2: 50 parallel requests, one slow", h2_parallel),
            ("HTTP/2: 20 MB and 7 MB bodies", h2_large_bodies),
            ("HTTP/2: rules", rules_over_h2),
            ("TLS: the site learns the client's address", client_address),
            ("HTTP/2: an origin that dies midway", h2_origin_dies_midway),
            ("HTTP/2: a stream reset while it leads", h2_reset_while_leading),
            ("HTTP/2: an upload that waits for 100 Continue", h2_expect_continue),
            ("103 Early Hints over HTTP/1.1, TLS and HTTP/2", early_hints),
            ("one page for HTTP/1.1, TLS and HTTP/2", one_page_for_every_protocol),
            ("TLS: SIGTERM stops the server", sigterm),
        ]
        wanted = sys.argv[1:]
        for clot, checks in ((plain, plain_checks), (secure, secure_checks)):
            origin.reset()
            for name, check in checks:
                if wanted and not any(w in name for w in wanted):
                    continue
                try:
                    if clot.proc is None or clot.proc.poll() is not None:
                        clot.start()
                    check()
                    if check is not sigterm:
                        assert clot.proc.poll() is None, "it left Clot dead"
                    print(f"ok   {name}", flush=True)
                except Exception as error:
                    failed += 1
                    died = ""
                    if check is not sigterm and clot.proc.poll() is not None and "clot exited" not in str(error):
                        died = f" [clot exited with {clot.proc.returncode}: {clot.tail()}]"
                    print(f"FAIL {name}: {type(error).__name__}: {error}{died}", flush=True)
    except Deadline:
        failed += 1
        print(f"FAIL {name}: the whole run exceeded its {LIMIT_S}s", flush=True)
    except (OSError, AssertionError) as error:
        failed += 1
        print(f"FAIL {name}: {error}", flush=True)
    finally:
        signal.alarm(0)
        for server in servers:
            server.stop()
        folder.cleanup()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
