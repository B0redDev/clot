"""Test origin: the path and query of each request drive the response.

status=N  delay=MS  size=BYTES  h=Name:Value (repeatable, {n} = request number)
mode=chunked|close (default Content-Length)  echo=1 (request as JSON)
page=TEXT (the body, where {cookie} is that header, {n} the request number, {any} never the same twice and {few} one of
four)
page64=BASE64 (the body)
noise=1 (the body is noise(0, size), where no part looks like another)
range=1 (answer a Range of the form bytes=A-B with a 206)
drop=1 (close the kept-alive connection when the next request arrives)
cut=1 (stop halfway through the body)  hang=1 (never answer)
gate=N (body in N pieces: each after the first, or the cut, waits for Origin.release)
early=Name:Value (repeatable: a 103 with these comes first, and the answer waits for Origin.release)
GET /_count?path=/x returns how many requests /x got.
"""

import base64
import json
import random
import re
import socket
import sys
import threading
import time
from collections import Counter, defaultdict
from urllib.parse import parse_qs, urlsplit

NOISE = random.Random(0).randbytes(1_000_003)


def noise(start, stop):
    """Bytes `start` to `stop` of an endless body."""
    at = start % len(NOISE)
    end = at + stop - start
    return (NOISE if end <= len(NOISE) else NOISE * (end // len(NOISE) + 1))[at:end]


class Origin:
    def __init__(self, port=0):
        self.lock = threading.Lock()
        self.drops = 0
        self.reset()
        self.sock = socket.create_server(("127.0.0.1", port), backlog=512)
        self.port = self.sock.getsockname()[1]

    def reset(self):
        """Forgets every request."""
        self.hits = Counter()
        # path -> the headers of each request it got
        self.seen = defaultdict(list)
        # path -> replies whose receiver left before their end
        self.abandoned = Counter()
        self.gates = {}
        # path -> parameters (as parse_qs returns them) laid over the query
        self.overrides = {}

    def gate(self, path):
        return self.gates.setdefault(path, threading.Semaphore(0))

    def release(self, path, pieces=1):
        self.gate(path).release(pieces)

    def start(self):
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def serve_forever(self):
        while True:
            conn, _ = self.sock.accept()
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        with conn:
            try:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                reader = conn.makefile("rb")
                drop_next = False
                while True:
                    request = read_request(reader)
                    if request is None:
                        return
                    if drop_next:
                        with self.lock:
                            self.drops += 1
                        return
                    drop_next = self.answer(conn, *request)
                    if drop_next is None:
                        return
            except OSError:
                pass

    def answer(self, conn, method, target, headers, body):
        """Sends one response. None: close now. Else: whether to drop the next request."""
        url = urlsplit(target)
        params = parse_qs(url.query, keep_blank_values=True)
        if url.path == "/_count":
            count = str(self.hits[params["path"][0]]).encode()
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(count), count))
            return False
        with self.lock:
            params.update(self.overrides.get(url.path, {}))
            self.hits[url.path] += 1
            self.seen[url.path].append(headers)
            n = self.hits[url.path]

        def param(name, default=None):
            return params.get(name, [default])[0]

        if param("hang"):
            while conn.recv(4096):
                pass
            return None
        time.sleep(int(param("delay", 0)) / 1000)
        if early := params.get("early"):
            conn.sendall("".join(f"{f}\r\n" for f in ["HTTP/1.1 103 Early Hints", *early, ""]).encode("latin-1"))
            if not self.gate(url.path).acquire(timeout=10):
                return None

        status = int(param("status", 200))
        fields = [h.replace("{n}", str(n)) for h in params.get("h", [])]
        if param("noise"):
            part, start, stop = noise, 0, int(param("size"))
        else:
            if param("echo"):
                payload = json.dumps(
                    {"method": method, "target": target, "headers": headers, "body": body.decode("latin-1")}
                ).encode()
            elif param("page64"):
                payload = base64.b64decode(param("page64"))
            elif param("page"):
                payload = param("page").replace("{cookie}", headers.get("cookie", "nobody")).replace("{n}", str(n))
                payload = payload.replace("{any}", str(random.random())).replace("{few}", f"banner {random.randrange(4)}")
                # one banner, then another three times in a row, then a third
                payload = payload.replace("{streak}", f"banner {(n > 1) + (n > 4)}").encode()
            else:
                line = f"{url.path} {n}\n".encode()
                size = int(param("size", len(line)))
                payload = (line * (size // len(line) + 1))[:size]
            part, start, stop = (lambda a, b: payload[a:b]), 0, len(payload)
        asked = param("range") and re.fullmatch(r"bytes=(\d+)-(\d+)", headers.get("range", ""))
        if asked:
            whole, start, stop = stop, int(asked[1]), min(int(asked[2]) + 1, stop)
            status = 206
            fields.append(f"Content-Range: bytes {start}-{stop - 1}/{whole}")

        mode = param("mode")
        bodiless = status in (204, 304)
        if mode == "chunked":
            fields.append("Transfer-Encoding: chunked")
        elif mode != "close" and not bodiless:
            fields.append(f"Content-Length: {stop - start}")
        out = "".join(f"{f}\r\n" for f in [f"HTTP/1.1 {status} Origin", *fields, ""]).encode("latin-1")
        if method == "HEAD" or bodiless:
            stop = start

        cut, gated = param("cut"), int(param("gate", 0))
        pieces = gated or (2 if cut else 0)
        step = max(1, -(-(stop - start) // pieces)) if pieces else 4093 if mode == "chunked" else 262_144
        try:
            for at in range(start, stop, step):
                if gated and at > start and not self.gate(url.path).acquire(timeout=10):
                    return None
                if cut and 2 * (at - start) >= stop - start:
                    return None
                piece = part(at, min(at + step, stop))
                conn.sendall(out + (b"%x\r\n%s\r\n" % (len(piece), piece) if mode == "chunked" else piece))
                out = b""
            if mode == "chunked" and method != "HEAD" and not bodiless:
                out += b"0\r\n\r\n"
            conn.sendall(out)
        except OSError:
            self.abandoned[url.path] += 1
            raise
        return None if mode == "close" else bool(param("drop"))


def read_request(reader):
    """(method, target, headers, body), or None once the peer has closed."""
    line = reader.readline()
    if not line:
        return None
    method, target, _ = line.decode("latin-1").split(" ", 2)
    headers = {}
    while (field := reader.readline()) not in (b"\r\n", b""):
        name, _, value = field.decode("latin-1").partition(":")
        name = name.strip().lower()
        value = value.strip()
        headers[name] = f"{headers[name]}, {value}" if name in headers else value
    if "chunked" in headers.get("transfer-encoding", ""):
        body = bytearray()
        while size := int(reader.readline().split(b";")[0], 16):
            body += reader.read(size)
            reader.readline()
        while reader.readline() not in (b"\r\n", b""):
            pass
    else:
        body = reader.read(int(headers.get("content-length", 0)))
    return method, target, headers, bytes(body)


if __name__ == "__main__":
    origin = Origin(int(sys.argv[1]) if len(sys.argv) > 1 else 8099)
    print(f"origin on 127.0.0.1:{origin.port}", flush=True)
    origin.serve_forever()
