"""Test origin: the path and query of each request drive the response.

status=N  delay=MS  size=BYTES  h=Name:Value (repeatable, {n} = request number)
mode=chunked|close (default Content-Length)  echo=1 (request as JSON)
drop=1 (close the kept-alive connection when the next request arrives)
cut=1 (stop halfway through the body)  hang=1 (never answer)
GET /_count?path=/x returns how many requests /x got.
"""

import json
import socket
import sys
import threading
import time
from collections import Counter
from urllib.parse import parse_qs, urlsplit


class Origin:
    def __init__(self, port=0):
        self.hits = Counter()
        self.drops = 0
        # path -> parameters (as parse_qs returns them) laid over the query
        self.overrides = {}
        self.lock = threading.Lock()
        self.sock = socket.create_server(("127.0.0.1", port), backlog=512)
        self.port = self.sock.getsockname()[1]

    def start(self):
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def serve_forever(self):
        while True:
            conn, _ = self.sock.accept()
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        with conn:
            try:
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
            n = self.hits[url.path]

        def param(name, default=None):
            return params.get(name, [default])[0]

        if param("hang"):
            while conn.recv(4096):
                pass
            return None
        time.sleep(int(param("delay", 0)) / 1000)

        status = int(param("status", 200))
        fields = [h.replace("{n}", str(n)) for h in params.get("h", [])]
        if param("echo"):
            payload = json.dumps(
                {"method": method, "target": target, "headers": headers, "body": body.decode("latin-1")}
            ).encode()
        else:
            line = f"{url.path} {n}\n".encode()
            size = int(param("size", len(line)))
            payload = (line * (size // len(line) + 1))[:size]

        mode = param("mode")
        bodiless = status in (204, 304)
        if mode == "chunked":
            fields.append("Transfer-Encoding: chunked")
        elif mode != "close" and not bodiless:
            fields.append(f"Content-Length: {len(payload)}")
        head = "".join(f"{f}\r\n" for f in [f"HTTP/1.1 {status} Origin", *fields]) + "\r\n"
        if method == "HEAD" or bodiless:
            payload = b""
        elif param("cut"):
            conn.sendall(head.encode("latin-1") + payload[: len(payload) // 2])
            return None
        elif mode == "chunked":
            step = 4093
            chunks = [payload[i : i + step] for i in range(0, len(payload), step)]
            payload = b"".join(b"%x\r\n%s\r\n" % (len(c), c) for c in chunks) + b"0\r\n\r\n"
        conn.sendall(head.encode("latin-1") + payload)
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
