"""Tiny local servers used by the proxy tests, so the suite runs offline.

The proxies connect upstream from 127.0.0.2 (Linux treats all of 127.0.0.0/8 as
loopback), so the origin sees a different client address through a proxy than it
does on a direct connection, which is what the IP-leak check compares.
"""
import base64
import json
import select
import socket
import socketserver
import ssl
import struct
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROXY_SOURCE = "127.0.0.2"


def loopback_alias_works() -> bool:
    s = socket.socket()
    try:
        s.bind((PROXY_SOURCE, 0))
        return True
    except OSError:
        return False
    finally:
        s.close()


# ------------------------------------------------------------------- origin
class OriginHandler(BaseHTTPRequestHandler):
    """Echo service: /ip returns the client address, /headers the request headers."""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path.endswith("/ip"):
            self._send(200, self.client_address[0].encode())
        elif path.endswith("/headers"):
            self._send(200, json.dumps({"headers": dict(self.headers.items())}).encode(), "application/json")
        else:
            self._send(404, b"not found")


class Origin:
    def __init__(self, certfile=None, keyfile=None):
        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), OriginHandler)
        self._srv.daemon_threads = True
        if certfile:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile, keyfile)
            self._srv.socket = ctx.wrap_socket(self._srv.socket, server_side=True)
        self.port = self._srv.server_address[1]
        threading.Thread(target=self._srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def url(self, path="/ip", scheme="http", host="127.0.0.1"):
        return f"{scheme}://{host}:{self.port}{path}"

    def close(self):
        self._srv.shutdown()
        self._srv.server_close()


def make_cert(directory, name):
    cert, key = directory / f"{name}.pem", directory / f"{name}.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", f"/CN={name}",
         "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
        check=True, capture_output=True,
    )
    return str(cert), str(key)


# ----------------------------------------------------------------- plumbing
class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _serve(handler):
    class H(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                handler(self.request)
            except (OSError, ValueError):
                pass
            finally:
                self.request.close()

    srv = _Server(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    return srv


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("closed")
        buf += chunk
    return buf


def _read_head(sock):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise OSError("closed")
        data += chunk
    head, rest = data.split(b"\r\n\r\n", 1)
    return head.decode("latin-1"), rest


def _upstream(host, port):
    return socket.create_connection((host, port), timeout=5, source_address=(PROXY_SOURCE, 0))


def _pipe(a, b):
    try:
        while True:
            ready, _, _ = select.select([a, b], [], [], 5)
            if not ready:
                return
            for s in ready:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except OSError:
        return


class _Base:
    def __init__(self, handler):
        self._srv = _serve(handler)
        self.port = self._srv.server_address[1]

    def close(self):
        self._srv.shutdown()
        self._srv.server_close()


# ---------------------------------------------------------------- HTTP proxy
class HttpProxy(_Base):
    """mode: 'elite' adds nothing, 'anonymous' adds Via, 'transparent' also adds X-Forwarded-For.
    mitm_to=(host, port) sends every CONNECT to that server instead, like a TLS-intercepting proxy."""

    def __init__(self, mode="elite", credentials=None, mitm_to=None):
        self.mode, self.credentials, self.mitm_to = mode, credentials, mitm_to
        super().__init__(self._handle)

    def _authorised(self, headers):
        if not self.credentials:
            return True
        token = base64.b64encode(f"{self.credentials[0]}:{self.credentials[1]}".encode()).decode()
        return headers.get("proxy-authorization") == f"Basic {token}"

    def _handle(self, client):
        head, _ = _read_head(client)
        lines = head.split("\r\n")
        method, target, _ = lines[0].split(" ", 2)
        headers = {k.strip().lower(): v.strip() for k, v in (line.split(":", 1) for line in lines[1:] if ":" in line)}
        if not self._authorised(headers):
            client.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
            return
        if method == "CONNECT":
            host, port = self.mitm_to or (target.rsplit(":", 1)[0], int(target.rsplit(":", 1)[1]))
            with _upstream(host, port) as up:
                client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                _pipe(client, up)
            return
        scheme_rest = target.split("://", 1)[1]
        netloc, _, path = scheme_rest.partition("/")
        host, _, port = netloc.partition(":")
        out = [f"GET /{path} HTTP/1.1"]
        out += [f"{k}: {v}" for k, v in headers.items() if not k.startswith("proxy-")]
        if self.mode in ("anonymous", "transparent"):
            out.append("Via: 1.1 testproxy")
        if self.mode == "transparent":
            out.append(f"X-Forwarded-For: {client.getpeername()[0]}")
        with _upstream(host, int(port or 80)) as up:
            up.sendall(("\r\n".join(out) + "\r\n\r\n").encode("latin-1"))
            while True:
                data = up.recv(65536)
                if not data:
                    break
                client.sendall(data)


# --------------------------------------------------------------- SOCKS proxy
class SocksProxy(_Base):
    """Handles SOCKS5 (no auth or user/pass) and SOCKS4/4a. `seen` records how each
    destination arrived: ('ip', address) or ('domain', name)."""

    def __init__(self, credentials=None):
        self.credentials = credentials
        self.seen = []
        super().__init__(self._handle)

    def _handle(self, client):
        version = _recv_exact(client, 1)[0]
        if version == 5:
            self._socks5(client)
        elif version == 4:
            self._socks4(client)

    def _socks5(self, client):
        methods = _recv_exact(client, _recv_exact(client, 1)[0])
        want = 2 if self.credentials else 0
        if want not in methods:
            client.sendall(b"\x05\xff")
            return
        client.sendall(bytes([5, want]))
        if want == 2:
            _recv_exact(client, 1)
            user = _recv_exact(client, _recv_exact(client, 1)[0]).decode()
            pw = _recv_exact(client, _recv_exact(client, 1)[0]).decode()
            if (user, pw) != self.credentials:
                client.sendall(b"\x01\x01")
                return
            client.sendall(b"\x01\x00")
        _, cmd, _, atyp = _recv_exact(client, 4)
        if atyp == 1:
            host = socket.inet_ntoa(_recv_exact(client, 4))
            self.seen.append(("ip", host))
        elif atyp == 3:
            host = _recv_exact(client, _recv_exact(client, 1)[0]).decode()
            self.seen.append(("domain", host))
        else:
            client.sendall(b"\x05\x08\x00\x01" + b"\x00" * 6)
            return
        port = struct.unpack("!H", _recv_exact(client, 2))[0]
        try:
            up = _upstream(host, port)
        except OSError:
            client.sendall(b"\x05\x05\x00\x01" + b"\x00" * 6)
            return
        with up:
            client.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
            _pipe(client, up)

    def _socks4(self, client):
        _, port, ip = struct.unpack("!BH4s", _recv_exact(client, 7))
        while _recv_exact(client, 1) != b"\x00":  # user id
            pass
        if ip[:3] == b"\x00\x00\x00" and ip[3] != 0:  # SOCKS4a
            name = b""
            while (c := _recv_exact(client, 1)) != b"\x00":
                name += c
            host = name.decode()
            self.seen.append(("domain", host))
        else:
            host = socket.inet_ntoa(ip)
            self.seen.append(("ip", host))
        try:
            up = _upstream(host, port)
        except OSError:
            client.sendall(b"\x00\x5b" + b"\x00" * 6)
            return
        with up:
            client.sendall(b"\x00\x5a" + b"\x00" * 6)
            _pipe(client, up)
