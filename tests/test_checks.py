import socket
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from netdiag import checks


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "TestServer/1.0"

    def do_GET(self):
        if self.path == "/old":
            self.send_response(301)
            self.send_header("Location", "/new")
            self.end_headers()
        elif self.path == "/boom":
            self.send_response(500)
            self.end_headers()
        elif self.path in ("/", "/new"):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
        else:
            self.send_response(404)
            self.end_headers()


@pytest.fixture(scope="module")
def server():
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv.server_address[1]
    srv.shutdown()


@pytest.fixture
def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ------------------------------------------------------------ parse_target
@pytest.mark.parametrize("raw,host,port,scheme", [
    ("example.com", "example.com", 443, "https"),
    ("example.com:8080", "example.com", 8080, "https"),
    ("http://example.com", "example.com", 80, "http"),
    ("https://example.com/a/b?x=1", "example.com", 443, "https"),
    ("http://localhost:3000/health", "localhost", 3000, "http"),
])
def test_parse_target(raw, host, port, scheme):
    t = checks.parse_target(raw)
    assert (t.host, t.port, t.scheme) == (host, port, scheme)


@pytest.mark.parametrize("bad", ["", "   ", "ftp://example.com"])
def test_parse_target_rejects_bad_input(bad):
    with pytest.raises(ValueError):
        checks.parse_target(bad)


# --------------------------------------------------------------------- DNS
def test_dns_resolves_localhost():
    r = checks.resolve_dns("localhost")
    assert r.ok and r.addresses


def test_dns_failure_is_captured_not_raised(monkeypatch):
    def boom(*a, **kw):
        raise socket.gaierror(-2, "Name or service not known")
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    r = checks.resolve_dns("nope.invalid")
    assert not r.ok and "not known" in r.error


# --------------------------------------------------------------------- TCP
def test_open_port(server):
    r = checks.check_port("127.0.0.1", server)
    assert r.open and r.elapsed_ms >= 0


def test_closed_port_reports_refused(closed_port):
    r = checks.check_port("127.0.0.1", closed_port)
    assert not r.open and "refused" in r.error


def test_latency_stats(server):
    r = checks.measure_latency("127.0.0.1", server, count=3)
    assert r.successes == 3 and r.min_ms <= r.avg_ms <= r.max_ms


def test_latency_with_no_successes(closed_port):
    r = checks.measure_latency("127.0.0.1", closed_port, count=2)
    assert r.successes == 0 and r.avg_ms is None


# -------------------------------------------------------------------- HTTP
def test_http_ok(server):
    r = checks.check_http(f"http://127.0.0.1:{server}/")
    assert r.ok and r.status == 200 and r.server == "TestServer/1.0" and r.redirects == 0


def test_http_counts_redirects(server):
    r = checks.check_http(f"http://127.0.0.1:{server}/old")
    assert r.ok and r.redirects == 1 and r.final_url.endswith("/new")


def test_http_404_is_reported_with_status(server):
    r = checks.check_http(f"http://127.0.0.1:{server}/missing")
    assert not r.ok and r.status == 404


def test_http_500(server):
    assert checks.check_http(f"http://127.0.0.1:{server}/boom").status == 500


def test_http_connection_failure_has_error(closed_port):
    r = checks.check_http(f"http://127.0.0.1:{closed_port}/")
    assert not r.ok and r.status is None and r.error


# --------------------------------------------------------------------- TLS
def test_days_until_future_and_past():
    now = datetime(2030, 1, 1, tzinfo=timezone.utc)
    assert checks.days_until("Jan 31 00:00:00 2030 GMT", now) == 30
    assert checks.days_until("Dec 30 00:00:00 2029 GMT", now) < 0


def test_tls_against_plain_http_port_fails_cleanly(server):
    r = checks.check_tls("127.0.0.1", server, timeout=2)
    assert not r.ok and r.error
