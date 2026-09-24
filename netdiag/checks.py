"""Individual network checks. Standard library only.

Each check returns a small dataclass and never raises for ordinary network
failures: errors are captured in the result so the caller can report them.
"""
from __future__ import annotations

import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse


@dataclass
class Target:
    host: str
    port: int
    scheme: str
    url: str


def parse_target(raw: str) -> Target:
    """Accept 'example.com', 'example.com:8080' or a full URL."""
    raw = raw.strip()
    if not raw:
        raise ValueError("empty target")
    parsed = urlparse(raw if "://" in raw else f"//{raw}", scheme="https")
    scheme = parsed.scheme or "https"
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported scheme: {scheme}")
    if not parsed.hostname:
        raise ValueError(f"could not find a host in {raw!r}")
    port = parsed.port or (80 if scheme == "http" else 443)
    path = parsed.path or "/"
    netloc = parsed.hostname if parsed.port is None else f"{parsed.hostname}:{parsed.port}"
    return Target(parsed.hostname, port, scheme, f"{scheme}://{netloc}{path}")


def _ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 1)


# --------------------------------------------------------------------- DNS
@dataclass
class DnsResult:
    ok: bool
    addresses: list = field(default_factory=list)
    elapsed_ms: float = 0.0
    error: Optional[str] = None


def resolve_dns(host: str) -> DnsResult:
    start = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        return DnsResult(False, [], _ms(start), f"{exc.strerror or exc}")
    addrs = sorted({info[4][0] for info in infos})
    return DnsResult(True, addrs, _ms(start))


# -------------------------------------------------------------------- TCP
@dataclass
class PortResult:
    port: int
    open: bool
    elapsed_ms: float
    error: Optional[str] = None


def check_port(host: str, port: int, timeout: float = 3.0) -> PortResult:
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return PortResult(port, True, _ms(start))
    except socket.timeout:
        return PortResult(port, False, _ms(start), "timed out (filtered by a firewall, or host unreachable)")
    except ConnectionRefusedError:
        return PortResult(port, False, _ms(start), "connection refused (host is up, nothing listening)")
    except OSError as exc:
        return PortResult(port, False, _ms(start), str(exc))


@dataclass
class LatencyResult:
    samples: int
    successes: int
    min_ms: Optional[float] = None
    avg_ms: Optional[float] = None
    max_ms: Optional[float] = None


def measure_latency(host: str, port: int, count: int = 4, timeout: float = 3.0) -> LatencyResult:
    """TCP connect time over several attempts. Works without root, unlike ICMP ping."""
    times = []
    for _ in range(count):
        r = check_port(host, port, timeout)
        if r.open:
            times.append(r.elapsed_ms)
    if not times:
        return LatencyResult(count, 0)
    return LatencyResult(count, len(times), min(times), round(sum(times) / len(times), 1), max(times))


# -------------------------------------------------------------------- HTTP
@dataclass
class HttpResult:
    ok: bool
    status: Optional[int] = None
    elapsed_ms: float = 0.0
    final_url: Optional[str] = None
    redirects: int = 0
    server: Optional[str] = None
    error: Optional[str] = None


class _CountingRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.count = 0

    def redirect_request(self, *args, **kwargs):
        self.count += 1
        return super().redirect_request(*args, **kwargs)


def check_http(url: str, timeout: float = 5.0) -> HttpResult:
    counter = _CountingRedirects()
    opener = urllib.request.build_opener(counter)
    req = urllib.request.Request(url, headers={"User-Agent": "net-diagnostics/1.0"})
    start = time.perf_counter()
    try:
        with opener.open(req, timeout=timeout) as resp:
            return HttpResult(200 <= resp.status < 400, resp.status, _ms(start), resp.geturl(), counter.count, resp.headers.get("Server"))
    except urllib.error.HTTPError as exc:  # the server answered with 4xx/5xx
        return HttpResult(False, exc.code, _ms(start), exc.geturl(), counter.count, exc.headers.get("Server") if exc.headers else None)
    except urllib.error.URLError as exc:
        return HttpResult(False, None, _ms(start), None, counter.count, None, str(exc.reason))
    except (socket.timeout, TimeoutError):
        return HttpResult(False, None, _ms(start), None, counter.count, None, "request timed out")
    except OSError as exc:
        return HttpResult(False, None, _ms(start), None, counter.count, None, str(exc))


# --------------------------------------------------------------------- TLS
@dataclass
class TlsResult:
    ok: bool
    days_left: Optional[int] = None
    expires: Optional[str] = None
    error: Optional[str] = None


def days_until(not_after: str, now: Optional[datetime] = None) -> int:
    """Whole days until a certificate 'notAfter' string (e.g. 'Jun  1 12:00:00 2030 GMT')."""
    expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
    now = now or datetime.now(timezone.utc)
    return (expiry - now).days


def check_tls(host: str, port: int = 443, timeout: float = 5.0) -> TlsResult:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                not_after = tls.getpeercert()["notAfter"]
        return TlsResult(True, days_until(not_after), not_after)
    except ssl.SSLCertVerificationError as exc:
        return TlsResult(False, error=f"certificate verification failed: {exc.verify_message}")
    except ssl.SSLError as exc:
        return TlsResult(False, error=f"TLS error: {exc.reason or exc}")
    except OSError as exc:
        return TlsResult(False, error=str(exc))
