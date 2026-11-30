"""Proxy diagnostics: uptime and latency, IP and header leaks, and TLS as seen through the proxy.

Standard library only. HTTP (CONNECT), SOCKS4/4a and SOCKS5 are implemented here
so the tool keeps its no-dependency design.

Like the rest of the package, nothing here raises for ordinary network failures:
errors are captured in the results so the caller can report them.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
import struct
import time
from dataclasses import asdict, dataclass, field
from typing import Optional
from urllib.parse import unquote, urlparse

from . import __version__, checks
from .diagnose import Finding

USER_AGENT = f"net-diagnostics/{__version__}"
DEFAULT_IP_URL = "https://api.ipify.org"
DEFAULT_HEADERS_URL = "https://httpbin.org/headers"
HIGH_LATENCY_MS = 1500
UNSTABLE_BELOW_PCT = 100.0
FAILING_BELOW_PCT = 60.0

SCHEMES = {"http": 8080, "socks5": 1080, "socks5h": 1080, "socks4": 1080, "socks4a": 1080}

# Headers that tell a target a proxy is involved (compared against a direct request,
# so headers the echo service itself adds are not blamed on the proxy).
PROXY_HEADERS = {
    "via", "x-forwarded-for", "forwarded", "x-real-ip", "client-ip", "x-client-ip",
    "forwarded-for", "x-forwarded", "x-forwarded-host", "x-forwarded-proto",
    "x-proxy-id", "proxy-connection", "true-client-ip",
}

SOCKS5_ERRORS = {
    1: "general SOCKS server failure",
    2: "connection not allowed by ruleset",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused by the destination",
    6: "TTL expired",
    7: "command not supported",
    8: "address type not supported",
}


class ProxyError(Exception):
    """The proxy handshake failed or the proxy behaved unexpectedly."""


def _ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 1)


# ------------------------------------------------------------------ parsing
@dataclass
class ProxySpec:
    scheme: str
    host: str
    port: int
    username: Optional[str] = None
    password: Optional[str] = field(default=None, repr=False)

    @property
    def remote_dns(self) -> bool:
        """True when the proxy, not this machine, resolves destination hostnames."""
        return self.scheme in ("http", "socks5h", "socks4a")

    @property
    def label(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}"  # never includes credentials


def parse_proxy(raw: str) -> ProxySpec:
    """Accept 'host:port' (treated as http), or scheme://[user:pass@]host[:port]."""
    raw = raw.strip()
    if not raw:
        raise ValueError("empty proxy")
    if "://" not in raw:
        raw = f"http://{raw}"
    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme not in SCHEMES:
        raise ValueError(f"unsupported proxy scheme: {scheme} (use http, socks5, socks5h, socks4 or socks4a)")
    if not parsed.hostname:
        raise ValueError("could not find a host in the proxy address")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("invalid port in the proxy address") from None
    return ProxySpec(
        scheme, parsed.hostname, port or SCHEMES[scheme],
        unquote(parsed.username) if parsed.username else None,
        unquote(parsed.password) if parsed.password else None,
    )


# ---------------------------------------------------------------- handshakes
def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ProxyError("proxy closed the connection during the handshake")
        buf += chunk
    return buf


def _basic_auth(spec: ProxySpec) -> str:
    token = base64.b64encode(f"{spec.username}:{spec.password or ''}".encode()).decode()
    return f"Basic {token}"


def _tunnel_http(sock: socket.socket, host: str, port: int, spec: ProxySpec) -> None:
    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}", f"User-Agent: {USER_AGENT}"]
    if spec.username is not None:
        lines.append(f"Proxy-Authorization: {_basic_auth(spec)}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise ProxyError("proxy closed the connection after CONNECT")
        data += chunk
        if len(data) > 65536:
            raise ProxyError("oversized response to CONNECT")
    status_line = data.split(b"\r\n", 1)[0].decode("latin-1")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise ProxyError(f"not an HTTP proxy response: {status_line[:60]!r}")
    code = int(parts[1])
    if code == 407:
        raise ProxyError("proxy requires authentication (HTTP 407)")
    if code != 200:
        raise ProxyError(f"proxy refused CONNECT: {status_line[:80]}")


def _tunnel_socks5(sock: socket.socket, host: str, port: int, spec: ProxySpec) -> None:
    methods = b"\x00\x02" if spec.username is not None else b"\x00"
    sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
    version, method = _recv_exact(sock, 2)
    if version != 5:
        raise ProxyError("not a SOCKS5 proxy (bad version in reply)")
    if method == 0xFF:
        raise ProxyError("SOCKS5 proxy accepts none of the offered authentication methods")
    if method == 0x02:
        user, pw = spec.username.encode(), (spec.password or "").encode()
        if len(user) > 255 or len(pw) > 255:
            raise ProxyError("credentials too long for SOCKS5")
        sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(pw)]) + pw)
        if _recv_exact(sock, 2)[1] != 0:
            raise ProxyError("SOCKS5 authentication failed (check the username and password)")
    elif method != 0:
        raise ProxyError(f"unsupported SOCKS5 authentication method {method}")

    request = b"\x05\x01\x00"
    try:
        ip = ipaddress.ip_address(host)
        request += (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
    except ValueError:
        if spec.remote_dns:
            name = host.encode("idna")
            if len(name) > 255:
                raise ProxyError("hostname too long for SOCKS5") from None
            request += b"\x03" + bytes([len(name)]) + name
        else:
            try:  # IPv4 first: the widest compatibility with SOCKS servers
                infos = sorted(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM), key=lambda i: i[0] != socket.AF_INET)
                family, _, _, _, addr = infos[0]
            except socket.gaierror as exc:
                raise ProxyError(f"could not resolve {host} locally: {exc.strerror or exc}") from None
            packed = socket.inet_pton(family, addr[0])
            request += (b"\x01" if family == socket.AF_INET else b"\x04") + packed
    sock.sendall(request + struct.pack("!H", port))

    _, reply, _, atyp = _recv_exact(sock, 4)
    if reply != 0:
        raise ProxyError(f"SOCKS5 connect failed: {SOCKS5_ERRORS.get(reply, f'code {reply}')}")
    if atyp == 1:
        _recv_exact(sock, 4 + 2)
    elif atyp == 4:
        _recv_exact(sock, 16 + 2)
    elif atyp == 3:
        _recv_exact(sock, _recv_exact(sock, 1)[0] + 2)
    else:
        raise ProxyError("SOCKS5 reply has an unknown address type")


def _tunnel_socks4(sock: socket.socket, host: str, port: int, spec: ProxySpec) -> None:
    userid = (spec.username or "").encode() + b"\x00"
    tail = b""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if spec.remote_dns:  # SOCKS4a: invalid IP 0.0.0.1 followed by the hostname
            packed, tail = b"\x00\x00\x00\x01", host.encode("idna") + b"\x00"
        else:
            try:
                packed = socket.inet_aton(socket.gethostbyname(host))
            except socket.gaierror as exc:
                raise ProxyError(f"could not resolve {host} locally: {exc.strerror or exc}") from None
    else:
        if ip.version != 4:
            raise ProxyError("SOCKS4 cannot carry IPv6 addresses")
        packed = ip.packed
    sock.sendall(b"\x04\x01" + struct.pack("!H", port) + packed + userid + tail)
    reply = _recv_exact(sock, 8)
    if reply[0] != 0:
        raise ProxyError("not a SOCKS4 proxy (bad reply)")
    if reply[1] != 0x5A:
        raise ProxyError(f"SOCKS4 request rejected (code {reply[1]:#04x})")


def open_tunnel(spec: ProxySpec, host: str, port: int, timeout: float = 8.0) -> socket.socket:
    """Return a socket connected to host:port through the proxy (raw TCP tunnel)."""
    sock = socket.create_connection((spec.host, spec.port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        if spec.scheme == "http":
            _tunnel_http(sock, host, port, spec)
        elif spec.scheme.startswith("socks5"):
            _tunnel_socks5(sock, host, port, spec)
        else:
            _tunnel_socks4(sock, host, port, spec)
    except BaseException:
        sock.close()
        raise
    return sock


# --------------------------------------------------------------------- fetch
@dataclass
class Fetch:
    ok: bool
    status: Optional[int] = None
    body: str = ""
    headers: dict = field(default_factory=dict)
    elapsed_ms: float = 0.0
    error: Optional[str] = None


def make_context(cafile: Optional[str] = None) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=cafile)


def _ssl_error_text(exc: ssl.SSLError) -> str:
    if "timed out" in str(exc):
        return "TLS handshake timed out"
    return f"TLS error: {exc.reason or exc}"


def fetch(url: str, spec: Optional[ProxySpec] = None, timeout: float = 8.0,
          ctx: Optional[ssl.SSLContext] = None, max_bytes: int = 65536) -> Fetch:
    """GET a URL directly (spec=None) or through a proxy."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return Fetch(False, error=f"invalid URL: {url}")
    https = parsed.scheme == "https"
    host = parsed.hostname
    port = parsed.port or (443 if https else 80)
    path = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    host_header = (f"[{host}]" if ":" in host else host) + (f":{parsed.port}" if parsed.port else "")

    start = time.perf_counter()
    sock = conn = None
    try:
        absolute_form = False
        if spec is None:
            sock = socket.create_connection((host, port), timeout=timeout)
        elif spec.scheme == "http" and not https:
            # Plain HTTP through an HTTP proxy is forwarded, not tunnelled.
            sock = socket.create_connection((spec.host, spec.port), timeout=timeout)
            absolute_form = True
        else:
            sock = open_tunnel(spec, host, port, timeout)
        sock.settimeout(timeout)
        if https:
            sock = (ctx or make_context()).wrap_socket(sock, server_hostname=host)

        headers = {"Host": host_header, "User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"}
        if absolute_form and spec.username is not None:
            headers["Proxy-Authorization"] = _basic_auth(spec)
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.sock = sock
        conn.request("GET", url if absolute_form else path, headers=headers)
        resp = conn.getresponse()
        body = resp.read(max_bytes).decode("utf-8", "replace")
        error = None
        if resp.status == 407:
            error = "proxy requires authentication (HTTP 407)"
        elif resp.status >= 400:
            error = f"HTTP {resp.status}"
        return Fetch(200 <= resp.status < 400, resp.status, body, dict(resp.getheaders()), _ms(start), error)
    except ProxyError as exc:
        return Fetch(False, elapsed_ms=_ms(start), error=str(exc))
    except ssl.SSLCertVerificationError as exc:
        return Fetch(False, elapsed_ms=_ms(start), error=f"certificate verification failed: {exc.verify_message}")
    except ssl.SSLError as exc:
        return Fetch(False, elapsed_ms=_ms(start), error=_ssl_error_text(exc))
    except (socket.timeout, TimeoutError):
        return Fetch(False, elapsed_ms=_ms(start), error="timed out")
    except ConnectionRefusedError:
        return Fetch(False, elapsed_ms=_ms(start), error="connection refused")
    except (http.client.HTTPException, OSError) as exc:
        return Fetch(False, elapsed_ms=_ms(start), error=str(exc) or exc.__class__.__name__)
    finally:
        if conn is not None:
            conn.close()
        elif sock is not None:
            sock.close()


# ---------------------------------------------------------- echo-service parsing
def parse_ip(body: str) -> Optional[str]:
    """Read an IP address from a plain-text or JSON echo response."""
    text = body.strip()
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if isinstance(data, dict):
        text = str(data.get("origin") or data.get("ip") or "")
    first = text.split(",")[0].strip()
    try:
        return str(ipaddress.ip_address(first))
    except ValueError:
        return None


def parse_echo_headers(body: str) -> Optional[dict]:
    """Read the request headers a header-echo service (httpbin style) reports back."""
    try:
        data = json.loads(body)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    headers = data.get("headers", data)
    if not isinstance(headers, dict):
        return None
    return {str(k): str(v) for k, v in headers.items()}


def _has_ip(value: str, ip: str) -> bool:
    for token in re.split(r'[\s,;="\[\]]+', value):
        if token == ip or ("." in ip and token.startswith(ip + ":")):
            return True
    return False


@dataclass
class HeaderAnalysis:
    level: str                                  # "transparent" | "anonymous" | "elite"
    leaking: list = field(default_factory=list)  # headers that carry the real IP
    added: list = field(default_factory=list)    # proxy-revealing headers the proxy added


def analyze_headers(proxied: dict, direct: Optional[dict], real_ip: Optional[str]) -> HeaderAnalysis:
    baseline = {k.lower() for k in (direct or {})}
    direct_values = {k.lower(): v for k, v in (direct or {}).items()}
    # Host names the destination, and a header with the same value on a direct request
    # was not put there by the proxy, so neither counts as a leak.
    leaking = [k for k, v in proxied.items()
               if real_ip and k.lower() != "host" and direct_values.get(k.lower()) != v and _has_ip(v, real_ip)]
    added = [k for k in proxied if k.lower() in PROXY_HEADERS and k.lower() not in baseline]
    level = "transparent" if leaking else "anonymous" if added else "elite"
    return HeaderAnalysis(level, leaking, added)


# ----------------------------------------------------------------------- TLS
@dataclass
class TlsView:
    ok: bool
    verified: bool = False
    version: Optional[str] = None
    cipher: Optional[str] = None
    subject: Optional[str] = None
    issuer: Optional[str] = None
    not_after: Optional[str] = None
    sha256: Optional[str] = None
    sni: Optional[str] = None
    ciphers_offered: Optional[int] = None
    error: Optional[str] = None


def _cert_name(rdns) -> Optional[str]:
    flat = {k: v for rdn in (rdns or ()) for k, v in rdn}
    return flat.get("commonName") or flat.get("organizationName")


def _tls_attempt(host: str, port: int, spec: Optional[ProxySpec], timeout: float,
                 cafile: Optional[str], verify: bool) -> TlsView:
    ctx = make_context(cafile)
    if not verify:  # inspection only: lets us fingerprint a certificate we do not trust
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    sock = open_tunnel(spec, host, port, timeout) if spec else socket.create_connection((host, port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        tls = ctx.wrap_socket(sock, server_hostname=host)
    except BaseException:
        sock.close()
        raise
    with tls:
        der = tls.getpeercert(binary_form=True) or b""
        cert = tls.getpeercert() if verify else {}
        return TlsView(
            ok=True, verified=verify, version=tls.version(), cipher=(tls.cipher() or (None,))[0],
            subject=_cert_name(cert.get("subject")), issuer=_cert_name(cert.get("issuer")),
            not_after=cert.get("notAfter"), sha256=hashlib.sha256(der).hexdigest(),
            sni=host, ciphers_offered=len(ctx.get_ciphers()),
        )


def inspect_tls(host: str, port: int = 443, spec: Optional[ProxySpec] = None,
                timeout: float = 8.0, cafile: Optional[str] = None) -> TlsView:
    """What a TLS server sees and presents on a connection, directly or through a proxy."""
    try:
        return _tls_attempt(host, port, spec, timeout, cafile, verify=True)
    except ssl.SSLCertVerificationError as exc:
        reason = f"certificate verification failed: {exc.verify_message}"
        try:
            view = _tls_attempt(host, port, spec, timeout, cafile, verify=False)
        except (ProxyError, OSError):
            return TlsView(False, error=reason)
        view.error = reason
        return view
    except ProxyError as exc:
        return TlsView(False, error=str(exc))
    except ssl.SSLError as exc:
        return TlsView(False, error=_ssl_error_text(exc))
    except (socket.timeout, TimeoutError):
        return TlsView(False, error="timed out")
    except OSError as exc:
        return TlsView(False, error=str(exc) or exc.__class__.__name__)


# -------------------------------------------------------------------- report
@dataclass
class Attempt:
    ok: bool
    elapsed_ms: float
    error: Optional[str] = None


@dataclass
class ProxyReport:
    target: str
    scheme: str = ""
    dns: Optional[checks.DnsResult] = None
    port: Optional[checks.PortResult] = None
    attempts: list = field(default_factory=list)
    min_ms: Optional[float] = None
    avg_ms: Optional[float] = None
    max_ms: Optional[float] = None
    remote_dns: Optional[bool] = None
    direct_ip: Optional[str] = None
    proxy_ip: Optional[str] = None
    anonymity: Optional[str] = None
    leaking_headers: list = field(default_factory=list)
    proxy_headers: list = field(default_factory=list)
    headers_seen: Optional[dict] = None
    tls: Optional[TlsView] = None
    tls_direct: Optional[TlsView] = None
    tls_echo: Optional[str] = None
    findings: list = field(default_factory=list)

    @property
    def successes(self) -> int:
        return sum(1 for a in self.attempts if a.ok)

    @property
    def uptime_pct(self) -> Optional[float]:
        return round(100 * self.successes / len(self.attempts), 1) if self.attempts else None

    @property
    def healthy(self) -> bool:
        return not any(f.level == "fail" for f in self.findings)

    def to_dict(self) -> dict:
        data = asdict(self)
        data.update(uptime_pct=self.uptime_pct, healthy=self.healthy)
        return data


def _error_hint(error: str) -> str:
    e = (error or "").lower()
    if "authentication" in e or "407" in e:
        return "Check the username and password in the proxy address."
    if "certificate verification failed" in e:
        return ("The proxy may be re-signing HTTPS traffic. If you trust it, pass its CA with --cafile; "
                "otherwise do not send anything sensitive through it.")
    if "not a socks" in e or "not an http proxy" in e or "bad reply" in e:
        return "The scheme probably does not match the proxy type: try http://, socks5:// or socks4://."
    if "refused connect" in e or "connect failed" in e or "not allowed" in e:
        return "The proxy rejected the destination. Many HTTP proxies only allow CONNECT to port 443."
    if "timed out" in e:
        return "The proxy is slow or dropping traffic. Try a larger --timeout or another proxy."
    if "closed the connection" in e:
        return "The proxy hung up mid-handshake: wrong scheme, or it is overloaded or blocking you."
    return "Run again, or try another --ip-url; the proxy may be blocking this destination."


def interpret(r: ProxyReport) -> list:
    """Pure function: report in, ordered plain-English findings out.

    Follows the usual order, proxy address, proxy port, traffic through it, then what the
    target can learn about you, and stops at the first layer that cannot work."""
    out = []
    if r.dns is not None:
        if not r.dns.ok:
            out.append(Finding("fail", f"Proxy host did not resolve: {r.dns.error}",
                               "Check the proxy address for typos and your DNS settings."))
            return out
        out.append(Finding("ok", f"Proxy host resolves to {', '.join(r.dns.addresses[:3])}"))

    if r.port is not None:
        if not r.port.open:
            refused = "refused" in (r.port.error or "")
            out.append(Finding(
                "fail", f"Cannot connect to the proxy: {r.port.error}",
                "Nothing is listening on that port: wrong port, or the proxy is down." if refused else
                "The proxy is down or filtered, or your network blocks outbound proxy ports."))
            return out
        out.append(Finding("ok", f"Proxy port open ({r.port.elapsed_ms} ms)"))

    if not r.attempts:
        return out
    if r.successes == 0:
        error = next((a.error for a in r.attempts if a.error), "no response")
        out.append(Finding("fail", f"No request completed through the proxy: {error}", _error_hint(error)))
        return out

    pct = r.uptime_pct
    msg = f"Uptime {pct:g}% ({r.successes}/{len(r.attempts)} requests succeeded)"
    if pct >= UNSTABLE_BELOW_PCT:
        out.append(Finding("ok", msg))
    else:
        error = next((a.error for a in r.attempts if a.error), "")
        out.append(Finding("fail" if pct < FAILING_BELOW_PCT else "warn", msg + (f"; last error: {error}" if error else ""),
                           "An unreliable proxy: expect dropped requests. Check its load or replace it."))
    if r.avg_ms is not None:
        text = f"Latency avg {r.avg_ms} ms (min {r.min_ms}, max {r.max_ms})"
        if r.avg_ms > HIGH_LATENCY_MS:
            out.append(Finding("warn", f"High latency: {text}", "A distant or overloaded proxy; try one closer to the target."))
        else:
            out.append(Finding("ok", text))

    # --- what the target can learn about you
    if r.proxy_ip is None:
        out.append(Finding("warn", "Could not read an IP address from the echo service response",
                           "Point --ip-url at a service that returns your IP as plain text or JSON."))
    elif r.direct_ip is None:
        out.append(Finding("warn", f"Target sees {r.proxy_ip}; no direct baseline to compare against",
                           "Run without --no-direct so your real IP can be compared."))
    elif r.proxy_ip == r.direct_ip:
        out.append(Finding("fail", f"Proxy does not hide your IP: the target saw {r.proxy_ip}, same as a direct connection",
                           "Traffic is not really leaving through the proxy, or it is a transparent proxy. Do not rely on it for privacy."))
    else:
        out.append(Finding("ok", f"Target sees {r.proxy_ip}, not your real IP {r.direct_ip}"))

    if r.anonymity == "transparent":
        out.append(Finding("fail", f"Your real IP is exposed in request header(s): {', '.join(r.leaking_headers)}",
                           "This is a transparent proxy: it tells the target who you are."))
    elif r.anonymity == "anonymous":
        out.append(Finding("warn", f"Proxy adds header(s) that reveal proxy use: {', '.join(r.proxy_headers)}",
                           "The target can tell a proxy is in use, but your real IP is not in them."))
    elif r.anonymity == "elite":
        out.append(Finding("ok", "No proxy-revealing headers reach the target"))

    if r.remote_dns is True:
        out.append(Finding("ok", "Hostnames are resolved by the proxy (no DNS leak)"))
    elif r.remote_dns is False:
        out.append(Finding("warn", "Hostnames are resolved on this machine before the proxy sees them (DNS leak)",
                           "Use socks5h:// (or socks4a://) so the proxy resolves names."))

    t, d = r.tls, r.tls_direct
    if t is not None:
        if not t.ok:
            out.append(Finding("warn", f"TLS through the proxy failed: {t.error}", _error_hint(t.error or "")))
        elif t.sha256 and d is not None and d.ok and d.sha256:
            if t.sha256 == d.sha256:
                out.append(Finding("ok", "No TLS interception: the proxy path shows the same certificate as a direct connection"))
            else:
                out.append(Finding("fail", "TLS interception: the certificate through the proxy differs from the direct one",
                                   "The proxy can read your HTTPS traffic. Stop using it for anything sensitive."))
        elif not t.verified:
            out.append(Finding("fail", f"Certificate through the proxy is not trusted: {t.error}", _error_hint(t.error or "")))
        else:
            out.append(Finding("ok", f"TLS through the proxy: {t.version} with a valid certificate (issuer {t.issuer or 'unknown'})"))
    return out


def _split_host_port(value: str) -> tuple:
    parsed = urlparse(value if "://" in value else f"//{value}")
    if not parsed.hostname:
        raise ValueError(f"could not find a host in {value!r}")
    return parsed.hostname, parsed.port or 443


def run(raw_proxy: str, attempts: int = 5, timeout: float = 8.0,
        ip_url: str = DEFAULT_IP_URL, headers_url: str = DEFAULT_HEADERS_URL,
        tls_target: Optional[str] = None, tls_echo_url: Optional[str] = None,
        cafile: Optional[str] = None, direct: bool = True, leak: bool = True, tls: bool = True) -> ProxyReport:
    spec = parse_proxy(raw_proxy)  # ValueError for bad input, like checks.parse_target
    ctx = make_context(cafile)
    report = ProxyReport(spec.label, spec.scheme)

    report.dns = checks.resolve_dns(spec.host)
    if report.dns.ok:
        report.port = checks.check_port(spec.host, spec.port, timeout)

    if report.port is not None and report.port.open:
        proxied_ip = None
        for _ in range(attempts):
            f = fetch(ip_url, spec, timeout, ctx)
            report.attempts.append(Attempt(f.ok, f.elapsed_ms, f.error))
            if f.ok:
                proxied_ip = parse_ip(f.body) or proxied_ip
        times = [a.elapsed_ms for a in report.attempts if a.ok]
        if times:
            report.min_ms, report.avg_ms, report.max_ms = min(times), round(sum(times) / len(times), 1), max(times)

        if times and leak:
            report.proxy_ip = proxied_ip
            report.remote_dns = spec.remote_dns
            if direct:
                report.direct_ip = parse_ip(fetch(ip_url, None, timeout, ctx).body)
            seen = fetch(headers_url, spec, timeout, ctx)
            report.headers_seen = parse_echo_headers(seen.body) if seen.ok else None
            if report.headers_seen is not None:
                base = fetch(headers_url, None, timeout, ctx) if direct else None
                base_headers = parse_echo_headers(base.body) if base is not None and base.ok else None
                analysis = analyze_headers(report.headers_seen, base_headers, report.direct_ip)
                report.anonymity, report.leaking_headers, report.proxy_headers = analysis.level, analysis.leaking, analysis.added

        if times and tls:
            source = tls_target or next((u for u in (headers_url, ip_url) if u.startswith("https://")), None)
            if source:
                host, port = _split_host_port(source)
                report.tls = inspect_tls(host, port, spec, timeout, cafile)
                if direct:
                    report.tls_direct = inspect_tls(host, port, None, timeout, cafile)
            if tls_echo_url:
                echo = fetch(tls_echo_url, spec, timeout, ctx, max_bytes=16384)
                if echo.ok:
                    try:
                        report.tls_echo = json.dumps(json.loads(echo.body), indent=2)
                    except ValueError:
                        report.tls_echo = echo.body

    report.findings = interpret(report)
    return report
