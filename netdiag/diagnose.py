"""Run the checks and turn the raw results into ordered, plain-English findings."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Optional

from . import checks

HIGH_LATENCY_MS = 300
CERT_WARN_DAYS = 14


@dataclass
class Finding:
    level: str      # "ok" | "warn" | "fail"
    message: str
    hint: str = ""


@dataclass
class Report:
    target: str
    dns: checks.DnsResult
    ports: list
    latency: Optional[checks.LatencyResult]
    http: Optional[checks.HttpResult]
    tls: Optional[checks.TlsResult]
    findings: list = field(default_factory=list)

    @property
    def healthy(self) -> bool:
        return not any(f.level == "fail" for f in self.findings)

    def to_dict(self) -> dict:
        return asdict(self)


def interpret(dns, ports, latency, http, tls) -> list:
    """Pure function: results in, findings out. Follows the order a person would
    troubleshoot in: name resolution, then reachability, then the application."""
    out = []

    if not dns.ok:
        out.append(Finding("fail", f"DNS lookup failed: {dns.error}",
                           "Check the spelling; compare with another resolver (nslookup <host> 8.8.8.8); "
                           "check the device's DNS settings and network connection."))
        return out  # nothing further is meaningful without an address
    out.append(Finding("ok", f"DNS resolves to {', '.join(dns.addresses[:3])} in {dns.elapsed_ms} ms"))

    open_ports = [p for p in ports if p.open]
    if ports and not open_ports:
        refused = all("refused" in (p.error or "") for p in ports)
        if refused:
            out.append(Finding("fail", "Host is reachable but every checked port refused the connection",
                               "The service is not running or is listening on a different port."))
        else:
            out.append(Finding("fail", "No checked port could be reached (timeout or network error)",
                               "Likely a firewall, security group, routing problem or the host is down. "
                               "Test from another network to see whether the problem is local."))
    else:
        for p in ports:
            if p.open:
                out.append(Finding("ok", f"Port {p.port} open ({p.elapsed_ms} ms)"))
            else:
                out.append(Finding("warn", f"Port {p.port} closed: {p.error}"))

    if latency and latency.successes:
        if latency.avg_ms > HIGH_LATENCY_MS:
            out.append(Finding("warn", f"High latency: average {latency.avg_ms} ms",
                               "Check for congestion, a distant server, or VPN routing."))
        else:
            out.append(Finding("ok", f"Latency avg {latency.avg_ms} ms (min {latency.min_ms}, max {latency.max_ms})"))
        if latency.successes < latency.samples:
            out.append(Finding("warn", f"Packet-level instability: {latency.samples - latency.successes} of {latency.samples} connection attempts failed",
                               "Intermittent failures point to an unstable link, overloaded server or rate limiting."))

    if http is not None:
        if http.status is None:
            out.append(Finding("fail", f"HTTP request failed: {http.error}",
                               "Ports reachable but the web service did not answer correctly: check the application, proxy or TLS configuration."))
        elif http.status >= 500:
            out.append(Finding("fail", f"Server error: HTTP {http.status}", "The server is reachable but its application is failing. Check server logs."))
        elif http.status >= 400:
            out.append(Finding("warn", f"Client error: HTTP {http.status}", "Check the URL path, authentication and permissions."))
        else:
            msg = f"HTTP {http.status} in {http.elapsed_ms} ms"
            if http.redirects:
                msg += f" after {http.redirects} redirect(s) to {http.final_url}"
            out.append(Finding("ok", msg))

    if tls is not None:
        if not tls.ok:
            out.append(Finding("fail", f"TLS problem: {tls.error}",
                               "Check the certificate chain, hostname match, expiry and the device's clock."))
        elif tls.days_left < 0:
            out.append(Finding("fail", f"Certificate expired {abs(tls.days_left)} day(s) ago", "Renew the certificate."))
        elif tls.days_left <= CERT_WARN_DAYS:
            out.append(Finding("warn", f"Certificate expires in {tls.days_left} day(s)", "Renew soon."))
        else:
            out.append(Finding("ok", f"Certificate valid for {tls.days_left} more days"))
    return out


def run(raw_target: str, ports=None, timeout: float = 3.0, do_http: bool = True, do_tls: bool = True,
        latency_samples: int = 4) -> Report:
    t = checks.parse_target(raw_target)
    ports = list(ports) if ports else [t.port]
    dns = checks.resolve_dns(t.host)

    port_results, latency, http, tls = [], None, None, None
    if dns.ok:
        port_results = [checks.check_port(t.host, p, timeout) for p in ports]
        probe = next((p.port for p in port_results if p.open), None)
        if probe is not None:
            latency = checks.measure_latency(t.host, probe, latency_samples, timeout)
        if do_http and any(p.port == t.port and p.open for p in port_results):
            http = checks.check_http(t.url, timeout + 2)
        if do_tls and t.scheme == "https" and any(p.port == t.port and p.open for p in port_results):
            tls = checks.check_tls(t.host, t.port, timeout + 2)

    report = Report(raw_target, dns, port_results, latency, http, tls)
    report.findings = interpret(dns, port_results, latency, http, tls)
    return report
