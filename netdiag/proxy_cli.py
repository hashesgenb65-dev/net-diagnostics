"""Command-line interface for `netdiag proxy`."""
from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor

from . import proxy

ICON = {"ok": "[ OK ]", "warn": "[WARN]", "fail": "[FAIL]"}


def positive_int(value: str) -> int:
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def positive_float(value: str) -> float:
    n = float(value)
    if n <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return n


def read_proxy_file(path: str) -> list:
    with open(path, encoding="utf-8") as fh:
        lines = (line.split("#", 1)[0].strip() for line in fh)
        return [line for line in lines if line]


def _clip(text: str, width: int = 90) -> str:
    return text if len(text) <= width else text[: width - 3] + "..."


def render_details(report) -> list:
    """The 'what the target sees' section."""
    lines = ["", "What the target sees", "--------------------"]
    if report.proxy_ip:
        real = f"  (your real IP: {report.direct_ip})" if report.direct_ip else ""
        lines.append(f"IP address : {report.proxy_ip}{real}")
    if report.anonymity:
        lines.append(f"Anonymity  : {report.anonymity}")
    if report.headers_seen is not None:
        lines.append("Request headers received by the target:")
        for name, value in report.headers_seen.items():
            lines.append(f"  {name}: {_clip(value)}")
    t = report.tls
    if t is not None and t.ok:
        lines.append("TLS (target, through the proxy):")
        lines.append(f"  negotiated : {t.version}, {t.cipher}")
        lines.append(f"  sent       : SNI {t.sni}, {t.ciphers_offered} cipher suites offered")
        lines.append(f"  certificate: subject {t.subject or 'n/a'}, issuer {t.issuer or 'n/a'}, "
                     f"expires {t.not_after or 'n/a'}, trusted: {'yes' if t.verified else 'NO'}")
        lines.append(f"  sha256     : {t.sha256}")
    if report.tls_echo:
        lines.append("TLS fingerprint echo (as reported by the service):")
        lines.extend(f"  {line}" for line in _clip(report.tls_echo, 4000).splitlines())
    return lines if len(lines) > 3 else []


def render_text(report) -> str:
    lines = [f"Proxy diagnostics for {report.target}", "=" * (23 + len(report.target))]
    for f in report.findings:
        lines.append(f"{ICON[f.level]} {f.message}")
        if f.hint and f.level != "ok":
            lines.append(f"       -> {f.hint}")
    lines.extend(render_details(report))
    lines.append("")
    lines.append("Result: " + ("healthy" if report.healthy else "problems found"))
    return "\n".join(lines)


def render_summary(reports) -> str:
    rows = [("PROXY", "UPTIME", "AVG MS", "ANONYMITY", "RESULT")]
    for r in reports:
        rows.append((
            r.target,
            f"{r.successes}/{len(r.attempts)}" if r.attempts else "-",
            "-" if r.avg_ms is None else str(r.avg_ms),
            r.anonymity or "-",
            "healthy" if r.healthy else "problems",
        ))
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip() for row in rows)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="netdiag proxy",
        description="Test HTTP/SOCKS proxies: uptime, latency, IP and header leaks, and TLS as seen through the proxy.",
    )
    p.add_argument("proxies", nargs="*", metavar="PROXY",
                   help="host:port (treated as http) or scheme://[user:pass@]host:port "
                        "with scheme http, socks5, socks5h, socks4 or socks4a")
    p.add_argument("--file", help="read proxies from a file, one per line ('#' starts a comment)")
    p.add_argument("--attempts", type=positive_int, default=5, help="requests used to measure uptime and latency (default 5)")
    p.add_argument("--timeout", type=positive_float, default=8.0, help="per-request timeout in seconds (default 8)")
    p.add_argument("--ip-url", default=proxy.DEFAULT_IP_URL, help=f"service that returns the caller's IP (default {proxy.DEFAULT_IP_URL})")
    p.add_argument("--headers-url", default=proxy.DEFAULT_HEADERS_URL,
                   help=f"service that echoes request headers as JSON (default {proxy.DEFAULT_HEADERS_URL})")
    p.add_argument("--tls-target", metavar="HOST[:PORT]", help="host to inspect TLS against (default: host of --headers-url)")
    p.add_argument("--tls-echo-url", help="optional TLS fingerprint echo service; its JSON is printed as-is")
    p.add_argument("--cafile", help="extra CA bundle to trust (for example a proxy you trust to inspect TLS)")
    p.add_argument("--no-direct", action="store_true", help="skip the direct baseline (no real-IP comparison or TLS interception check)")
    p.add_argument("--no-leak", action="store_true", help="skip the IP, header and DNS leak checks")
    p.add_argument("--no-tls", action="store_true", help="skip the TLS inspection")
    p.add_argument("--workers", type=positive_int, default=1, help="proxies to test in parallel (default 1)")
    p.add_argument("--json", action="store_true", help="print machine-readable JSON (a list, one entry per proxy)")
    return p


def main(argv=None) -> int:
    p = build_parser()
    args = p.parse_args(argv)

    raw = list(args.proxies)
    if args.file:
        try:
            raw.extend(read_proxy_file(args.file))
        except OSError as exc:
            print(f"error: cannot read {args.file}: {exc.strerror or exc}", file=sys.stderr)
            return 2
    if not raw:
        print("error: give at least one proxy, or --file", file=sys.stderr)
        return 2
    try:
        for item in raw:
            proxy.parse_proxy(item)
        if args.tls_target:
            proxy._split_host_port(args.tls_target)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    def one(item):
        return proxy.run(
            item, args.attempts, args.timeout, args.ip_url, args.headers_url, args.tls_target,
            args.tls_echo_url, args.cafile, not args.no_direct, not args.no_leak, not args.no_tls,
        )

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        reports = list(pool.map(one, raw))

    if args.json:
        print(json.dumps([r.to_dict() for r in reports], indent=2))
    else:
        print("\n\n".join(render_text(r) for r in reports))
        if len(reports) > 1:
            print("\nSummary\n-------\n" + render_summary(reports))
    return 0 if all(r.healthy for r in reports) else 1


if __name__ == "__main__":
    sys.exit(main())
