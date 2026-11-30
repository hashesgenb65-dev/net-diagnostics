from __future__ import annotations

import argparse
import json
import sys

from . import diagnose

ICON = {"ok": "[ OK ]", "warn": "[WARN]", "fail": "[FAIL]"}


def parse_ports(value: str) -> list:
    ports = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        n = int(part)
        if not 1 <= n <= 65535:
            raise argparse.ArgumentTypeError(f"port out of range: {n}")
        ports.append(n)
    return ports


def render_text(report) -> str:
    lines = [f"Diagnostics for {report.target}", "=" * (16 + len(report.target))]
    for f in report.findings:
        lines.append(f"{ICON[f.level]} {f.message}")
        if f.hint and f.level != "ok":
            lines.append(f"       -> {f.hint}")
    lines.append("")
    lines.append("Result: " + ("healthy" if report.healthy else "problems found"))
    return "\n".join(lines)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and argv[0] == "proxy":
        from . import proxy_cli  # imported lazily: the proxy mode is optional
        return proxy_cli.main(argv[1:])

    p = argparse.ArgumentParser(prog="netdiag", description="Diagnose connectivity to a host or URL. "
                                "Use 'netdiag proxy --help' to test proxies.")
    p.add_argument("target", help="hostname, host:port or URL")
    p.add_argument("--ports", type=parse_ports, help="comma-separated ports to test (default: the target's port)")
    p.add_argument("--timeout", type=float, default=3.0, help="per-check timeout in seconds")
    p.add_argument("--no-http", action="store_true", help="skip the HTTP check")
    p.add_argument("--no-tls", action="store_true", help="skip the TLS certificate check")
    p.add_argument("--json", action="store_true", help="print machine-readable JSON")
    args = p.parse_args(argv)

    try:
        report = diagnose.run(args.target, args.ports, args.timeout, not args.no_http, not args.no_tls)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(report.to_dict(), indent=2) if args.json else render_text(report))
    return 0 if report.healthy else 1


if __name__ == "__main__":
    sys.exit(main())
