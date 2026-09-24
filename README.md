# Net Diagnostics

A command-line troubleshooting tool that checks **DNS, TCP ports, latency, HTTP and TLS certificates** for a host or URL, then explains the result in plain English, following the same order a support engineer would use.

Pure Python standard library with no dependencies (Python 3.10+). Developed and tested on Linux; the standard-library-only design should run anywhere Python does.

## Why

"The site won't load" has many possible causes. This tool tests each layer in order and stops reporting on layers that cannot work (for example, it does not test HTTP when DNS has already failed), so the first failure it shows is the one to fix.

## Usage

```bash
git clone https://github.com/hashesgenb65-dev/net-diagnostics.git
cd net-diagnostics

python -m netdiag example.com                    # checks port 443, HTTPS and the certificate
python -m netdiag http://myserver:8080/health    # a full URL
python -m netdiag example.com --ports 80,443,22  # several ports
python -m netdiag example.com --json             # machine-readable output
```

Example output (run against a local test server, with port 8100 deliberately closed):

```
Diagnostics for http://127.0.0.1:8099/
======================================
[ OK ] DNS resolves to 127.0.0.1 in 1.1 ms
[ OK ] Port 8099 open (0.4 ms)
[WARN] Port 8100 closed: connection refused (host is up, nothing listening)
[ OK ] Latency avg 0.0 ms (min 0.0, max 0.0)
[ OK ] HTTP 200 in 1.0 ms

Result: healthy
```

Exit codes: `0` healthy, `1` problems found, `2` invalid input, so it can be used in scripts and monitoring jobs.

## What each check tells you

| Check | How | Typical finding |
|---|---|---|
| DNS | `getaddrinfo` with timing | name does not resolve: typo, resolver problem |
| TCP port | connect with timeout | *refused* = host up but service down; *timeout* = firewall or unreachable |
| Latency | several TCP connects (no root needed, unlike ICMP ping) | high or unstable latency |
| HTTP | request with redirect counting | 4xx client error, 5xx server error, redirect chains |
| TLS | certificate verification and expiry | expired, expiring soon, hostname mismatch |

The difference between *connection refused* and *timed out* is one of the most useful signals in network troubleshooting, and the tool reports each with its own explanation.

## Tests

```bash
pip install -r requirements-dev.txt
pytest          # 33 tests
```

Tests use a local HTTP server on an ephemeral port, plus mocks for DNS failures, so they run offline and do not depend on any external site.

## Runbook

[`TROUBLESHOOTING.md`](TROUBLESHOOTING.md) is a step-by-step guide for "site won't load" and related problems, with the equivalent Windows and Linux commands.

## Limitations

- Latency is measured as TCP connect time, not ICMP round trip, so it is not directly comparable to `ping`.
- It tests from the machine it runs on; a result of "unreachable" may be specific to that network.
- IPv4/IPv6 preference follows the operating system's defaults.

## Skills demonstrated

Python, TCP/IP, DNS, HTTP/HTTPS, TLS certificates, network troubleshooting methodology, CLI design, unit testing with pytest, technical documentation.
