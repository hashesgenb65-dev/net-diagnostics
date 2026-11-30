# Net Diagnostics

A command-line troubleshooting tool that checks **DNS, TCP ports, latency, HTTP and TLS certificates** for a host or URL, then explains the result in plain English, following the same order a support engineer would use.

It also has a **proxy mode** that tests HTTP and SOCKS proxies for uptime, latency, IP and header leaks, DNS leaks and TLS interception (see [Proxy diagnostics](#proxy-diagnostics)).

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

## Proxy diagnostics

`netdiag proxy` tests one or more HTTP, SOCKS4 or SOCKS5 proxies and reports what a website would learn about you when you use them.

```bash
python -m netdiag proxy 127.0.0.1:8080                         # host:port is treated as an HTTP proxy
python -m netdiag proxy socks5h://user:pass@proxy.example:1080
python -m netdiag proxy --file proxies.txt --workers 4         # many proxies, plus a summary table
python -m netdiag proxy socks5h://127.0.0.1:9050 --json        # JSON list, one entry per proxy
```

Accepted proxy forms: `host:port`, or `scheme://[user:pass@]host[:port]` with scheme `http`, `socks5`, `socks5h`, `socks4` or `socks4a`. A proxy file has one proxy per line; `#` starts a comment.

| Check | How | Typical finding |
|---|---|---|
| Reachability | DNS lookup and TCP connect to the proxy itself | wrong port, proxy down, port filtered |
| Uptime and latency | several full requests through the proxy to an IP echo service | "3/5 requests succeeded", high average latency |
| IP leak | the IP the echo service sees through the proxy, compared with a direct request | the proxy does not hide your IP |
| Header leak | the request headers the target receives, compared with a direct request | `transparent`, `anonymous` or `elite` |
| DNS leak | `socks5`/`socks4` resolve names on your machine; `socks5h`/`socks4a`/`http` let the proxy resolve | hostnames leak outside the proxy |
| TLS | a handshake with a target through the proxy and directly; the certificate fingerprints are compared | TLS interception detected |

**Anonymity levels.** *transparent*: your real IP appears in a header the target receives. *anonymous*: the proxy adds headers such as `Via` or `X-Forwarded-For` that reveal a proxy is in use, but not your IP. *elite*: nothing proxy-related reaches the target. Headers that the echo service itself adds to every request are ignored, because the proxy request is compared against a direct one.

**What the target sees.** The output ends with the IP address, the request headers and the TLS details the target received. HTTP and SOCKS proxies only tunnel TLS, so the target sees *your* client's handshake, not the proxy's. The report shows the SNI sent, how many cipher suites were offered, the negotiated version and cipher, and the certificate (subject, issuer, expiry, SHA-256). If the certificate through the proxy differs from the direct one, the proxy is re-signing HTTPS traffic and can read it. To see a JA3-style fingerprint, point `--tls-echo-url` at a fingerprint echo service; its JSON is printed as-is.

Useful options: `--attempts N` (default 5), `--timeout SECONDS` (default 8), `--ip-url` and `--headers-url` (the echo services), `--tls-target HOST[:PORT]`, `--cafile PEM` (trust an extra CA), `--no-direct`, `--no-leak`, `--no-tls`, `--workers N`, `--json`. Exit codes are the same as above.

By default the echo services are `https://api.ipify.org` and `https://httpbin.org/headers`. They are third parties that will see your real IP on the direct baseline request, so point `--ip-url` and `--headers-url` at your own endpoints if that matters. Only test proxies you own or are authorised to use.

Example output (run against a local test proxy that adds a `Via` header):

```
Proxy diagnostics for http://127.0.0.1:46669
=============================================
[ OK ] Proxy host resolves to 127.0.0.1
[ OK ] Proxy port open (0.6 ms)
[ OK ] Uptime 100% (3/3 requests succeeded)
[ OK ] Latency avg 1.4 ms (min 1.1, max 1.9)
[ OK ] Target sees 127.0.0.2, not your real IP 127.0.0.1
[WARN] Proxy adds header(s) that reveal proxy use: Via
       -> The target can tell a proxy is in use, but your real IP is not in them.
[ OK ] Hostnames are resolved by the proxy (no DNS leak)

Result: healthy
```

## Tests

```bash
pip install -r requirements-dev.txt
pytest          # 107 tests
```

Tests use a local HTTP server on an ephemeral port, plus mocks for DNS failures, so they run offline and do not depend on any external site. The proxy tests start local HTTP, SOCKS4 and SOCKS5 proxies (and TLS servers with throwaway certificates), so they also run offline. They use `127.0.0.2` as the proxies' source address and `openssl` to make the certificates; where either is unavailable, those tests are skipped.

## Runbook

[`TROUBLESHOOTING.md`](TROUBLESHOOTING.md) is a step-by-step guide for "site won't load" and related problems, with the equivalent Windows and Linux commands.

## Limitations

- Latency is measured as TCP connect time, not ICMP round trip, so it is not directly comparable to `ping`.
- It tests from the machine it runs on; a result of "unreachable" may be specific to that network.
- IPv4/IPv6 preference follows the operating system's defaults.
- Proxy mode does not test IPv6 or browser-level (WebRTC) leaks, and does not support HTTPS proxies (TLS to the proxy itself).
- A proxy password given on the command line is visible in your shell history and the process list.

## Skills demonstrated

Python, TCP/IP, DNS, HTTP/HTTPS, TLS certificates, HTTP CONNECT and SOCKS4/5 protocols, proxy leak and TLS-interception detection, network troubleshooting methodology, CLI design, unit testing with pytest, technical documentation.
