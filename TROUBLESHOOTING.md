# Troubleshooting Runbook: "The website won't load"

Work through the layers **in order**. Stop at the first failure: that is where the problem is.
`python -m netdiag <host>` automates steps 2-6.

## 1. Is it just you?
Try another device or network (for example a phone on mobile data), or a site-status checker.
- Works elsewhere -> the problem is local (your device, LAN, ISP, VPN or proxy).
- Fails everywhere -> the problem is on the server side.

## 2. Local network
| Check | Windows | Linux / macOS |
|---|---|---|
| IP address and gateway | `ipconfig /all` | `ip addr` / `ifconfig` |
| Reach the gateway | `ping <gateway-ip>` | `ping <gateway-ip>` |
| Reach the internet by IP | `ping 8.8.8.8` | `ping 8.8.8.8` |

- Gateway unreachable -> Wi-Fi/cable, DHCP or switch problem.
- Gateway OK, `8.8.8.8` fails -> router/ISP problem.
- `169.254.x.x` (Windows) means DHCP failed.

## 3. DNS
| Check | Command |
|---|---|
| Resolve the name | `nslookup example.com` (any OS) or `dig example.com` |
| Try a different resolver | `nslookup example.com 8.8.8.8` |
| Flush the cache | `ipconfig /flushdns` (Windows), `resolvectl flush-caches` (Linux) |

- Resolves via 8.8.8.8 but not your default resolver -> your DNS server is the problem.
- Fails on both -> the domain is wrong, expired or misconfigured.
- Resolves to an unexpected address -> stale cache or hosts-file override (`C:\Windows\System32\drivers\etc\hosts`, `/etc/hosts`).

## 4. TCP connectivity
| Check | Command |
|---|---|
| Port reachable | `Test-NetConnection example.com -Port 443` (PowerShell) or `nc -vz example.com 443` |
| Path to the host | `tracert example.com` (Windows) or `traceroute example.com` |

| Result | Meaning |
|---|---|
| **Connection refused** | Host is up, nothing is listening: service stopped or wrong port |
| **Timed out** | Packets dropped: firewall, security group, routing issue or host down |
| Connects | Move on to step 5 |

## 5. HTTP / application
```bash
curl -I https://example.com            # status line and headers
curl -v https://example.com            # full detail including TLS handshake
```
| Status | Meaning | Next step |
|---|---|---|
| 301/302 loop | Redirect misconfiguration | check redirect rules, HTTP vs HTTPS |
| 401/403 | Authentication or permission | check credentials, IP allow-lists |
| 404 | Wrong path | check URL, deployment |
| 500/502/503/504 | Server or upstream failure | check application logs, proxy/back-end health |

## 6. TLS / certificate
```bash
openssl s_client -connect example.com:443 -servername example.com </dev/null | openssl x509 -noout -dates -subject
```
- Expired or not-yet-valid -> renew the certificate, or check the device clock.
- Name mismatch -> certificate issued for a different hostname.
- Incomplete chain -> server is missing an intermediate certificate.

## 7. Document and escalate
Record: time (with time zone), affected users, target and port, results of each step above, and any changes made. Attach the `--json` output from `netdiag`. This lets the next engineer continue without repeating your work.
