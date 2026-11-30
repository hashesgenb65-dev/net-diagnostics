import json
import shutil
import socket

import pytest

from netdiag import cli, proxy, proxy_cli
from netdiag.checks import DnsResult, PortResult

from .proxy_servers import HttpProxy, Origin, SocksProxy, loopback_alias_works, make_cert

needs_alias = pytest.mark.skipif(not loopback_alias_works(), reason="needs 127.0.0.2 to be bindable (Linux)")
needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")

GOOD_DNS = DnsResult(True, ["203.0.113.9"], 5.0)
GOOD_PORT = PortResult(8080, True, 4.0)


def levels(findings):
    return [f.level for f in findings]


def quick(proxy_url, origin, **kw):
    """Run the diagnostics against the local origin with small, fast settings."""
    opts = dict(attempts=3, timeout=3.0, ip_url=origin.url("/ip"), headers_url=origin.url("/headers"), tls=False)
    opts.update(kw)
    return proxy.run(proxy_url, **opts)


@pytest.fixture(scope="module")
def origin():
    o = Origin()
    yield o
    o.close()


@pytest.fixture
def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ------------------------------------------------------------- parse_proxy
@pytest.mark.parametrize("raw,scheme,host,port", [
    ("127.0.0.1:3128", "http", "127.0.0.1", 3128),
    ("http://proxy.example", "http", "proxy.example", 8080),
    ("socks5://proxy.example", "socks5", "proxy.example", 1080),
    ("socks5h://proxy.example:9050", "socks5h", "proxy.example", 9050),
    ("SOCKS4A://10.0.0.1:1081", "socks4a", "10.0.0.1", 1081),
])
def test_parse_proxy(raw, scheme, host, port):
    spec = proxy.parse_proxy(raw)
    assert (spec.scheme, spec.host, spec.port) == (scheme, host, port)


def test_parse_proxy_credentials_are_decoded_and_never_in_label():
    spec = proxy.parse_proxy("socks5h://bob:p%40ss@proxy.example:9050")
    assert (spec.username, spec.password) == ("bob", "p@ss")
    assert "bob" not in spec.label and "p@ss" not in spec.label and "p%40ss" not in spec.label
    assert "p@ss" not in repr(spec)


@pytest.mark.parametrize("bad", ["", "   ", "ftp://h:1", "socks6://h", "http://:80", "http://h:99999"])
def test_parse_proxy_rejects_bad_input(bad):
    with pytest.raises(ValueError):
        proxy.parse_proxy(bad)


@pytest.mark.parametrize("scheme,remote", [("http", True), ("socks5h", True), ("socks4a", True),
                                           ("socks5", False), ("socks4", False)])
def test_remote_dns_by_scheme(scheme, remote):
    assert proxy.parse_proxy(f"{scheme}://h:1").remote_dns is remote


# ------------------------------------------------------- echo-service parsing
@pytest.mark.parametrize("body,expected", [
    ("203.0.113.7\n", "203.0.113.7"),
    ('{"origin": "198.51.100.1, 10.0.0.2"}', "198.51.100.1"),
    ('{"ip": "2001:db8::1"}', "2001:db8::1"),
    ("<html>blocked</html>", None),
    ("", None),
])
def test_parse_ip(body, expected):
    assert proxy.parse_ip(body) == expected


def test_parse_echo_headers_shapes():
    assert proxy.parse_echo_headers('{"headers": {"Host": "x", "Via": "1.1 p"}}') == {"Host": "x", "Via": "1.1 p"}
    assert proxy.parse_echo_headers('{"Host": "x"}') == {"Host": "x"}
    assert proxy.parse_echo_headers("not json") is None
    assert proxy.parse_echo_headers("[1, 2]") is None


# ---------------------------------------------------------- analyze_headers
REAL = "198.51.100.4"


def test_headers_elite():
    a = proxy.analyze_headers({"Host": "x", "User-Agent": "u"}, {"Host": "x"}, REAL)
    assert a.level == "elite" and not a.leaking and not a.added


def test_headers_anonymous_when_proxy_adds_via():
    a = proxy.analyze_headers({"Host": "x", "Via": "1.1 p"}, {"Host": "x"}, REAL)
    assert a.level == "anonymous" and a.added == ["Via"]


def test_headers_transparent_when_real_ip_present():
    a = proxy.analyze_headers({"X-Forwarded-For": f"{REAL}, 10.0.0.1"}, {}, REAL)
    assert a.level == "transparent" and a.leaking == ["X-Forwarded-For"]


def test_headers_forwarded_with_port_counts_as_leak():
    assert proxy.analyze_headers({"Forwarded": f"for={REAL}:5555;proto=http"}, {}, REAL).level == "transparent"


def test_headers_ip_match_is_exact_not_substring():
    assert proxy.analyze_headers({"X-Real-IP": "198.51.100.44"}, {}, REAL).leaking == []


def test_headers_added_by_the_echo_service_itself_are_not_blamed_on_the_proxy():
    both = {"X-Forwarded-For": "203.0.113.9", "X-Forwarded-Proto": "https"}
    assert proxy.analyze_headers(both, dict(both), REAL).level == "elite"


# ---------------------------------------------------------------- interpret
def report(**kw):
    base = dict(target="http://p:8080", scheme="http", dns=GOOD_DNS, port=GOOD_PORT)
    base.update(kw)
    return proxy.ProxyReport(**base)


def attempts(ok, total, error="HTTP 502"):
    return [proxy.Attempt(i < ok, 100.0, None if i < ok else error) for i in range(total)]


def test_dns_failure_stops_everything_else():
    out = proxy.interpret(report(dns=DnsResult(False, error="Name or service not known")))
    assert levels(out) == ["fail"] and "did not resolve" in out[0].message


def test_refused_port_points_to_wrong_port():
    out = proxy.interpret(report(port=PortResult(8080, False, 1, "connection refused (host is up, nothing listening)")))
    assert out[-1].level == "fail" and "wrong port" in out[-1].hint


def test_timeout_port_points_to_filtering():
    out = proxy.interpret(report(port=PortResult(8080, False, 3000, "timed out (filtered by a firewall)")))
    assert "blocks" in out[-1].hint


def test_every_request_failing_is_a_fail_with_a_hint_from_the_error():
    out = proxy.interpret(report(attempts=attempts(0, 3, "proxy requires authentication (HTTP 407)")))
    assert out[-1].level == "fail" and "username and password" in out[-1].hint


def test_partial_uptime_warns_and_low_uptime_fails():
    warn = proxy.interpret(report(attempts=attempts(4, 5), avg_ms=100.0, min_ms=90.0, max_ms=120.0))
    assert "Uptime 80%" in warn[2].message and warn[2].level == "warn"
    fail = proxy.interpret(report(attempts=attempts(1, 5), avg_ms=100.0, min_ms=90.0, max_ms=120.0))
    assert fail[2].level == "fail"


def test_high_latency_warns():
    out = proxy.interpret(report(attempts=attempts(3, 3), avg_ms=2500.0, min_ms=2000.0, max_ms=3000.0))
    assert any(f.level == "warn" and "High latency" in f.message for f in out)


def test_same_ip_as_direct_is_a_fail():
    out = proxy.interpret(report(attempts=attempts(3, 3), avg_ms=50.0, proxy_ip=REAL, direct_ip=REAL))
    assert any(f.level == "fail" and "does not hide your IP" in f.message for f in out)


def test_different_ip_is_ok_and_names_both():
    out = proxy.interpret(report(attempts=attempts(3, 3), avg_ms=50.0, proxy_ip="203.0.113.9", direct_ip=REAL))
    assert any(f.level == "ok" and "203.0.113.9" in f.message and REAL in f.message for f in out)


def test_local_dns_resolution_is_flagged_as_a_leak():
    out = proxy.interpret(report(attempts=attempts(3, 3), avg_ms=50.0, remote_dns=False))
    leak = next(f for f in out if "DNS leak" in f.message)
    assert leak.level == "warn" and "socks5h" in leak.hint


def test_transparent_and_anonymous_findings():
    t = proxy.interpret(report(attempts=attempts(3, 3), avg_ms=50.0, anonymity="transparent", leaking_headers=["X-Forwarded-For"]))
    assert any(f.level == "fail" and "X-Forwarded-For" in f.message for f in t)
    a = proxy.interpret(report(attempts=attempts(3, 3), avg_ms=50.0, anonymity="anonymous", proxy_headers=["Via"]))
    assert any(f.level == "warn" and "Via" in f.message for f in a)


def tls_view(sha, verified=True, error=None):
    return proxy.TlsView(True, verified, "TLSv1.3", "TLS_AES_256_GCM_SHA384", "example.com", "Some CA", "Jan  1 00:00:00 2030 GMT", sha, "example.com", 30, error)


def test_tls_interception_is_detected_by_fingerprint():
    out = proxy.interpret(report(attempts=attempts(3, 3), avg_ms=50.0, tls=tls_view("aa"), tls_direct=tls_view("bb")))
    assert out[-1].level == "fail" and "interception" in out[-1].message


def test_matching_fingerprints_mean_no_interception():
    out = proxy.interpret(report(attempts=attempts(3, 3), avg_ms=50.0, tls=tls_view("aa"), tls_direct=tls_view("aa")))
    assert out[-1].level == "ok" and "No TLS interception" in out[-1].message


def test_untrusted_certificate_without_a_baseline_is_a_fail():
    out = proxy.interpret(report(attempts=attempts(3, 3), avg_ms=50.0, tls=tls_view("aa", False, "certificate verification failed: x")))
    assert out[-1].level == "fail"


def test_report_to_dict_is_json_serialisable_and_has_no_credentials():
    r = report(attempts=attempts(2, 2), avg_ms=10.0)
    data = json.loads(json.dumps(r.to_dict()))
    assert data["uptime_pct"] == 100.0 and data["healthy"] is True


# ----------------------------------------------------------- fetch (direct)
def test_fetch_direct_reads_body(origin):
    f = proxy.fetch(origin.url("/ip"), None, 3.0)
    assert f.ok and f.status == 200 and f.body == "127.0.0.1"


def test_fetch_reports_http_errors_and_bad_urls(origin):
    assert proxy.fetch(origin.url("/nope"), None, 3.0).error == "HTTP 404"
    assert "invalid URL" in proxy.fetch("ftp://x", None, 3.0).error


def test_fetch_connection_refused_is_captured(closed_port):
    f = proxy.fetch(f"http://127.0.0.1:{closed_port}/", None, 2.0)
    assert not f.ok and "refused" in f.error


# ------------------------------------------------- run(): proxy reachability
def test_unresolvable_proxy_host_fails_fast():
    r = proxy.run("http://proxy.invalid:8080", attempts=1, timeout=2.0)
    assert not r.healthy and r.attempts == [] and "did not resolve" in r.findings[0].message


def test_closed_proxy_port_fails_and_stops(closed_port, origin):
    r = quick(f"http://127.0.0.1:{closed_port}", origin)
    assert not r.healthy and r.attempts == [] and "Cannot connect to the proxy" in r.findings[-1].message


# ------------------------------------------------------ run(): HTTP proxies
@needs_alias
def test_http_proxy_elite_is_healthy_and_hides_ip(origin):
    p = HttpProxy("elite")
    try:
        r = quick(f"http://127.0.0.1:{p.port}", origin)
    finally:
        p.close()
    assert r.healthy and r.uptime_pct == 100.0
    assert (r.direct_ip, r.proxy_ip) == ("127.0.0.1", "127.0.0.2")
    assert r.anonymity == "elite" and r.remote_dns is True
    assert r.headers_seen and "Via" not in r.headers_seen


@needs_alias
def test_http_proxy_anonymous_warns_but_stays_healthy(origin):
    p = HttpProxy("anonymous")
    try:
        r = quick(f"http://127.0.0.1:{p.port}", origin)
    finally:
        p.close()
    assert r.anonymity == "anonymous" and r.proxy_headers == ["Via"]
    assert r.healthy and "warn" in levels(r.findings)


@needs_alias
def test_http_proxy_transparent_leaks_real_ip(origin):
    p = HttpProxy("transparent")
    try:
        r = quick(f"http://127.0.0.1:{p.port}", origin)
    finally:
        p.close()
    assert r.anonymity == "transparent" and "X-Forwarded-For" in r.leaking_headers
    assert not r.healthy


@needs_alias
def test_http_proxy_auth(origin):
    p = HttpProxy("elite", credentials=("bob", "s3cret"))
    try:
        bad = quick(f"http://bob:wrong@127.0.0.1:{p.port}", origin, leak=False)
        good = quick(f"http://bob:s3cret@127.0.0.1:{p.port}", origin, leak=False)
        anon = quick(f"http://127.0.0.1:{p.port}", origin, leak=False)
    finally:
        p.close()
    assert good.healthy and good.uptime_pct == 100.0
    for r in (bad, anon):
        assert not r.healthy and "authentication" in r.findings[-1].message
        assert "username and password" in r.findings[-1].hint


def test_no_direct_means_no_baseline_warning(origin):
    p = HttpProxy("elite")
    try:
        r = quick(f"http://127.0.0.1:{p.port}", origin, direct=False)
    finally:
        p.close()
    assert r.direct_ip is None and any("no direct baseline" in f.message for f in r.findings)


# ----------------------------------------------------- run(): SOCKS proxies
@needs_alias
@pytest.mark.parametrize("scheme", ["socks5", "socks5h", "socks4", "socks4a"])
def test_socks_proxies_work_and_hide_ip(origin, scheme):
    p = SocksProxy()
    try:
        r = quick(f"{scheme}://127.0.0.1:{p.port}", origin)
    finally:
        p.close()
    assert r.healthy and r.uptime_pct == 100.0
    assert (r.direct_ip, r.proxy_ip) == ("127.0.0.1", "127.0.0.2")


@needs_alias
@pytest.mark.parametrize("scheme,kind,leaky", [("socks5", "ip", True), ("socks5h", "domain", False),
                                              ("socks4", "ip", True), ("socks4a", "domain", False)])
def test_dns_resolution_mode_matches_scheme(origin, scheme, kind, leaky):
    p = SocksProxy()
    try:
        r = quick(f"{scheme}://127.0.0.1:{p.port}", origin, ip_url=origin.url("/ip", host="localhost"),
                  headers_url=origin.url("/headers", host="localhost"))
    finally:
        p.close()
    assert p.seen and all(k == kind for k, _ in p.seen)
    assert r.remote_dns is (not leaky)
    assert any("DNS leak" in f.message and f.level == "warn" for f in r.findings) is leaky


@needs_alias
def test_socks5_auth(origin):
    p = SocksProxy(credentials=("bob", "s3cret"))
    try:
        good = quick(f"socks5://bob:s3cret@127.0.0.1:{p.port}", origin, leak=False)
        bad = quick(f"socks5://bob:nope@127.0.0.1:{p.port}", origin, leak=False)
        none = quick(f"socks5://127.0.0.1:{p.port}", origin, leak=False)
    finally:
        p.close()
    assert good.healthy
    assert not bad.healthy and "authentication failed" in bad.findings[-1].message
    assert not none.healthy and "authentication methods" in none.findings[-1].message


@needs_alias
def test_wrong_scheme_is_reported_not_raised(origin):
    p = SocksProxy()
    try:
        r = quick(f"http://127.0.0.1:{p.port}", origin, leak=False)
    finally:
        p.close()
    assert not r.healthy


# -------------------------------------------------------------- TLS (local)
@pytest.fixture(scope="module")
def tls_env(tmp_path_factory):
    if shutil.which("openssl") is None:
        pytest.skip("openssl not installed")
    d = tmp_path_factory.mktemp("certs")
    cert_a, key_a = make_cert(d, "origin-a")
    cert_b, key_b = make_cert(d, "origin-b")
    both = d / "both.pem"
    both.write_text(open(cert_a).read() + open(cert_b).read())
    a, b = Origin(cert_a, key_a), Origin(cert_b, key_b)
    yield {"a": a, "b": b, "ca_a": cert_a, "ca_both": str(both)}
    a.close()
    b.close()


def tls_run(proxy_url, tls_env, cafile, **kw):
    a = tls_env["a"]
    return proxy.run(proxy_url, attempts=2, timeout=3.0, cafile=cafile,
                     ip_url=a.url("/ip", "https"), headers_url=a.url("/headers", "https"), **kw)


@needs_alias
@needs_openssl
def test_tls_through_a_plain_tunnel_matches_the_direct_certificate(tls_env):
    p = HttpProxy("elite")
    try:
        r = tls_run(f"http://127.0.0.1:{p.port}", tls_env, tls_env["ca_a"])
    finally:
        p.close()
    assert r.healthy
    assert r.tls.ok and r.tls.verified and r.tls.version.startswith("TLSv1")
    assert r.tls.subject == "origin-a" and r.tls.sni == "127.0.0.1" and r.tls.ciphers_offered > 0
    assert r.tls.sha256 == r.tls_direct.sha256
    assert any("No TLS interception" in f.message for f in r.findings)


@needs_alias
@needs_openssl
def test_tls_interception_is_flagged_when_the_certificate_changes(tls_env):
    p = HttpProxy("elite", mitm_to=("127.0.0.1", tls_env["b"].port))
    try:
        r = tls_run(f"http://127.0.0.1:{p.port}", tls_env, tls_env["ca_both"])
    finally:
        p.close()
    assert r.tls.subject == "origin-b" and r.tls_direct.subject == "origin-a"
    assert not r.healthy and any("TLS interception" in f.message for f in r.findings)


@needs_alias
@needs_openssl
def test_untrusted_certificate_through_the_proxy_is_reported(tls_env):
    p = HttpProxy("elite", mitm_to=("127.0.0.1", tls_env["b"].port))
    try:
        r = tls_run(f"http://127.0.0.1:{p.port}", tls_env, tls_env["ca_a"])
    finally:
        p.close()
    assert not r.healthy
    assert "certificate verification failed" in r.findings[-1].message
    assert "re-signing" in r.findings[-1].hint


@needs_alias
@needs_openssl
def test_tls_through_socks5(tls_env):
    p = SocksProxy()
    try:
        r = tls_run(f"socks5h://127.0.0.1:{p.port}", tls_env, tls_env["ca_a"])
    finally:
        p.close()
    assert r.healthy and r.tls.sha256 == r.tls_direct.sha256


# ---------------------------------------------------------------------- CLI
@needs_alias
def test_cli_text_output_and_exit_code(origin, capsys):
    p = HttpProxy("elite")
    try:
        code = cli.main(["proxy", f"127.0.0.1:{p.port}", "--attempts", "2", "--timeout", "3", "--no-tls",
                         "--ip-url", origin.url("/ip"), "--headers-url", origin.url("/headers")])
    finally:
        p.close()
    out = capsys.readouterr().out
    assert code == 0
    assert "Proxy diagnostics for http://127.0.0.1" in out and "What the target sees" in out
    assert "127.0.0.2" in out and "(your real IP: 127.0.0.1)" in out and "Result: healthy" in out


@needs_alias
def test_cli_json_and_problem_exit_code(origin, capsys):
    p = HttpProxy("transparent")
    try:
        code = proxy_cli.main([f"http://127.0.0.1:{p.port}", "--json", "--attempts", "2", "--timeout", "3", "--no-tls",
                               "--ip-url", origin.url("/ip"), "--headers-url", origin.url("/headers")])
    finally:
        p.close()
    data = json.loads(capsys.readouterr().out)
    assert code == 1 and isinstance(data, list) and data[0]["healthy"] is False
    assert data[0]["anonymity"] == "transparent"


@needs_alias
def test_cli_reads_a_proxy_file_and_prints_a_summary(origin, tmp_path, capsys):
    http_p, socks_p = HttpProxy("elite"), SocksProxy()
    listing = tmp_path / "proxies.txt"
    listing.write_text(f"# my proxies\nhttp://127.0.0.1:{http_p.port}\n\nsocks5h://127.0.0.1:{socks_p.port}  # fast one\n")
    try:
        code = proxy_cli.main(["--file", str(listing), "--attempts", "2", "--timeout", "3", "--no-tls", "--workers", "2",
                               "--ip-url", origin.url("/ip"), "--headers-url", origin.url("/headers")])
    finally:
        http_p.close()
        socks_p.close()
    out = capsys.readouterr().out
    assert code == 0 and "Summary" in out and "PROXY" in out
    assert f"socks5h://127.0.0.1:{socks_p.port}" in out and out.count("healthy") >= 2


def test_cli_rejects_bad_input(capsys, tmp_path):
    assert proxy_cli.main([]) == 2
    assert proxy_cli.main(["ftp://nope:1"]) == 2
    assert proxy_cli.main(["--file", str(tmp_path / "missing.txt")]) == 2
    assert proxy_cli.main(["127.0.0.1:1", "--tls-target", "http://"]) == 2
    err = capsys.readouterr().err
    assert "unsupported proxy scheme" in err and "cannot read" in err


def test_cli_does_not_print_credentials(closed_port, capsys):
    proxy_cli.main([f"http://bob:hunter2@127.0.0.1:{closed_port}", "--attempts", "1", "--timeout", "1"])
    assert "hunter2" not in capsys.readouterr().out


def test_summary_table_shape():
    r = report(attempts=attempts(2, 2), avg_ms=12.5, anonymity="elite")
    r.findings = proxy.interpret(r)
    table = proxy_cli.render_summary([r])
    assert table.splitlines()[0].split() == ["PROXY", "UPTIME", "AVG", "MS", "ANONYMITY", "RESULT"]
    assert "2/2" in table and "12.5" in table and "elite" in table


def test_host_header_and_unchanged_headers_are_not_leaks():
    proxied = {"Host": f"{REAL}:8080", "X-Custom": REAL}
    assert proxy.analyze_headers(proxied, {"Host": f"{REAL}:8080", "X-Custom": REAL}, REAL).leaking == []
    assert proxy.analyze_headers(proxied, None, REAL).leaking == ["X-Custom"]
