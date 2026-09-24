from netdiag.checks import DnsResult, HttpResult, LatencyResult, PortResult, TlsResult
from netdiag.diagnose import interpret, run
from netdiag.cli import main, parse_ports

GOOD_DNS = DnsResult(True, ["93.184.216.34"], 12.0)


def levels(findings):
    return [f.level for f in findings]


def test_dns_failure_stops_further_findings():
    out = interpret(DnsResult(False, error="Name or service not known"), [], None, None, None)
    assert levels(out) == ["fail"] and "DNS" in out[0].message


def test_all_ports_refused_points_to_service():
    out = interpret(GOOD_DNS, [PortResult(443, False, 1, "connection refused (host is up, nothing listening)")], None, None, None)
    assert out[-1].level == "fail" and "not running" in out[-1].hint


def test_all_ports_timeout_points_to_firewall():
    out = interpret(GOOD_DNS, [PortResult(443, False, 3000, "timed out (filtered)")], None, None, None)
    assert "firewall" in out[-1].hint.lower()


def test_open_port_ok():
    out = interpret(GOOD_DNS, [PortResult(443, True, 20)], LatencyResult(4, 4, 18, 20, 25), None, None)
    assert "fail" not in levels(out)


def test_high_latency_warns():
    out = interpret(GOOD_DNS, [PortResult(443, True, 20)], LatencyResult(4, 4, 400, 450, 500), None, None)
    assert any("High latency" in f.message for f in out)


def test_intermittent_failures_warn():
    out = interpret(GOOD_DNS, [PortResult(443, True, 20)], LatencyResult(4, 2, 10, 12, 14), None, None)
    assert any("instability" in f.message for f in out)


def test_http_500_fails_and_404_warns():
    p = [PortResult(443, True, 20)]
    assert interpret(GOOD_DNS, p, None, HttpResult(False, 500), None)[-1].level == "fail"
    assert interpret(GOOD_DNS, p, None, HttpResult(False, 404), None)[-1].level == "warn"


def test_redirect_is_mentioned():
    p = [PortResult(443, True, 20)]
    out = interpret(GOOD_DNS, p, None, HttpResult(True, 200, 30, "https://x/new", 2), None)
    assert "2 redirect" in out[-1].message


def test_certificate_states():
    p = [PortResult(443, True, 20)]
    assert interpret(GOOD_DNS, p, None, None, TlsResult(True, -3))[-1].level == "fail"
    assert interpret(GOOD_DNS, p, None, None, TlsResult(True, 5))[-1].level == "warn"
    assert interpret(GOOD_DNS, p, None, None, TlsResult(True, 90))[-1].level == "ok"
    assert interpret(GOOD_DNS, p, None, None, TlsResult(False, error="bad"))[-1].level == "fail"


def test_end_to_end_against_local_server(server):
    report = run(f"http://127.0.0.1:{server}/", do_tls=False)
    assert report.healthy and report.http.status == 200


def test_cli_exit_codes(server, capsys):
    assert main([f"http://127.0.0.1:{server}/", "--no-tls"]) == 0
    assert main(["ftp://x"]) == 2
    assert "healthy" in capsys.readouterr().out


def test_parse_ports():
    assert parse_ports("80, 443,8080") == [80, 443, 8080]


from .test_checks import server  # noqa: E402,F401  (reuse the local test server fixture)
