from types import SimpleNamespace
from scripts import network_isolation_test as tester


def test_allow_connection():
    assert tester.evaluate_result("ALLOW", "ALLOW") is True


def test_deny_connection():
    assert tester.evaluate_result("DENY", "DENY") is True


def test_unexpected_connection():
    assert tester.evaluate_result("DENY", "ALLOW") is False


def test_connection_error():
    assert tester.evaluate_result("DENY", "ERROR") is False


def test_tcp_check(monkeypatch):
    def mock_execute_pod(pod, code):
        return SimpleNamespace(
            returncode=0,
            stdout="ALLOW\n"
        )

    monkeypatch.setattr(tester, "execute_pod", mock_execute_pod)

    result = tester.check_tcp(
        "trusted-client", "postgres", 5432, "ALLOW"
    )

    assert result["passed"] is True


def test_dns_check(monkeypatch):
    def mock_execute_pod(pod, code):
        return SimpleNamespace(
            returncode=0,
            stdout="DNS_OK\n"
        )

    monkeypatch.setattr(tester, "execute_pod", mock_execute_pod)

    result = tester.check_dns("trusted-client", "postgres")

    assert result["passed"] is True