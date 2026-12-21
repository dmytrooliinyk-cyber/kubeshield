import pytest

from scripts.http_client import (
    validate_url,
    open_http,
    NoRedirectHandler
)


def test_http_allowed():
    assert validate_url("http://localhost:18080/health")


def test_https_allowed():
    assert validate_url("https://example.com")


def test_file_protocol_blocked():
    with pytest.raises(ValueError):
        validate_url("file:///etc/passwd")


def test_ftp_protocol_blocked():
    with pytest.raises(ValueError):
        validate_url("ftp://example.com")


def test_missing_hostname():
    with pytest.raises(ValueError):
        validate_url("http://")


def test_url_credentials_blocked():
    with pytest.raises(ValueError):
        validate_url("https://user:password@example.com")


def test_invalid_timeout():
    with pytest.raises(ValueError):
        open_http("http://localhost", timeout=0)


def test_redirect_blocked():
    handler = NoRedirectHandler()

    assert handler.redirect_request(
        None, None, 302, "", {}, "ftp://example.com"
    ) is None
