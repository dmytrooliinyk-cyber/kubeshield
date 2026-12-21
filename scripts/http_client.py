from urllib.parse import urlsplit
from urllib.request import (
    Request,
    build_opener,
    ProxyHandler,
    HTTPRedirectHandler
)


class NoRedirectHandler(HTTPRedirectHandler):

    def redirect_request(
        self, req, fp, code, msg, headers, newurl
    ):
        return None


def validate_url(url):
    parsed = urlsplit(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS are allowed")

    if not parsed.hostname:
        raise ValueError("URL must contain a hostname")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials in URLs are not allowed")

    return url


def open_http(request, timeout):

    if timeout <= 0:
        raise ValueError("Timeout must be positive")

    url = request.full_url if isinstance(request, Request) else request

    validate_url(url)

    opener = build_opener(
        ProxyHandler({}),
        NoRedirectHandler()
    )

    return opener.open(request, timeout=timeout)
