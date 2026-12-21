import math

import httpx
import pytest

from public_scanner.scanners import http_scan


def test_inspect_http_does_not_follow_redirects(monkeypatch):
    calls = {}

    class Response:
        url = "https://example.com"
        status_code = 302
        http_version = "HTTP/1.1"
        headers = {"location": "https://other.example.net"}
        history = []

    def fake_get(url, **kwargs):
        calls.update(kwargs)
        return Response()

    monkeypatch.setattr(httpx, "get", fake_get)
    result = http_scan.inspect_http("example.com")

    assert calls["follow_redirects"] is False
    assert result["status_code"] == 302
    assert result["redirect_count"] == 0


@pytest.mark.parametrize("timeout", [0, -1, math.inf, math.nan])
def test_inspect_http_rejects_non_positive_or_non_finite_timeout(timeout):
    with pytest.raises(ValueError, match="finite number"):
        http_scan.inspect_http("example.com", timeout=timeout)


def test_inspect_http_returns_structured_error_on_transport_failure(monkeypatch):
    def fail_request(url, **kwargs):
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr(httpx, "get", fail_request)
    result = http_scan.inspect_http("example.com")

    assert result["url"] == "https://example.com"
    assert "ConnectError" in result["error"]
    assert result["headers"] == {}
    assert result["findings"] == []
    assert result["redirects"] == []
