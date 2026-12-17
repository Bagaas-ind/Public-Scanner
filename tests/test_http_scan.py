from public_scanner.scanners import http_scan


def test_inspect_http_does_not_follow_redirects(monkeypatch):
    import httpx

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
