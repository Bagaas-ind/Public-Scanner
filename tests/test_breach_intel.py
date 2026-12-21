from public_scanner.scanners.breach_intel import lookup_breaches


def test_xon_analytics_maps_breach_details(monkeypatch):
    import httpx
    class Response:
        status_code = 200
        @staticmethod
        def json():
            return {"BreachesSummary": {"site": "Example"}, "ExposedBreaches": {"breaches_details": [{
                "breach": "Example", "domain": "example.com", "xposed_date": "2024",
                "xposed_data": "Email addresses;Passwords", "verified": "Yes",
            }]}}
    monkeypatch.setattr(httpx, "get", lambda *args, **kwargs: Response())
    result = lookup_breaches("person@example.com")
    assert result["status"] == "breaches_found"
    assert result["breaches"][0]["platform"] == "Example"
    assert result["breaches"][0]["exposed_data"] == ["Email addresses", "Passwords"]


def test_xon_empty_result_is_not_proof_of_clean(monkeypatch):
    import httpx
    class Response:
        status_code = 200
        @staticmethod
        def json():
            return {"BreachesSummary": {"site": ""}, "ExposedBreaches": None}
    monkeypatch.setattr(httpx, "get", lambda *args, **kwargs: Response())
    result = lookup_breaches("person@example.com")
    assert result["status"] == "no_public_results"
    assert "not proof" in result["message"]


def test_xon_rate_limit_is_reported(monkeypatch):
    import httpx
    class Response:
        status_code = 429
    monkeypatch.setattr(httpx, "get", lambda *args, **kwargs: Response())
    assert lookup_breaches("person@example.com")["status"] == "rate_limited"


def test_xon_invalid_json_returns_structured_source_error(monkeypatch):
    import httpx

    class Response:
        status_code = 200

        @staticmethod
        def json():
            raise ValueError("invalid JSON")

    monkeypatch.setattr(httpx, "get", lambda *args, **kwargs: Response())

    result = lookup_breaches("person@example.com")

    assert result["status"] == "source_error"
    assert result["breaches"] == []
    assert "invalid JSON" in result["message"]


def test_xon_unexpected_payload_shape_returns_no_false_breach(monkeypatch):
    import httpx

    class Response:
        status_code = 200

        @staticmethod
        def json():
            return ["unexpected", "list"]

    monkeypatch.setattr(httpx, "get", lambda *args, **kwargs: Response())

    result = lookup_breaches("person@example.com")

    assert result["status"] == "source_error"
    assert result["breaches"] == []
    assert "unexpected response format" in result["message"]
