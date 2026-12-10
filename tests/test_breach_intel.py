from public_scanner.scanners.breach_intel import lookup_breaches


def test_missing_api_key_is_not_reported_as_clean(monkeypatch):
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    result = lookup_breaches("person@example.com")
    assert result["status"] == "source_unavailable"
    assert result["breaches"] == []


def test_hibp_404_is_no_public_results_not_proof_of_clean(monkeypatch):
    import httpx

    class Response:
        status_code = 404

    monkeypatch.setattr(httpx, "get", lambda *args, **kwargs: Response())
    result = lookup_breaches("person@example.com", "a" * 32)
    assert result["status"] == "no_public_results"
    assert "not proof" in result["message"]
