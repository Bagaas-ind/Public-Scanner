from public_scanner.scanners import passive


def test_discovery_combines_providers_and_keeps_partial_results(monkeypatch):
    def crt(domain, timeout, retries):
        return {"www.example.com", "api.example.com"}

    def certspotter(domain, timeout, retries):
        raise TimeoutError("provider timed out")

    monkeypatch.setattr(passive, "_crtsh_hosts", crt)
    monkeypatch.setattr(passive, "_certspotter_hosts", certspotter)

    result = passive.discover_subdomains("example.com")

    assert result["hosts"] == ["api.example.com", "www.example.com"]
    assert result["providers"] == {"crt_sh": "completed", "certspotter": "failed"}
    assert result["complete"] is False
    assert "certspotter" in result["errors"][0]


def test_discovery_deduplicates_provider_results(monkeypatch):
    monkeypatch.setattr(
        passive, "_crtsh_hosts", lambda domain, timeout, retries: {"www.example.com"}
    )
    monkeypatch.setattr(
        passive, "_certspotter_hosts", lambda domain, timeout, retries: {"www.example.com"}
    )

    result = passive.discover_subdomains("example.com")

    assert result["hosts"] == ["www.example.com"]
    assert result["complete"] is True
