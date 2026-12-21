import pytest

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


@pytest.mark.parametrize("domain", ["", "   ", None])
def test_discovery_rejects_empty_or_non_text_domain(domain):
    with pytest.raises(ValueError, match="target domain"):
        passive.discover_subdomains(domain)


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan")])
def test_provider_request_rejects_invalid_timeout(timeout):
    with pytest.raises(ValueError, match="finite number"):
        passive._request_json("https://provider.example", {}, timeout, 0)


@pytest.mark.parametrize("retries", [-1, 6])
def test_provider_request_rejects_retry_count_outside_limit(retries):
    with pytest.raises(ValueError, match="between 0 and 5"):
        passive._request_json("https://provider.example", {}, 1, retries)
