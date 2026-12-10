import pytest

from public_scanner.scanners.email_scan import (
    check_email_breaches,
    hibp_lookup_url,
    mask_email,
    normalize_email,
)


def test_normalizes_email():
    assert normalize_email(" Person@Example.COM ") == "person@example.com"


def test_rejects_invalid_email():
    with pytest.raises(ValueError, match="Invalid email"):
        normalize_email("not-an-email")


def test_masks_email():
    assert mask_email("bagas@example.com") == "b****@example.com"


def test_builds_encoded_hibp_browser_url():
    assert hibp_lookup_url("person+tag@example.com") == (
        "https://haveibeenpwned.com/account/person%2Btag%40example.com"
    )


def test_email_check_uses_structured_breach_source(monkeypatch):
    from public_scanner.scanners import email_scan

    def fake_lookup(account, api_key=None):
        assert account == "person@example.com"
        return {
            "status": "breaches_found",
            "source": "Have I Been Pwned",
            "breaches": [{"platform": "Example", "exposed_data": ["Email"]}],
        }

    monkeypatch.setattr(email_scan, "lookup_breaches", fake_lookup)
    result = check_email_breaches("Person@Example.com")
    assert result["email"] == "p****@example.com"
    assert result["status"] == "breaches_found"
    assert result["breaches"][0]["platform"] == "Example"
    assert "person@example.com" not in str(result)
