import pytest
from public_scanner.scanners.email_scan import check_email_breaches, mask_email, normalize_email


def test_normalizes_email():
    assert normalize_email(" Person@Example.COM ") == "person@example.com"


def test_rejects_invalid_email():
    with pytest.raises(ValueError, match="Invalid email"):
        normalize_email("not-an-email")


def test_masks_email():
    assert mask_email("bagas@example.com") == "b****@example.com"


def test_email_check_uses_free_structured_breach_source(monkeypatch):
    from public_scanner.scanners import email_scan

    def fake_lookup(account):
        assert account == "person@example.com"
        return {
            "status": "breaches_found",
            "source": "XposedOrNot (free community API)",
            "breaches": [{"platform": "Example", "exposed_data": ["Email"]}],
        }

    monkeypatch.setattr(email_scan, "lookup_breaches", fake_lookup)
    result = check_email_breaches("Person@Example.com")
    assert result["email"] == "p****@example.com"
    assert result["status"] == "breaches_found"
    assert result["breaches"][0]["platform"] == "Example"
    assert "person@example.com" not in str(result)


def test_normalizes_internationalized_domain_to_ascii():
    assert normalize_email("User@bücher.de") == "user@xn--bcher-kva.de"


def test_rejects_email_with_multiple_at_signs_and_overlong_local_part():
    with pytest.raises(ValueError):
        normalize_email("person@@example.com")
    with pytest.raises(ValueError):
        normalize_email(("a" * 65) + "@example.com")


def test_email_mask_caps_hidden_characters():
    masked = mask_email(("a" * 40) + "@example.com")
    assert masked.startswith("a********@")
    assert len(masked.split("@", 1)[0]) == 9
