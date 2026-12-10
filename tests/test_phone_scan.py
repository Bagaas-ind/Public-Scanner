import pytest

from public_scanner.scanners.phone_scan import (
    check_phone_breaches,
    mask_phone,
    normalize_phone,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("0812-3456-7890", "+6281234567890"),
        ("6281234567890", "+6281234567890"),
        ("+62 812 3456 7890", "+6281234567890"),
    ],
)
def test_normalizes_indonesian_phone(raw, expected):
    assert normalize_phone(raw) == expected


def test_rejects_invalid_phone():
    with pytest.raises(ValueError):
        normalize_phone("abc")


def test_masks_phone():
    assert "*" in mask_phone("081234567890")
    assert "081234567890" not in mask_phone("081234567890")


def test_phone_check_uses_breach_source_not_search_engines(monkeypatch):
    from public_scanner.scanners import phone_scan

    def fake_lookup(account, api_key=None):
        assert account == "+6281234567890"
        return {"status": "no_public_results", "source": "Have I Been Pwned", "breaches": []}

    monkeypatch.setattr(phone_scan, "lookup_breaches", fake_lookup)
    result = check_phone_breaches("081234567890")
    assert result["lookup_type"] == "phone_number"
    assert result["source"] == "Have I Been Pwned"
    assert "Google" not in str(result)
    assert "phone" in result
