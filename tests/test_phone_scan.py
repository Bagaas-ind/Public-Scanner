import pytest

from public_scanner.scanners.phone_scan import (
    check_phone_breaches,
    mask_phone,
    normalize_phone,
)


@pytest.mark.parametrize(("raw", "expected"), [
    ("0812-3456-7890", "+6281234567890"),
    ("6281234567890", "+6281234567890"),
    ("+62 812 3456 7890", "+6281234567890"),
])
def test_normalizes_indonesian_phone(raw, expected):
    assert normalize_phone(raw) == expected


def test_rejects_invalid_phone():
    with pytest.raises(ValueError):
        normalize_phone("abc")


def test_masks_phone():
    assert "*" in mask_phone("081234567890")
    assert "081234567890" not in mask_phone("081234567890")


def test_phone_lookup_is_honestly_unsupported_and_does_not_send_number():
    result = check_phone_breaches("081234567890")
    assert result["lookup_type"] == "phone_number"
    assert result["status"] == "unsupported"
    assert result["phone"] == mask_phone("081234567890")
    assert "081234567890" not in str(result)


def test_international_number_requires_explicit_plus_prefix():
    assert normalize_phone("+44 20 7183 8750", default_country="GB") == "+442071838750"
    with pytest.raises(ValueError, match="awalan \+"):
        normalize_phone("442071838750", default_country="GB")


def test_indonesian_number_rejects_country_code_followed_by_zero():
    with pytest.raises(ValueError, match="tidak boleh diawali"):
        normalize_phone("+62081234567890")
