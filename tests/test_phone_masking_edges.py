import pytest

from public_scanner.scanners.phone_scan import check_phone_breaches, mask_phone, normalize_phone


def test_normalization_accepts_common_indonesian_formats():
    expected = "+6281234567890"
    assert normalize_phone("0812-3456-7890") == expected
    assert normalize_phone("6281234567890") == expected
    assert normalize_phone("+62 812 3456 7890") == expected


def test_masking_never_returns_the_full_number():
    raw = "081234567890"
    masked = mask_phone(raw)
    assert masked != raw
    assert "*" in masked
    assert masked.endswith("890")


def test_phone_lookup_is_explicitly_unsupported_and_masks_input():
    raw = "081234567890"
    result = check_phone_breaches(raw)

    assert result["status"] == "unsupported"
    assert result["lookup_type"] == "phone_number"
    assert result["phone"] == mask_phone(raw)
    assert raw not in str(result)
    assert result["breaches"] == []


@pytest.mark.parametrize("raw", ["abc", "123", "+62081234567890"])
def test_invalid_phone_values_are_rejected(raw):
    with pytest.raises(ValueError):
        normalize_phone(raw)


def test_non_indonesian_country_requires_plus_prefix():
    assert normalize_phone("+44 20 7183 8750", default_country="GB") == "+442071838750"
    with pytest.raises(ValueError):
        normalize_phone("442071838750", default_country="GB")
