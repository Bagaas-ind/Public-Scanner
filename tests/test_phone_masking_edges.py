from public_scanner.utils import mask_phone_number, validate_phone_number


def test_phone_validation_and_masking_keep_only_safe_display_suffix():
    normalized = validate_phone_number("0812-3456-7890")
    masked = mask_phone_number(normalized)

    assert normalized
    assert masked.endswith("7890")
    assert "3456" not in masked
    assert "0812" not in masked


def test_phone_masking_does_not_return_original_input():
    value = "+6281234567890"
    assert mask_phone_number(value) != value
