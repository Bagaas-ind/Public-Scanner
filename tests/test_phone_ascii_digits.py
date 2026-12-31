import pytest

from public_scanner.scanners.phone_scan import normalize_phone


@pytest.mark.parametrize("number", ["٠٨١٢٣٤٥٦٧٨٩", "０８１２３４５６７８９"])
def test_phone_normalization_rejects_non_ascii_digits(number: str) -> None:
    with pytest.raises(ValueError, match="tidak valid"):
        normalize_phone(number)
