import pytest

from public_scanner.scanners.phone_scan import normalize_phone


def test_indonesia_country_code_is_case_insensitive():
    assert normalize_phone("081234567890", default_country="id") == "+6281234567890"


def test_international_country_code_is_case_insensitive():
    assert normalize_phone("+44 20 7183 8750", default_country="gb") == "+442071838750"


@pytest.mark.parametrize("country", ["", "I", "USA", "1", None, 42])
def test_invalid_default_country_code_is_rejected(country):
    with pytest.raises(ValueError, match="Kode negara"):
        normalize_phone("+442071838750", default_country=country)
