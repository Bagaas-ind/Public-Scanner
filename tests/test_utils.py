import pytest

from public_scanner.utils import normalize_domain


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("example.com", "example.com"),
        ("https://Example.COM/path", "example.com"),
        ("sub.example.co.id", "sub.example.co.id"),
    ],
)
def test_normalize_domain(value, expected):
    assert normalize_domain(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "localhost",
        "bad..example.com",
        "-bad.example.com",
        "https://",
        "https://user:password@example.com",
        "https://example.com:invalid",
        "https://example.com:99999",
    ],
)
def test_reject_invalid_domain(value):
    with pytest.raises(ValueError):
        normalize_domain(value)
