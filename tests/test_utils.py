import pytest

from public_scanner.utils import normalize_domain


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("example.com", "example.com"),
        ("https://Example.COM/path", "example.com"),
        ("sub.example.co.id", "sub.example.co.id"),
        ("  Example.COM.  ", "example.com"),
        ("https://bücher.de", "xn--bcher-kva.de"),
        ("https://example.com:443/path?x=1", "example.com"),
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
        "ftp://example.com",
        "https://example.com:0",
        "https://example.com:65536",
    ],
)
def test_reject_invalid_domain(value):
    with pytest.raises(ValueError):
        normalize_domain(value)
