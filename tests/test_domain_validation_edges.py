import pytest

from public_scanner.utils import normalize_domain


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("HTTP://EXAMPLE.COM/a/b?x=1#top", "example.com"),
        ("https://example.com./", "example.com"),
        ("BÜCHER.DE", "xn--bcher-kva.de"),
        ("example.com:8443", "example.com"),
    ],
)
def test_normalize_domain_extracts_and_canonicalizes_host(value, expected):
    assert normalize_domain(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "https://user@example.com",
        "https://example.com:99999",
        "https://-bad.example",
        "https://bad-.example",
        "https://bad..example",
        "https://example.com\\@evil.test",
    ],
)
def test_normalize_domain_rejects_unsafe_or_malformed_targets(value):
    with pytest.raises(ValueError):
        normalize_domain(value)
