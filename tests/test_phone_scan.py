import pytest

from public_scanner.scanners.phone_scan import (
    build_phone_report,
    mask_phone,
    normalize_phone,
    public_search_urls,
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


def test_search_urls_are_exact_match_queries():
    urls = public_search_urls("081234567890")
    assert "google.com/search" in urls["google"]
    assert "%2B6281234567890" in urls["google"]
    assert "bing.com/search" in urls["bing"]


def test_phone_report_masks_number_and_records_user_observed_sites():
    report = build_phone_report("081234567890", True, ["Example forum"])
    assert report["public_mentions_found"] is True
    assert report["platforms_or_sites_observed"] == ["Example forum"]
    assert "081234567890" not in str(report)
    assert report["automated"] is False
