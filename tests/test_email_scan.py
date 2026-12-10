import pytest

from public_scanner.scanners.email_scan import (
    build_email_report,
    hibp_lookup_url,
    mask_email,
    normalize_email,
)


def test_normalizes_email():
    assert normalize_email(" Person@Example.COM ") == "person@example.com"


def test_rejects_invalid_email():
    with pytest.raises(ValueError, match="Invalid email"):
        normalize_email("not-an-email")


def test_masks_email():
    assert mask_email("bagas@example.com") == "b****@example.com"


def test_builds_encoded_hibp_browser_url():
    assert hibp_lookup_url("person+tag@example.com") == (
        "https://haveibeenpwned.com/account/person%2Btag%40example.com"
    )


def test_report_does_not_store_full_email():
    report = build_email_report("person@example.com", True, "Example breach")
    assert report["email"] == "p****@example.com"
    assert report["breached"] is True
    assert report["automated"] is False
    assert "person@example.com" not in str(report)


def test_unknown_email_result_is_not_reported_as_clean():
    report = build_email_report("person@example.com", None)
    assert report["status"] == "inconclusive"
    assert report["checked"] is False
    assert report["breached"] is None
