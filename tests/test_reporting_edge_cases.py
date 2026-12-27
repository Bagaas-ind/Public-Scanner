from datetime import UTC

import pytest

from public_scanner.reporting import _parse_timestamp, _prepare_report, _safe_target_name


def test_safe_target_name_removes_path_and_markup_characters():
    assert _safe_target_name("../../<script>example.com") == "script_example_com"


def test_safe_target_name_uses_fallback_for_empty_input():
    assert _safe_target_name("...///") == "scan"
    assert _safe_target_name(None) == "scan"


def test_parse_timestamp_treats_naive_values_as_utc():
    parsed = _parse_timestamp("2026-12-27T10:30:00")
    assert parsed.tzinfo is UTC


def test_parse_timestamp_rejects_non_text_values():
    with pytest.raises(ValueError, match="text"):
        _parse_timestamp(123)


def test_report_duration_never_becomes_negative():
    prepared = _prepare_report({
        "started_at": "2026-12-27T11:00:00+00:00",
        "completed_at": "2026-12-27T10:00:00+00:00",
        "findings": [],
    })
    assert prepared["duration_seconds"] == 0.0
