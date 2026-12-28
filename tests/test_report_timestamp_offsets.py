from public_scanner.reporting import _prepare_report, _parse_timestamp


def test_timestamp_parser_preserves_explicit_timezone_offset():
    parsed = _parse_timestamp("2026-12-28T12:00:00+07:00")

    assert parsed.utcoffset().total_seconds() == 7 * 60 * 60


def test_duration_uses_elapsed_time_across_different_offsets():
    prepared = _prepare_report({
        "started_at": "2026-12-28T12:00:00+07:00",
        "completed_at": "2026-12-28T06:00:30+00:00",
        "findings": [],
    })

    assert prepared["duration_seconds"] == 30.0


def test_naive_and_utc_timestamps_are_compared_consistently():
    prepared = _prepare_report({
        "started_at": "2026-12-28T10:00:00",
        "completed_at": "2026-12-28T10:00:12+00:00",
        "findings": [],
    })

    assert prepared["duration_seconds"] == 12.0
