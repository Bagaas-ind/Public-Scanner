from public_scanner.reporting import _prepare_report


def test_report_duration_compares_equivalent_timezone_instants() -> None:
    report = _prepare_report({
        "started_at": "2026-12-29T12:00:00+07:00",
        "completed_at": "2026-12-29T05:00:45Z",
        "findings": [],
    })
    assert report["duration_seconds"] == 45.0


def test_report_duration_never_becomes_negative() -> None:
    report = _prepare_report({
        "started_at": "2026-12-29T05:01:00Z",
        "completed_at": "2026-12-29T05:00:00Z",
    })
    assert report["duration_seconds"] == 0.0


def test_invalid_report_timestamps_leave_duration_unset() -> None:
    report = _prepare_report({"started_at": "not-a-date", "completed_at": "2026-12-29T05:00:00Z"})
    assert report["duration_seconds"] is None
