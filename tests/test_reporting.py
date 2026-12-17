from pathlib import Path

from public_scanner.reporting import write_reports


def test_write_reports_keeps_multiple_scans_for_same_target(tmp_path: Path):
    result = {
        "target": "example.com",
        "mode": "passive",
        "completed_at": "2026-12-17T10:00:00+00:00",
        "started_at": "2026-12-17T09:59:00+00:00",
        "modules": ["dns"],
        "findings": [],
        "data": {},
        "errors": [],
    }

    first = write_reports(result, tmp_path)
    second = write_reports(result, tmp_path)

    assert first[0].exists() and first[1].exists()
    assert second[0].exists() and second[1].exists()
    assert first[0] != second[0]
    assert first[1] != second[1]
