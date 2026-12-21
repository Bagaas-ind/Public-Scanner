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


def test_html_report_escapes_untrusted_target_and_finding_text(tmp_path: Path):
    result = {
        "target": "<script>alert(1)</script>",
        "mode": "passive",
        "completed_at": "2026-12-17T10:00:00+00:00",
        "started_at": "2026-12-17T09:59:00+00:00",
        "modules": ["dns"],
        "findings": [{
            "severity": "high",
            "title": "<img src=x onerror=alert(1)>",
            "detail": "<script>bad()</script>",
        }],
        "data": {},
        "errors": [],
    }

    json_path, html_path = write_reports(result, tmp_path)
    html = html_path.read_text(encoding="utf-8")

    assert json_path.exists()
    assert html_path.exists()
    assert "<script>alert(1)</script>" not in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;script&gt;" in html
    assert "&lt;img" in html
    assert all(character not in html_path.name for character in "<>/:")


def test_report_summary_counts_findings_case_insensitively(tmp_path: Path):
    result = {
        "target": "example.com",
        "mode": "passive",
        "completed_at": "2026-12-17T10:00:00+00:00",
        "started_at": "2026-12-17T09:59:00+00:00",
        "modules": ["dns"],
        "findings": [
            {"severity": "HIGH", "title": "A", "detail": "one"},
            {"severity": "high", "title": "B", "detail": "two"},
            {"severity": "low", "title": "C", "detail": "three"},
        ],
        "data": {},
        "errors": [],
    }

    json_path, _ = write_reports(result, tmp_path)
    import json

    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["severity_summary"] == {"high": 2, "low": 1}
    assert report["duration_seconds"] == 60.0
