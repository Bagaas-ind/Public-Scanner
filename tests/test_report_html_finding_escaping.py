from pathlib import Path

from public_scanner.reporting import write_reports


def test_html_report_escapes_finding_content(tmp_path: Path) -> None:
    payload = '<script>alert("report")</script>'
    _, html_path = write_reports(
        {
            "target": "example.com",
            "mode": "passive",
            "completed_at": "2026-12-30T00:00:00Z",
            "findings": [{"severity": "low", "title": payload, "detail": payload}],
            "modules": [],
            "data": {},
            "errors": [],
        },
        tmp_path,
    )

    html = html_path.read_text(encoding="utf-8")
    assert payload not in html
    assert "&lt;script&gt;" in html
