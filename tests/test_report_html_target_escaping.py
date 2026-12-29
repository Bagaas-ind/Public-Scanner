from pathlib import Path

from public_scanner.reporting import write_reports


def test_html_report_escapes_untrusted_target_text(tmp_path: Path) -> None:
    payload = '<img src=x onerror=alert(1)>'
    _, html_path = write_reports(
        {
            "target": payload,
            "mode": "passive",
            "completed_at": "2026-12-30T00:00:00Z",
            "findings": [],
            "modules": [],
            "data": {},
            "errors": [],
        },
        tmp_path,
    )

    html = html_path.read_text(encoding="utf-8")
    assert payload not in html
    assert "&lt;img" in html
