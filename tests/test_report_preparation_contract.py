from public_scanner.reporting import _prepare_report


def test_report_preparation_does_not_mutate_the_original_result():
    original = {
        "target": "example.com",
        "started_at": "2026-12-28T10:00:00+00:00",
        "completed_at": "2026-12-28T10:00:05+00:00",
        "findings": [{"severity": "HIGH", "title": "Example", "detail": "Finding"}],
    }
    original_findings = [dict(item) for item in original["findings"]]

    prepared = _prepare_report(original)

    assert prepared is not original
    assert "duration_seconds" not in original
    assert "severity_summary" not in original
    assert original["findings"] == original_findings
    assert prepared["duration_seconds"] == 5.0
    assert prepared["severity_summary"] == {"high": 1}


def test_report_preparation_handles_missing_timestamps_without_inventing_duration():
    prepared = _prepare_report({"target": "example.com", "findings": []})

    assert prepared["duration_seconds"] is None
    assert prepared["severity_summary"] == {"none": 0}


def test_report_preparation_counts_unknown_severity_without_crashing():
    prepared = _prepare_report({
        "findings": [
            {"title": "No severity"},
            {"severity": None, "title": "Null severity"},
        ]
    })

    assert prepared["severity_summary"] == {"unknown": 2}
