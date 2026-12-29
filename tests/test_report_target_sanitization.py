from public_scanner.reporting import _safe_target_name


def test_report_target_cannot_create_path_components() -> None:
    safe = _safe_target_name("../../private/example.com")
    assert "/" not in safe
    assert "\\" not in safe
    assert safe == "private_example_com"


def test_empty_or_punctuation_only_target_uses_fallback() -> None:
    assert _safe_target_name(None) == "scan"
    assert _safe_target_name("...///---") == "scan"


def test_report_target_stem_is_limited_to_one_hundred_characters() -> None:
    assert len(_safe_target_name("a" * 150)) == 100
