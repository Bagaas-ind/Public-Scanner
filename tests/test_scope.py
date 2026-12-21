import json

import pytest

from public_scanner import scope


def test_add_and_remove_scope(tmp_path, monkeypatch):
    scope_file = tmp_path / "scope.json"
    monkeypatch.setattr(scope, "SCOPE_FILE", scope_file)

    scope.add_scope("https://Example.com/path", "Owned domain")
    assert scope.is_in_scope("example.com")
    assert scope.remove_scope("EXAMPLE.com") is True
    assert scope.is_in_scope("example.com") is False
    assert scope.remove_scope("example.com") is False


def test_load_scope_ignores_invalid_entries(tmp_path, monkeypatch):
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(
        json.dumps({"example.com": "authorized", "localhost": "invalid", 12: "bad"}),
        encoding="utf-8",
    )
    monkeypatch.setattr(scope, "SCOPE_FILE", scope_file)

    assert scope.load_scope() == {"example.com": "authorized"}


def test_remove_scope_rejects_malformed_domain(tmp_path, monkeypatch):
    monkeypatch.setattr(scope, "SCOPE_FILE", tmp_path / "scope.json")
    with pytest.raises(ValueError):
        scope.remove_scope("bad..example.com")


def test_load_scope_recovers_from_malformed_json(tmp_path, monkeypatch):
    scope_file = tmp_path / "scope.json"
    scope_file.write_text("{invalid json", encoding="utf-8")
    monkeypatch.setattr(scope, "SCOPE_FILE", scope_file)

    assert scope.load_scope() == {}


def test_load_scope_rejects_non_object_json(tmp_path, monkeypatch):
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(json.dumps(["example.com"]), encoding="utf-8")
    monkeypatch.setattr(scope, "SCOPE_FILE", scope_file)

    assert scope.load_scope() == {}


def test_load_scope_trims_and_limits_saved_reasons(tmp_path, monkeypatch):
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(
        json.dumps({"example.com": "  authorized  ", "other.com": "x" * 600}),
        encoding="utf-8",
    )
    monkeypatch.setattr(scope, "SCOPE_FILE", scope_file)

    loaded = scope.load_scope()
    assert loaded["example.com"] == "authorized"
    assert len(loaded["other.com"]) == scope.MAX_REASON_LENGTH


def test_add_scope_uses_default_note_when_reason_is_blank(tmp_path, monkeypatch):
    monkeypatch.setattr(scope, "SCOPE_FILE", tmp_path / "scope.json")

    scope.add_scope("example.com", "   ")

    assert scope.load_scope()["example.com"] == "User-declared authorized scope"


def test_add_scope_rejects_overlong_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(scope, "SCOPE_FILE", tmp_path / "scope.json")

    with pytest.raises(ValueError, match="500 characters"):
        scope.add_scope("example.com", "x" * 501)


def test_adding_domain_does_not_remove_existing_scope(tmp_path, monkeypatch):
    monkeypatch.setattr(scope, "SCOPE_FILE", tmp_path / "scope.json")

    scope.add_scope("first.example", "First authorized domain")
    scope.add_scope("second.example", "Second authorized domain")

    assert scope.load_scope() == {
        "first.example": "First authorized domain",
        "second.example": "Second authorized domain",
    }


def test_readding_domain_updates_its_authorization_note(tmp_path, monkeypatch):
    monkeypatch.setattr(scope, "SCOPE_FILE", tmp_path / "scope.json")

    scope.add_scope("example.com", "Old note")
    scope.add_scope("https://EXAMPLE.com/path", "Updated note")

    assert scope.load_scope() == {"example.com": "Updated note"}


def test_add_scope_rejects_non_text_authorization_note(tmp_path, monkeypatch):
    monkeypatch.setattr(scope, "SCOPE_FILE", tmp_path / "scope.json")

    with pytest.raises(ValueError, match="must be text"):
        scope.add_scope("example.com", None)


def test_add_scope_accepts_exact_maximum_note_length(tmp_path, monkeypatch):
    monkeypatch.setattr(scope, "SCOPE_FILE", tmp_path / "scope.json")
    reason = "x" * scope.MAX_REASON_LENGTH

    scope.add_scope("example.com", reason)

    assert scope.load_scope()["example.com"] == reason
