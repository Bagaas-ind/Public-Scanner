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
