import json

import pytest

from public_scanner import scope


def test_failed_atomic_replace_preserves_existing_scope_file(tmp_path, monkeypatch):
    scope_file = tmp_path / "scope.json"
    scope_file.write_text(json.dumps({"existing.example": "approved"}), encoding="utf-8")
    monkeypatch.setattr(scope, "SCOPE_FILE", scope_file)

    def fail_replace(source, destination):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(scope.os, "replace", fail_replace)

    with pytest.raises(OSError, match="simulated"):
        scope.add_scope("new.example", "approved for test")

    assert json.loads(scope_file.read_text(encoding="utf-8")) == {
        "existing.example": "approved"
    }
    assert list(tmp_path.glob(".scope-*.tmp")) == []
