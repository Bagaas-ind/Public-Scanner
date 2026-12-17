"""Local authorization allowlist for active checks."""

import json
import os
import tempfile
from pathlib import Path

from public_scanner.utils import normalize_domain

SCOPE_FILE = Path.home() / ".public-scanner" / "scope.json"
MAX_REASON_LENGTH = 500


def load_scope() -> dict[str, str]:
    if not SCOPE_FILE.exists():
        return {}
    try:
        value = json.loads(SCOPE_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(value, dict):
        return {}

    entries: dict[str, str] = {}
    for domain, reason in value.items():
        if not isinstance(domain, str) or not isinstance(reason, str):
            continue
        try:
            normalized = normalize_domain(domain)
        except ValueError:
            continue
        entries[normalized] = reason.strip()[:MAX_REASON_LENGTH] or "User-declared authorized scope"
    return entries


def _write_scope(scope: dict[str, str]) -> None:
    SCOPE_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=SCOPE_FILE.parent,
            prefix=".scope-",
            suffix=".tmp",
            delete=False,
        ) as temporary:
            temporary_path = temporary.name
            json.dump(scope, temporary, indent=2, ensure_ascii=False)
            temporary.write("\n")
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_path, SCOPE_FILE)
    finally:
        if temporary_path and os.path.exists(temporary_path):
            os.unlink(temporary_path)


def add_scope(domain: str, reason: str) -> None:
    if not isinstance(reason, str):
        raise ValueError("Authorization note must be text.")
    normalized = normalize_domain(domain)
    clean_reason = reason.strip()
    if len(clean_reason) > MAX_REASON_LENGTH:
        raise ValueError(f"Authorization note must be {MAX_REASON_LENGTH} characters or fewer.")
    scope = load_scope()
    scope[normalized] = clean_reason or "User-declared authorized scope"
    _write_scope(scope)


def remove_scope(domain: str) -> bool:
    """Remove a domain from the local active-scan authorization allowlist."""
    normalized = normalize_domain(domain)
    scope = load_scope()
    if normalized not in scope:
        return False
    del scope[normalized]
    _write_scope(scope)
    return True


def is_in_scope(domain: str) -> bool:
    normalized = normalize_domain(domain)
    return normalized in load_scope()
