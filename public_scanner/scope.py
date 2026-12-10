"""Local authorization allowlist for active checks."""

import json
from pathlib import Path

from public_scanner.utils import normalize_domain

SCOPE_FILE = Path.home() / ".public-scanner" / "scope.json"


def load_scope() -> dict[str, str]:
    if not SCOPE_FILE.exists():
        return {}
    try:
        value = json.loads(SCOPE_FILE.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def add_scope(domain: str, reason: str) -> None:
    normalized = normalize_domain(domain)
    SCOPE_FILE.parent.mkdir(parents=True, exist_ok=True)
    scope = load_scope()
    scope[normalized] = reason.strip() or "User-declared authorized scope"
    SCOPE_FILE.write_text(json.dumps(scope, indent=2), encoding="utf-8")


def is_in_scope(domain: str) -> bool:
    normalized = normalize_domain(domain)
    return normalized in load_scope()
