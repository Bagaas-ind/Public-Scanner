"""Email breach exposure checks."""

import re
from urllib.parse import quote

from public_scanner.scanners.breach_intel import lookup_breaches

EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def normalize_email(email: str) -> str:
    normalized = email.strip().lower()
    if not EMAIL_PATTERN.fullmatch(normalized):
        raise ValueError("Invalid email address.")
    return normalized


def mask_email(email: str) -> str:
    local, domain = normalize_email(email).rsplit("@", 1)
    return f"{local[:1]}{'*' * max(2, len(local) - 1)}@{domain}"


def hibp_lookup_url(email: str) -> str:
    """Build HIBP's official browser lookup URL."""
    return f"https://haveibeenpwned.com/account/{quote(normalize_email(email), safe='')}"


def check_email_breaches(email: str, api_key: str | None = None) -> dict:
    normalized = normalize_email(email)
    result = lookup_breaches(normalized, api_key)
    result["email"] = mask_email(normalized)
    result["lookup_type"] = "email"
    return result


def build_email_report(email: str, found: bool | None, notes: str = "") -> dict:
    """Legacy manual-confirmation report; retained for backwards compatibility."""
    status = "found" if found is True else "not_found" if found is False else "inconclusive"
    return {
        "email": mask_email(email),
        "checked": status != "inconclusive",
        "breached": found,
        "status": status,
        "notes": notes.strip(),
        "source": "Have I Been Pwned (manual browser confirmation)",
        "automated": False,
        "limitations": "Manual result; not fetched automatically and not a complete exposure inventory.",
    }
