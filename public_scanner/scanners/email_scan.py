"""Privacy-conscious browser-assisted email exposure check."""

import re
from urllib.parse import quote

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
    """Build HIBP's browser lookup URL; the address is sent to HIBP."""
    return f"https://haveibeenpwned.com/account/{quote(normalize_email(email), safe='')}"


def build_email_report(email: str, found: bool | None, notes: str = "") -> dict:
    """Build a report without retaining the full email address."""
    status = "found" if found is True else "not_found" if found is False else "inconclusive"
    return {
        "email": mask_email(email),
        "checked": status != "inconclusive",
        "breached": found,
        "status": status,
        "notes": notes.strip(),
        "source": "Have I Been Pwned (browser lookup)",
        "automated": False,
        "limitations": (
            "Result is based on the user's visual confirmation; it is not fetched automatically."
        ),
    }
