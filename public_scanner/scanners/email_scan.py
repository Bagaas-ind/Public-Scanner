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
    """Build HIBP's documented browser deep-link; it contains the email address."""
    return f"https://haveibeenpwned.com/account/{quote(normalize_email(email), safe='')}"


def build_email_report(email: str, found: bool, notes: str = "") -> dict:
    return {
        "email": mask_email(email),
        "checked": True,
        "breached": found,
        "status": "found" if found else "not_found",
        "notes": notes.strip(),
        "source": "Have I Been Pwned (browser lookup)",
        "automated": False,
    }
