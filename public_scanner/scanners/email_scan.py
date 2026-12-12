"""Email breach exposure checks."""
import re
from urllib.parse import quote

from public_scanner.scanners.breach_intel import lookup_breaches

EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def normalize_email(email: str) -> str:
    if not isinstance(email, str):
        raise ValueError("Email address must be text.")
    normalized = email.strip().lower()
    if len(normalized) > 254 or not EMAIL_PATTERN.fullmatch(normalized):
        raise ValueError("Invalid email address.")
    return normalized


def mask_email(email: str) -> str:
    local, domain = normalize_email(email).rsplit("@", 1)
    visible = local[:1]
    hidden = "*" * min(8, max(2, len(local) - 1))
    return f"{visible}{hidden}@{domain}"


def hibp_lookup_url(email: str) -> str:
    """Legacy helper retained for compatibility with older callers."""
    return f"https://haveibeenpwned.com/account/{quote(normalize_email(email), safe='')}"


def check_email_breaches(email: str) -> dict:
    normalized = normalize_email(email)
    result = lookup_breaches(normalized)
    result["email"] = mask_email(normalized)
    result["lookup_type"] = "email"
    return result


def build_email_report(email: str, found: bool | None, notes: str = "") -> dict:
    """Legacy manual-confirmation report; retained for backwards compatibility."""
    status = "found" if found is True else "not_found" if found is False else "inconclusive"
    return {
        "email": mask_email(email), "checked": status != "inconclusive",
        "breached": found, "status": status, "notes": notes.strip(),
        "source": "Have I Been Pwned (manual browser confirmation)",
        "automated": False,
        "limitations": "Manual result; not fetched automatically and not a complete exposure inventory.",
    }
