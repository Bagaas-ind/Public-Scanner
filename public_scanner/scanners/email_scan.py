"""Email breach exposure checks."""
import re
from urllib.parse import quote

from public_scanner.scanners.breach_intel import lookup_breaches

LOCAL_PATTERN = re.compile(r"^[A-Z0-9.!#$%&'*+/=?^`{|}~_-]+$", re.IGNORECASE)
DOMAIN_LABEL_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_email(email: str) -> str:
    if not isinstance(email, str):
        raise ValueError("Email address must be text.")
    normalized = email.strip().lower()
    if len(normalized) > 254 or normalized.count("@") != 1:
        raise ValueError("Invalid email address.")
    local, domain = normalized.rsplit("@", 1)
    if (
        not local
        or len(local) > 64
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
        or not LOCAL_PATTERN.fullmatch(local)
    ):
        raise ValueError("Invalid email address.")
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Invalid email address.") from exc
    labels = domain.split(".")
    if (
        len(domain) > 253
        or len(labels) < 2
        or any(not DOMAIN_LABEL_PATTERN.fullmatch(label) for label in labels)
    ):
        raise ValueError("Invalid email address.")
    return f"{local}@{domain}"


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
