"""Consent-based public phone-number footprint check."""

import re
from urllib.parse import quote_plus


def normalize_phone(phone: str, default_country: str = "ID") -> str:
    """Normalize common Indonesian phone formats to E.164-style +62."""
    value = re.sub(r"[\s().-]", "", phone.strip())
    if not re.fullmatch(r"\+?\d{8,15}", value):
        raise ValueError("Nomor tidak valid. Gunakan format 08..., 62..., atau +62....")
    if default_country == "ID":
        if value.startswith("08"):
            value = "+62" + value[1:]
        elif value.startswith("8"):
            value = "+62" + value
        elif value.startswith("62"):
            value = "+" + value
        elif not value.startswith("+"):
            raise ValueError("Gunakan nomor Indonesia 08..., 62..., atau +62....")
    elif not value.startswith("+"):
        raise ValueError("Nomor internasional harus memakai awalan +.")
    digits = value[1:]
    if not 8 <= len(digits) <= 15:
        raise ValueError("Panjang nomor di luar rentang E.164.")
    return "+" + digits


def mask_phone(phone: str) -> str:
    normalized = normalize_phone(phone)
    return normalized[:5] + ("*" * max(3, len(normalized) - 8)) + normalized[-3:]


def public_search_urls(phone: str) -> dict[str, str]:
    """Create exact-match public web searches; these send the number to search engines."""
    normalized = normalize_phone(phone)
    local_format = "0" + normalized[3:] if normalized.startswith("+62") else normalized
    query = quote_plus(f'"{normalized}" OR "{local_format}"')
    return {
        "google": f"https://www.google.com/search?q={query}",
        "bing": f"https://www.bing.com/search?q={query}",
    }


def build_phone_report(
    phone: str, found: bool | None, platforms: list[str], notes: str = ""
) -> dict:
    if found is True:
        status = "public_mentions_found"
    elif found is False:
        status = "no_public_mentions_confirmed"
    else:
        status = "inconclusive"
    return {
        "phone": mask_phone(phone),
        "country_hint": "ID",
        "status": status,
        "public_mentions_found": found,
        "platforms_or_sites_observed": [item.strip() for item in platforms if item.strip()],
        "notes": notes.strip(),
        "sources": ["Google Search", "Bing Search"],
        "automated": False,
        "limitations": (
            "Search results are user-reviewed public web mentions only. "
            "This does not identify private account registrations or confirm a data breach."
        ),
    }
