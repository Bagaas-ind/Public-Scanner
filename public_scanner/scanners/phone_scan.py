"""Consent-based phone breach exposure checks."""

import re

from public_scanner.scanners.breach_intel import lookup_breaches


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


def check_phone_breaches(phone: str, api_key: str | None = None) -> dict:
    """Check only breach records indexed by HIBP; coverage for phone numbers is limited."""
    normalized = normalize_phone(phone)
    result = lookup_breaches(normalized, api_key)
    result["phone"] = mask_phone(normalized)
    result["lookup_type"] = "phone_number"
    result["coverage_note"] = (
        "HIBP states that only a small number of historical breaches contain searchable phone "
        "numbers; most newly loaded breaches do not include phone-number search data."
    )
    return result
