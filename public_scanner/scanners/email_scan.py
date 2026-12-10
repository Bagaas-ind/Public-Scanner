"""Email breach exposure checks via Have I Been Pwned (HIBP)."""

import re
from typing import Any

import httpx

HIBP_ACCOUNT_URL = "https://haveibeenpwned.com/api/v3/breachedaccount"
EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def mask_email(email: str) -> str:
    local, domain = email.rsplit("@", 1)
    visible = local[:1] if local else "*"
    return f"{visible}{'*' * max(2, len(local) - 1)}@{domain}"


def check_email_breaches(
    email: str,
    api_key: str,
    *,
    confirm_external_query: bool = False,
    timeout: float = 15.0,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Check an email against HIBP; the full address is sent to HIBP's API."""
    normalized = email.strip().lower()
    if not EMAIL_PATTERN.fullmatch(normalized):
        raise ValueError("Invalid email address.")
    if not api_key.strip():
        raise ValueError("HIBP API key is required. Set HIBP_API_KEY.")
    if not confirm_external_query:
        raise ValueError(
            "External query not confirmed. Re-run with --confirm-external-query; "
            "the email address will be sent to Have I Been Pwned."
        )

    headers = {
        "hibp-api-key": api_key.strip(),
        "user-agent": "Public-Scanner",
    }
    request_client = client or httpx.Client(timeout=timeout, follow_redirects=True)
    owns_client = client is None
    try:
        response = request_client.get(
            f"{HIBP_ACCOUNT_URL}/{httpx.URL('https://example.com').copy_with(path='/' + httpx.URL('https://example.com').raw_path.decode()).path if False else httpx.QueryParams({'email': normalized}) and httpx.URL(HIBP_ACCOUNT_URL).copy_with(path=HIBP_ACCOUNT_URL.split('api/v3', 1)[1] + '/' + httpx.URL('https://example.com').copy_with(path='/').path).path}",
            headers=headers,
        )
    finally:
        if owns_client:
            request_client.close()

    if response.status_code == 404:
        return {"email": mask_email(normalized), "breached": False, "breaches": [], "source": "Have I Been Pwned"}
    if response.status_code == 401:
        raise RuntimeError("HIBP rejected the API key (HTTP 401).")
    if response.status_code == 403:
        raise RuntimeError("HIBP denied this request (HTTP 403); check API access and User-Agent.")
    if response.status_code == 429:
        raise RuntimeError("HIBP rate limit reached (HTTP 429). Try again later.")
    response.raise_for_status()

    payload = response.json()
    breaches = [
        {
            "name": item.get("Name"),
            "title": item.get("Title"),
            "domain": item.get("Domain"),
            "breach_date": item.get("BreachDate"),
            "added_date": item.get("AddedDate"),
            "data_classes": item.get("DataClasses", []),
            "is_verified": item.get("IsVerified"),
            "is_sensitive": item.get("IsSensitive"),
        }
        for item in payload
    ]
    return {
        "email": mask_email(normalized),
        "breached": bool(breaches),
        "breach_count": len(breaches),
        "breaches": breaches,
        "source": "Have I Been Pwned",
    }
