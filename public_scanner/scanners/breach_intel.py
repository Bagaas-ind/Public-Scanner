"""Have I Been Pwned breach intelligence adapter."""

from __future__ import annotations

import os
from urllib.parse import quote

import httpx

HIBP_API = "https://haveibeenpwned.com/api/v3"
USER_AGENT = "Public-Scanner/0.1 (personal exposure check)"


def lookup_breaches(account: str, api_key: str | None = None) -> dict:
    """Query HIBP's authenticated breached-account endpoint.

    The caller must use this only for an account they own or are authorised to check.
    """
    key = (api_key or os.getenv("HIBP_API_KEY", "")).strip()
    if not key:
        return {
            "status": "source_unavailable",
            "source": "Have I Been Pwned",
            "message": "HIBP_API_KEY is not configured; automated breach lookup requires an HIBP subscription API key.",
            "breaches": [],
        }

    headers = {"hibp-api-key": key, "user-agent": USER_AGENT}
    url = f"{HIBP_API}/breachedaccount/{quote(account.strip(), safe='')}?truncateResponse=false"
    try:
        response = httpx.get(url, headers=headers, timeout=20.0)
    except httpx.HTTPError as exc:
        return {
            "status": "source_error",
            "source": "Have I Been Pwned",
            "message": f"Request failed: {type(exc).__name__}",
            "breaches": [],
        }

    if response.status_code == 200:
        try:
            records = response.json()
        except ValueError:
            return {
                "status": "source_error",
                "source": "Have I Been Pwned",
                "message": "HIBP returned an invalid response.",
                "breaches": [],
            }
        breaches = []
        for item in records if isinstance(records, list) else []:
            if not isinstance(item, dict):
                continue
            breaches.append(
                {
                    "platform": item.get("Name") or item.get("Title") or "Unknown",
                    "title": item.get("Title"),
                    "domain": item.get("Domain"),
                    "breach_date": item.get("BreachDate"),
                    "added_date": item.get("AddedDate"),
                    "exposed_data": item.get("DataClasses") or [],
                    "verified": item.get("IsVerified"),
                    "fabricated": item.get("IsFabricated"),
                    "sensitive": item.get("IsSensitive"),
                    "retired": item.get("IsRetired"),
                }
            )
        return {
            "status": "breaches_found" if breaches else "no_public_results",
            "source": "Have I Been Pwned",
            "message": "Structured breach records returned by HIBP.",
            "breaches": breaches,
        }
    if response.status_code == 404:
        return {
            "status": "no_public_results",
            "source": "Have I Been Pwned",
            "message": "HIBP returned no publicly disclosable breach records. This is not proof of no exposure.",
            "breaches": [],
        }
    messages = {
        401: "HIBP rejected the API key.",
        403: "HIBP denied this request or the subscription does not include this endpoint.",
        429: "HIBP rate limit reached; try again later.",
        503: "HIBP is temporarily unavailable.",
    }
    return {
        "status": "source_error",
        "source": "Have I Been Pwned",
        "http_status": response.status_code,
        "message": messages.get(response.status_code, f"HIBP returned HTTP {response.status_code}."),
        "breaches": [],
    }
