"""Free XposedOrNot breach-intelligence adapter (no API key required)."""
from __future__ import annotations

from urllib.parse import quote

import httpx

XON_API = "https://api.xposedornot.com/v1"
USER_AGENT = "Public-Scanner/0.2 (personal exposure check)"


def _source_error(message: str, **extra: object) -> dict:
    return {
        "status": "source_error",
        "source": "XposedOrNot (free community API)",
        "message": message,
        "breaches": [],
        **extra,
    }


def lookup_breaches(account: str) -> dict:
    """Look up an email in XposedOrNot's free, rate-limited breach index."""
    url = f"{XON_API}/breach-analytics?email={quote(account.strip(), safe='')}"
    try:
        response = httpx.get(
            url,
            headers={"user-agent": USER_AGENT, "accept": "application/json"},
            timeout=20.0,
        )
    except httpx.HTTPError as exc:
        return _source_error(f"Request failed: {type(exc).__name__}")
    if response.status_code == 404:
        return {
            "status": "no_public_results",
            "source": "XposedOrNot (free community API)",
            "message": "No matching record was returned; this does not prove no exposure.",
            "breaches": [],
        }
    if response.status_code == 429:
        return {
            "status": "rate_limited",
            "source": "XposedOrNot (free community API)",
            "message": "Free API limit reached. Wait before trying again.",
            "breaches": [],
        }
    if response.status_code != 200:
        return _source_error(
            f"XposedOrNot returned HTTP {response.status_code}.",
            http_status=response.status_code,
        )

    try:
        payload = response.json()
    except ValueError:
        return _source_error("The source returned invalid JSON.")
    if not isinstance(payload, dict):
        return _source_error("The source returned an unexpected response format.")

    exposed = payload.get("ExposedBreaches")
    details = exposed.get("breaches_details") if isinstance(exposed, dict) else []
    if not isinstance(details, list):
        details = []

    breaches = []
    for item in details:
        if not isinstance(item, dict):
            continue
        exposed_data = item.get("xposed_data")
        if isinstance(exposed_data, str):
            categories = [value.strip() for value in exposed_data.split(";") if value.strip()]
        elif isinstance(exposed_data, list):
            categories = [str(value).strip() for value in exposed_data if str(value).strip()]
        else:
            categories = []
        breaches.append(
            {
                "platform": item.get("breach") or item.get("domain") or "Unknown",
                "title": item.get("breach"),
                "domain": item.get("domain"),
                "breach_date": item.get("xposed_date"),
                "added_date": None,
                "exposed_data": categories,
                "verified": item.get("verified"),
                "description": item.get("details"),
                "reference": item.get("references"),
                "records_affected": item.get("xposed_records"),
            }
        )

    summary = payload.get("BreachesSummary")
    summary_has_site = isinstance(summary, dict) and bool(summary.get("site"))
    if not breaches and not summary_has_site:
        status = "no_public_results"
        message = "No matching breach record in this source; this is not proof of no exposure."
    else:
        status = "breaches_found" if breaches else "details_unavailable"
        message = "Breach information returned by XposedOrNot."

    return {
        "status": status,
        "source": "XposedOrNot (free community API)",
        "message": message,
        "breaches": breaches,
        "coverage_note": (
            "Free community API: up to 25 email checks per hour and 100 per day per IP. "
            "Coverage depends on the provider's indexed dataset."
        ),
    }
