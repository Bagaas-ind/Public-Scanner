"""Free XposedOrNot breach-intelligence adapter (no API key required)."""
from __future__ import annotations
from urllib.parse import quote
import httpx

XON_API = "https://api.xposedornot.com/v1"
USER_AGENT = "Public-Scanner/0.2 (personal exposure check)"


def lookup_breaches(account: str) -> dict:
    """Look up an email in XposedOrNot's free, rate-limited breach index."""
    url = f"{XON_API}/breach-analytics?email={quote(account.strip(), safe='')}"
    try:
        response = httpx.get(url, headers={"user-agent": USER_AGENT, "accept": "application/json"}, timeout=20.0)
    except httpx.HTTPError as exc:
        return {"status": "source_error", "source": "XposedOrNot (free community API)", "message": f"Request failed: {type(exc).__name__}", "breaches": []}
    if response.status_code == 404:
        return {"status": "no_public_results", "source": "XposedOrNot (free community API)", "message": "No matching record was returned; this does not prove no exposure.", "breaches": []}
    if response.status_code == 429:
        return {"status": "rate_limited", "source": "XposedOrNot (free community API)", "message": "Free API limit reached. Wait before trying again.", "breaches": []}
    if response.status_code != 200:
        return {"status": "source_error", "source": "XposedOrNot (free community API)", "http_status": response.status_code, "message": f"XposedOrNot returned HTTP {response.status_code}.", "breaches": []}
    try:
        payload = response.json()
    except ValueError:
        return {"status": "source_error", "source": "XposedOrNot (free community API)", "message": "The source returned invalid JSON.", "breaches": []}
    details = payload.get("ExposedBreaches") or {}
    records = details.get("breaches_details") or []
    breaches = []
    for item in records:
        if not isinstance(item, dict):
            continue
        breaches.append({
            "platform": item.get("breach") or item.get("domain") or "Unknown",
            "title": item.get("breach"),
            "domain": item.get("domain"),
            "breach_date": item.get("xposed_date"),
            "added_date": None,
            "exposed_data": [v.strip() for v in (item.get("xposed_data") or "").split(";") if v.strip()],
            "verified": item.get("verified"),
            "description": item.get("details"),
            "reference": item.get("references"),
            "records_affected": item.get("xposed_records"),
        })
    if not breaches and not (payload.get("BreachesSummary") or {}).get("site"):
        status, message = "no_public_results", "No matching breach record in this source; this is not proof of no exposure."
    else:
        status, message = ("breaches_found" if breaches else "details_unavailable"), "Breach information returned by XposedOrNot."
    return {
        "status": status,
        "source": "XposedOrNot (free community API)",
        "message": message,
        "breaches": breaches,
        "coverage_note": "Free community API: up to 25 email checks per hour and 100 per day per IP. Coverage depends on the provider's indexed dataset.",
    }
