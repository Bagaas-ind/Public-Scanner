"""Low-impact HTTP and security-header inspection."""

import math

import httpx

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS is not present.",
    "content-security-policy": "Content Security Policy is not present.",
    "x-content-type-options": "X-Content-Type-Options is not present.",
    "referrer-policy": "Referrer-Policy is not present.",
    "permissions-policy": "Permissions-Policy is not present.",
}


def inspect_http(domain: str, timeout: float = 8.0) -> dict:
    """Inspect one HTTPS endpoint and retain its redirect chain for reporting."""
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("HTTP timeout must be a finite number greater than zero.")

    url = f"https://{domain}"
    try:
        response = httpx.get(
            url,
            timeout=timeout,
            follow_redirects=True,
            max_redirects=10,
            headers={"User-Agent": "Public-Scanner/Research"},
        )
    except httpx.HTTPError as exc:
        return {
            "url": url,
            "error": f"{type(exc).__name__}: {exc}",
            "headers": {},
            "findings": [],
            "redirects": [],
            "redirect_count": 0,
        }

    headers = {key.lower(): value for key, value in response.headers.items()}
    findings = [
        {"header": key, "severity": "low", "detail": detail}
        for key, detail in SECURITY_HEADERS.items()
        if key not in headers
    ]
    redirects = [
        {
            "url": str(item.url),
            "status_code": item.status_code,
            "location": item.headers.get("location"),
        }
        for item in response.history
    ]
    return {
        "url": url,
        "final_url": str(response.url),
        "status_code": response.status_code,
        "http_version": response.http_version,
        "redirect_count": len(redirects),
        "redirects": redirects,
        "server": headers.get("server"),
        "headers": headers,
        "findings": findings,
    }
