"""Low-impact HTTP and security-header inspection."""

import httpx

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS is not present.",
    "content-security-policy": "Content Security Policy is not present.",
    "x-content-type-options": "X-Content-Type-Options is not present.",
    "referrer-policy": "Referrer-Policy is not present.",
    "permissions-policy": "Permissions-Policy is not present.",
}


def inspect_http(domain: str, timeout: float = 8.0) -> dict:
    url = f"https://{domain}"
    try:
        response = httpx.get(
            url,
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": "Public-Scanner/Research"},
        )
    except httpx.HTTPError as exc:
        return {"url": url, "error": str(exc), "headers": {}, "findings": []}

    headers = {key.lower(): value for key, value in response.headers.items()}
    findings = [
        {"header": key, "severity": "low", "detail": detail}
        for key, detail in SECURITY_HEADERS.items()
        if key not in headers
    ]
    return {
        "url": url,
        "final_url": str(response.url),
        "status_code": response.status_code,
        "server": headers.get("server"),
        "headers": headers,
        "findings": findings,
    }
