"""Passive subdomain discovery using Certificate Transparency."""

import httpx


def discover_subdomains(domain: str, timeout: float = 10.0) -> list[str]:
    """Return unique in-scope hostnames, excluding the apex domain itself."""
    response = httpx.get(
        "https://crt.sh/",
        params={"q": f"%.{domain}", "output": "json"},
        timeout=timeout,
        follow_redirects=True,
        headers={"User-Agent": "Public-Scanner/Research"},
    )
    response.raise_for_status()
    hosts: set[str] = set()
    for item in response.json():
        name_value = str(item.get("name_value", ""))
        for candidate in name_value.splitlines():
            host = candidate.strip().lower().lstrip("*.")
            if host.endswith(f".{domain}") and host != domain:
                hosts.add(host)
    return sorted(hosts)
