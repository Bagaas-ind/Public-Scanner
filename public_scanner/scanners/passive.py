"""Passive subdomain discovery using Certificate Transparency."""

import httpx


def discover_subdomains(domain: str, timeout: float = 10.0) -> list[str]:
    url = "https://crt.sh/"
    response = httpx.get(
        url,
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
            if host == domain or host.endswith(f".{domain}"):
                hosts.add(host)
    return sorted(hosts)
