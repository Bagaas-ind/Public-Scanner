"""Resilient passive subdomain discovery from public certificate datasets."""

import math
import time

import httpx

USER_AGENT = "Public-Scanner/Research (+https://github.com/Bagaas-ind/Public-Scanner)"


def _request_json(url: str, params: dict, timeout: float, retries: int) -> list[dict]:
    """Fetch JSON with bounded retries; raise the final error to the caller."""
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Provider timeout must be a finite number greater than zero.")
    if retries < 0 or retries > 5:
        raise ValueError("Provider retries must be between 0 and 5.")

    last_error: Exception | None = None
    limits = httpx.Limits(max_connections=2, max_keepalive_connections=1)
    timeout_config = httpx.Timeout(timeout, connect=min(timeout, 5.0))
    for attempt in range(retries + 1):
        try:
            with httpx.Client(
                timeout=timeout_config,
                follow_redirects=True,
                headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
                limits=limits,
            ) as client:
                response = client.get(url, params=params)
                response.raise_for_status()
                payload = response.json()
            if not isinstance(payload, list):
                raise ValueError("Provider returned an unexpected JSON format.")
            return [item for item in payload if isinstance(item, dict)]
        except (httpx.HTTPError, ValueError) as exc:
            last_error = exc
            if attempt < retries:
                time.sleep(min(0.5 * (2**attempt), 2.0))
    assert last_error is not None
    raise last_error


def _crtsh_hosts(domain: str, timeout: float, retries: int) -> set[str]:
    rows = _request_json(
        "https://crt.sh/",
        {"q": f"%.{domain}", "output": "json"},
        timeout,
        retries,
    )
    hosts: set[str] = set()
    for item in rows:
        for candidate in str(item.get("name_value", "")).splitlines():
            host = candidate.strip().lower().rstrip(".").lstrip("*.")
            if host.endswith(f".{domain}") and host != domain:
                hosts.add(host)
    return hosts


def _certspotter_hosts(domain: str, timeout: float, retries: int) -> set[str]:
    rows = _request_json(
        "https://api.certspotter.com/v1/issuances",
        {
            "domain": domain,
            "include_subdomains": "true",
            "expand": "dns_names",
            "match_wildcards": "true",
        },
        timeout,
        retries,
    )
    hosts: set[str] = set()
    for item in rows:
        names = item.get("dns_names", [])
        if not isinstance(names, list):
            continue
        for candidate in names:
            host = str(candidate).strip().lower().rstrip(".").lstrip("*.")
            if host.endswith(f".{domain}") and host != domain:
                hosts.add(host)
    return hosts


def discover_subdomains(
    domain: str, timeout: float = 12.0, retries: int = 2
) -> dict:
    """Aggregate public CT results; one unavailable provider won't discard another."""
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("A target domain is required.")

    providers = {
        "crt_sh": _crtsh_hosts,
        "certspotter": _certspotter_hosts,
    }
    discovered: set[str] = set()
    provider_status: dict[str, str] = {}
    errors: list[str] = []

    for name, provider in providers.items():
        try:
            discovered.update(provider(domain, timeout, retries))
            provider_status[name] = "completed"
        except Exception as exc:
            provider_status[name] = "failed"
            errors.append(f"{name}: {type(exc).__name__}: {exc}")

    return {
        "hosts": sorted(discovered),
        "providers": provider_status,
        "errors": errors,
        "complete": not errors,
    }
