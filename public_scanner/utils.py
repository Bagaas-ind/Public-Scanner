"""Input validation and normalization helpers."""

import re
from urllib.parse import urlparse


def normalize_domain(value: str) -> str:
    """Return a validated ASCII hostname, including support for IDN input."""
    if not isinstance(value, str):
        raise ValueError("Target must be a valid hostname or URL.")

    raw = value.strip()
    if not raw:
        raise ValueError("Target must be a valid hostname or URL.")

    parsed = urlparse(raw if "://" in raw else f"//{raw}")
    if parsed.scheme and parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Target URLs must use HTTP or HTTPS.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials are not allowed in a target URL.")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("Target URL contains an invalid port.") from exc

    host = parsed.hostname or ""
    try:
        host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise ValueError("Target hostname contains an invalid internationalized label.") from exc

    if not host or len(host) > 253:
        raise ValueError("Target must be a valid hostname or URL.")
    if re.fullmatch(r"[a-z0-9.-]+", host) is None:
        raise ValueError("Target contains unsupported hostname characters.")
    labels = host.split(".")
    if len(labels) < 2:
        raise ValueError("Provide a fully qualified domain name.")
    if any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        for label in labels
    ):
        raise ValueError("Target hostname is malformed.")
    return host
