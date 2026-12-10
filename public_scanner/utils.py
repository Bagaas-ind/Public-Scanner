"""Input validation and normalization helpers."""

import re
from urllib.parse import urlparse


def normalize_domain(value: str) -> str:
    raw = value.strip()
    parsed = urlparse(raw if "://" in raw else f"//{raw}")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or len(host) > 253:
        raise ValueError("Target must be a valid hostname or URL.")
    if re.fullmatch(r"[a-z0-9.-]+", host) is None:
        raise ValueError("Target contains unsupported hostname characters.")
    if ".." in host or host.startswith("-") or host.endswith("-"):
        raise ValueError("Target hostname is malformed.")
    labels = host.split(".")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") for label in labels):
        raise ValueError("Target hostname is malformed.")
    if len(labels) < 2:
        raise ValueError("Provide a fully qualified domain name.")
    return host
