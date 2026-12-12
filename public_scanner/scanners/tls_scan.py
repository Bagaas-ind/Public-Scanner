"""TLS certificate metadata inspection."""

import math
import socket
import ssl
from datetime import UTC, datetime


def inspect_tls(domain: str, timeout: float = 5.0) -> dict:
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("TLS timeout must be a finite number greater than zero.")

    context = ssl.create_default_context()
    with socket.create_connection((domain, 443), timeout=timeout) as raw_socket:
        with context.wrap_socket(raw_socket, server_hostname=domain) as tls_socket:
            cert = tls_socket.getpeercert()
            protocol = tls_socket.version()
            cipher = tls_socket.cipher()

    not_after = cert.get("notAfter")
    expires_at = None
    if not_after:
        try:
            expires_at = (
                datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                .replace(tzinfo=UTC)
                .isoformat()
            )
        except ValueError:
            expires_at = None

    remaining_days = None
    if expires_at:
        expiry = datetime.fromisoformat(expires_at)
        remaining_days = (expiry - datetime.now(UTC)).days

    return {
        "subject": cert.get("subject"),
        "issuer": cert.get("issuer"),
        "expires_at": expires_at,
        "days_remaining": remaining_days,
        "is_expired": remaining_days is not None and remaining_days < 0,
        "subject_alt_name": cert.get("subjectAltName", []),
        "version": protocol,
        "cipher": cipher[0] if cipher else None,
        "expiry_parseable": expires_at is not None,
    }
