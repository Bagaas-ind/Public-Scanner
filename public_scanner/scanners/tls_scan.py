"""TLS certificate metadata inspection."""

import socket
import ssl
from datetime import datetime


def inspect_tls(domain: str, timeout: float = 5.0) -> dict:
    context = ssl.create_default_context()
    with socket.create_connection((domain, 443), timeout=timeout) as raw_socket:
        with context.wrap_socket(raw_socket, server_hostname=domain) as tls_socket:
            cert = tls_socket.getpeercert()
            protocol = tls_socket.version()

    not_after = cert.get("notAfter")
    expires_at = (
        datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").isoformat()
        if not_after
        else None
    )
    return {
        "subject": cert.get("subject"),
        "issuer": cert.get("issuer"),
        "expires_at": expires_at,
        "subject_alt_name": cert.get("subjectAltName", []),
        "version": protocol,
    }
