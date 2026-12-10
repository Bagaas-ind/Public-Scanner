"""DNS record inspection."""

import dns.resolver


def inspect_dns(domain: str) -> dict[str, list[str]]:
    records: dict[str, list[str]] = {}
    for record_type in ("A", "AAAA", "MX", "NS", "TXT"):
        try:
            answers = dns.resolver.resolve(domain, record_type, lifetime=4)
            records[record_type] = sorted({answer.to_text() for answer in answers})
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            records[record_type] = []
        except Exception as exc:  # DNS failures should not abort the full scan.
            records[record_type] = []
            records[f"{record_type}_error"] = [str(exc)]
    return records
