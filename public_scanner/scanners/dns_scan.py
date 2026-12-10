"""Expanded, low-impact DNS reconnaissance."""

import dns.resolver

NO_RECORD = (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers)


def _query(name: str, record_type: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(name, record_type, lifetime=4)
        return sorted({answer.to_text() for answer in answers})
    except NO_RECORD:
        return []
    except Exception as exc:  # DNS failures should not abort the full scan.
        return [f"ERROR: {exc}"]


def inspect_dns(domain: str) -> dict:
    """Collect public DNS records and summarize common email/domain controls."""
    records = {
        record_type: _query(domain, record_type)
        for record_type in ("A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA")
    }
    records["DMARC"] = _query(f"_dmarc.{domain}", "TXT")

    root_txt = " ".join(records["TXT"]).lower()
    dmarc_txt = " ".join(records["DMARC"]).lower()
    records["posture"] = {
        "spf_present": "v=spf1" in root_txt,
        "dmarc_present": "v=dmarc1" in dmarc_txt,
        "caa_present": bool(records["CAA"]),
        "mx_present": bool(records["MX"]),
    }
    return records
