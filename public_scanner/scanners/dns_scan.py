"""Expanded, low-impact DNS reconnaissance."""

import re

import dns.resolver

NO_RECORD = (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers)


def _query(name: str, record_type: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(name, record_type, lifetime=4)
        return sorted({answer.to_text() for answer in answers})
    except NO_RECORD:
        return []
    except Exception as exc:  # DNS failures should not abort the full scan.
        return [f"ERROR: {type(exc).__name__}: {exc}"]


def _has_record(records: list[str]) -> bool:
    return any(not value.startswith("ERROR:") for value in records)


def _record_values(records: list[str]) -> list[str]:
    return [value for value in records if not value.startswith("ERROR:")]


def inspect_dns(domain: str) -> dict:
    """Collect public DNS records and summarize common email/domain controls."""
    records = {
        record_type: _query(domain, record_type)
        for record_type in ("A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA")
    }
    records["DMARC"] = _query(f"_dmarc.{domain}", "TXT")

    root_txt_records = _record_values(records["TXT"])
    dmarc_txt = " ".join(_record_values(records["DMARC"])).lower()
    spf_records = [
        value for value in root_txt_records
        if value.strip().strip('"').lower().startswith("v=spf1")
    ]
    dmarc_policy = re.search(r"(?:^|[;\s])p\s*=\s*(none|quarantine|reject)", dmarc_txt)

    records["posture"] = {
        "spf_present": bool(spf_records),
        "spf_record_count": len(spf_records),
        "spf_multiple_records": len(spf_records) > 1,
        "dmarc_present": "v=dmarc1" in dmarc_txt,
        "dmarc_policy": dmarc_policy.group(1) if dmarc_policy else None,
        "caa_present": _has_record(records["CAA"]),
        "mx_present": _has_record(records["MX"]),
    }
    return records
