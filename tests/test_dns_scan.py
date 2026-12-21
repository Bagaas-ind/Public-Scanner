from public_scanner.scanners import dns_scan


class FakeAnswer:
    def __init__(self, value):
        self.value = value

    def to_text(self):
        return self.value


def test_inspect_dns_collects_extended_records(monkeypatch):
    values = {
        ("example.com", "A"): ["192.0.2.1"],
        ("example.com", "AAAA"): [],
        ("example.com", "MX"): ["10 mail.example.com."],
        ("example.com", "NS"): ["ns1.example.com."],
        ("example.com", "TXT"): ['"v=spf1 include:_spf.example.com -all"'],
        ("example.com", "CAA"): ['0 issue "letsencrypt.org"'],
        ("example.com", "SOA"): ["ns1.example.com. hostmaster.example.com."],
        ("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=reject"'],
    }

    def fake_resolve(name, record_type, lifetime):
        return [FakeAnswer(item) for item in values[(name, record_type)]]

    monkeypatch.setattr(dns_scan.dns.resolver, "resolve", fake_resolve)
    result = dns_scan.inspect_dns("example.com")

    assert result["A"] == ["192.0.2.1"]
    assert result["CAA"] == ['0 issue "letsencrypt.org"']
    assert result["posture"] == {
        "spf_present": True,
        "spf_record_count": 1,
        "spf_multiple_records": False,
        "dmarc_present": True,
        "dmarc_policy": "reject",
        "caa_present": True,
        "mx_present": True,
    }


def test_inspect_dns_records_missing_controls(monkeypatch):
    def fake_resolve(name, record_type, lifetime):
        if record_type in ("A", "NS"):
            return [FakeAnswer("record")]
        raise dns_scan.dns.resolver.NoAnswer

    monkeypatch.setattr(dns_scan.dns.resolver, "resolve", fake_resolve)
    result = dns_scan.inspect_dns("example.com")

    assert result["posture"] == {
        "spf_present": False,
        "spf_record_count": 0,
        "spf_multiple_records": False,
        "dmarc_present": False,
        "dmarc_policy": None,
        "caa_present": False,
        "mx_present": False,
    }


def test_dns_posture_does_not_count_lookup_errors_as_records(monkeypatch):
    def fake_resolve(name, record_type, lifetime):
        if record_type == "CAA":
            raise TimeoutError("DNS query timed out")
        raise dns_scan.dns.resolver.NoAnswer

    monkeypatch.setattr(dns_scan.dns.resolver, "resolve", fake_resolve)
    result = dns_scan.inspect_dns("example.com")

    assert result["CAA"][0].startswith("ERROR:")
    assert result["posture"]["caa_present"] is False


def test_dns_posture_flags_multiple_spf_records_and_parses_quarantine(monkeypatch):
    values = {
        ("example.com", "TXT"): [
            '"v=spf1 include:one.example -all"',
            '"v=spf1 include:two.example -all"',
        ],
        ("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"'],
    }

    def fake_resolve(name, record_type, lifetime):
        return [FakeAnswer(item) for item in values.get((name, record_type), [])]

    monkeypatch.setattr(dns_scan.dns.resolver, "resolve", fake_resolve)
    posture = dns_scan.inspect_dns("example.com")["posture"]

    assert posture["spf_record_count"] == 2
    assert posture["spf_multiple_records"] is True
    assert posture["dmarc_policy"] == "quarantine"
