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
        ("example.com", "CAA"): ["0 issue \"letsencrypt.org\""],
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
        "dmarc_present": True,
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
        "dmarc_present": False,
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
