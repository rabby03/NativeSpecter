from nativespecter.evidence import collect_method_evidence, extract_ip_addresses


def test_ip_addresses_are_extracted_as_sink_evidence():
    assert extract_ip_addresses("connect(192.168.1.10) and 999.1.1.1") == [
        "192.168.1.10"
    ]


def test_method_evidence_keeps_urls_and_ips():
    assert extract_ip_addresses("https://192.0.2.10/upload") == ["192.0.2.10"]
