from scripts.ip_api_crosscheck import build_crosscheck_report, classify_ip_api_network


def test_ip_api_false_flags_do_not_prove_residential():
    assert classify_ip_api_network(False, False) == "non_mobile_non_hosting_unverified"
    assert classify_ip_api_network(True, False) == "mobile"
    assert classify_ip_api_network(False, True) == "datacenter"
    assert classify_ip_api_network(True, True) == "conflicting_positive_flags"
    assert classify_ip_api_network(None, None) == "unknown"


def test_crosscheck_records_positive_mobile_evidence_without_auto_reclassification():
    targets = {
        "targets": [
            {
                "query": "8.8.8.8",
                "iplocate_country_code": "JP",
                "iplocate_network_type": "unknown",
                "iplocate_is_mobile": None,
                "iplocate_is_datacenter": False,
                "iplocate_company_name": "Example ISP",
                "iplocate_asn_org": "Example ASN",
                "sample_latency_ms": 1200,
            },
            {
                "query": "1.1.1.1",
                "iplocate_country_code": "US",
                "iplocate_network_type": "unknown",
                "iplocate_is_mobile": None,
                "iplocate_is_datacenter": False,
                "iplocate_company_name": "Example ISP",
                "iplocate_asn_org": "Example ASN",
                "sample_latency_ms": 1300,
            },
        ]
    }
    responses = [
        {
            "query": "8.8.8.8",
            "status": "success",
            "countryCode": "JP",
            "mobile": True,
            "hosting": False,
            "proxy": True,
        },
        {
            "query": "1.1.1.1",
            "status": "success",
            "countryCode": "US",
            "mobile": False,
            "hosting": False,
            "proxy": False,
        },
    ]

    report = build_crosscheck_report(
        targets,
        responses,
        "2026-12-18 00:00:00 UTC",
        rate_limit_remaining="14",
        rate_limit_ttl="60",
    )

    assert report["request"]["requests_sent"] == 1
    assert report["counts"]["successful"] == 2
    assert report["counts"]["mobile_positive"] == 1
    assert report["counts"]["non_mobile_non_hosting_unverified"] == 1
    assert report["records"][0]["ip_api_network_evidence"] == "mobile"
    assert report["records"][0]["flags"] == [
        "ip_api_mobile_positive_not_reflected_by_iplocate"
    ]
    assert report["records"][1]["ip_api_network_evidence"] == (
        "non_mobile_non_hosting_unverified"
    )
    assert report["policy"]["automatic_reclassification"] == "NOT_AUTHORIZED"
    assert report["policy"]["residential_confirmation"] == "NOT_PROVIDED_BY_IP_API_FIELDS"
