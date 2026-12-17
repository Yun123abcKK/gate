import json

from provider_lab.engine import (
    Candidate,
    apply_country_caps,
    evaluate_candidate,
    run_simulation,
)


def test_offline_simulation_applies_the_expected_policy():
    report = run_simulation()

    assert report["mode"] == "offline_simulation"
    assert report["policy"]["allowed_countries"] == ["HK", "JP", "SG", "US"]
    assert report["policy"]["max_export_latency_ms"] == 6000.0
    assert report["policy"]["required_distinct_relay_hostnames"] == 2
    assert report["summary"]["discovered"] == 8
    assert report["summary"]["accepted"] == 3
    assert report["summary"]["rejected"] == 5

    accepted = report["accepted_candidates"]
    assert {item["candidate_id"] for item in accepted} == {
        "fixture-hk-res-01",
        "fixture-jp-mobile-01",
        "fixture-jp-res-boundary-01",
    }
    assert all(len(item["relay_hosts"]) == 2 for item in accepted)
    assert all(len(set(item["relay_hosts"])) == 2 for item in accepted)


def test_datacenter_unknown_wrong_country_and_slow_nodes_are_rejected():
    report = run_simulation()
    rejected = {
        item["candidate_id"]: set(item["reasons"])
        for item in report["rejected_candidates"]
    }

    assert "network_type_not_allowed" in rejected["fixture-sg-dc-01"]
    assert "network_type_not_allowed" in rejected["fixture-us-unknown-01"]
    assert "latency_over_limit" in rejected["fixture-us-slow-01"]
    assert "country_not_allowed" in rejected["fixture-de-res-01"]
    assert "fewer_than_two_distinct_relays" in rejected["fixture-hk-one-relay-01"]


def test_two_ports_on_one_relay_hostname_do_not_count_as_two_relays():
    candidate = Candidate(
        "fixture",
        "same-host-two-ports",
        "HK",
        "residential",
        100,
        ("relay.example.invalid:443", "relay.example.invalid:8443"),
    )

    decision = evaluate_candidate(candidate)

    assert not decision.accepted
    assert decision.reasons == ("fewer_than_two_distinct_relays",)


def test_latency_ceiling_is_inclusive():
    candidate = Candidate(
        "fixture",
        "latency-boundary",
        "JP",
        "residential",
        6000,
        ("relay-a.example.invalid", "relay-b.example.invalid"),
    )

    assert evaluate_candidate(candidate).accepted


def test_residential_candidates_are_selected_before_mobile_and_country_caps_apply():
    candidates = [
        Candidate(
            "fixture",
            f"hk-res-{index:02d}",
            "HK",
            "residential",
            float(index),
            ("relay-a.example.invalid", "relay-b.example.invalid"),
        )
        for index in range(9)
    ]
    candidates.extend(
        Candidate(
            "fixture",
            f"hk-mobile-{index:02d}",
            "HK",
            "mobile",
            float(index),
            ("relay-a.example.invalid", "relay-b.example.invalid"),
        )
        for index in range(5)
    )

    evaluated = [evaluate_candidate(candidate) for candidate in candidates]
    accepted, rejected = apply_country_caps(evaluated)

    assert sum(item.candidate.network_type == "residential" for item in accepted) == 8
    assert sum(item.candidate.network_type == "mobile" for item in accepted) == 4
    assert accepted[0].candidate.network_type == "residential"
    assert accepted[-1].candidate.network_type == "mobile"
    assert len(rejected) == 2
    assert all(item.reasons == ("country_type_cap_exceeded",) for item in rejected)


def test_provider_accounts_are_not_required_for_the_offline_simulation():
    report = run_simulation()
    providers = {item["provider_id"]: item for item in report["providers"]}

    assert providers["vpngate"]["status"] == "existing_pipeline"
    assert providers["urnetwork"]["status"] == "awaiting_user_account"
    assert providers["windscribe"]["status"] == "awaiting_user_account"
    assert report["safety"] == {
        "network_requests_made": False,
        "provider_credentials_read": False,
        "cloudflare_worker_called": False,
        "subscription_written": False,
        "github_pages_deployed": False,
    }


def test_cli_writes_a_json_report(tmp_path):
    from provider_lab.engine import main

    output = tmp_path / "reports" / "provider-lab-report.json"

    assert main(["--mode", "simulate", "--output", str(output)]) == 0
    report = json.loads(output.read_text(encoding="utf-8"))

    assert report["summary"]["accepted"] == 3
