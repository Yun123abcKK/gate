from __future__ import annotations

import argparse
import json
import math
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

ALLOWED_COUNTRIES = frozenset({"HK", "JP", "SG", "US"})
ALLOWED_NETWORK_TYPES = frozenset({"residential", "mobile"})
KNOWN_NETWORK_TYPES = frozenset({"residential", "mobile", "datacenter", "unknown"})
DEFAULT_MAX_LATENCY_MS = 1500.0
MAX_RESIDENTIAL_PER_COUNTRY = 8
MAX_MOBILE_PER_COUNTRY = 4
REQUIRED_RELAY_COUNT = 2

PROVIDER_CATALOG = (
    {
        "provider_id": "vpngate",
        "status": "existing_pipeline",
        "credentials_required": False,
        "invoked_by_this_workflow": False,
        "note": "Existing VPN Gate workflow is preserved and runs independently.",
    },
    {
        "provider_id": "urnetwork",
        "status": "awaiting_user_account",
        "credentials_required": True,
        "invoked_by_this_workflow": False,
        "note": "Adapter is intentionally inactive until account setup and official integration review.",
    },
    {
        "provider_id": "windscribe",
        "status": "awaiting_user_account",
        "credentials_required": True,
        "invoked_by_this_workflow": False,
        "note": "Adapter is intentionally inactive until account setup and official client review.",
    },
    {
        "provider_id": "fixture",
        "status": "offline_simulation_only",
        "credentials_required": False,
        "invoked_by_this_workflow": True,
        "note": "Synthetic candidates validate the pipeline without network access.",
    },
)


@dataclass(frozen=True)
class Candidate:
    provider_id: str
    candidate_id: str
    country_code: str
    network_type: str
    latency_ms: float | None
    relay_hosts: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.provider_id or not self.candidate_id:
            raise ValueError("provider_id and candidate_id are required")
        if self.network_type not in KNOWN_NETWORK_TYPES:
            raise ValueError(f"unsupported network_type: {self.network_type}")
        if self.latency_ms is not None:
            if not math.isfinite(self.latency_ms) or self.latency_ms < 0:
                raise ValueError("latency_ms must be a finite non-negative number")


@dataclass(frozen=True)
class Decision:
    candidate: Candidate
    accepted: bool
    reasons: tuple[str, ...]
    selected_relays: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "provider_id": self.candidate.provider_id,
            "candidate_id": self.candidate.candidate_id,
            "country_code": self.candidate.country_code.upper(),
            "network_type": self.candidate.network_type,
            "latency_ms": self.candidate.latency_ms,
            "accepted": self.accepted,
            "reasons": list(self.reasons),
            "relay_hosts": list(self.selected_relays),
        }


def normalize_relay_hosts(hosts: Iterable[str]) -> tuple[str, ...]:
    """Deduplicate relay hostnames; different ports on one host count as one relay."""
    normalized: list[str] = []
    seen: set[str] = set()
    for value in hosts:
        host = value.strip().lower().rstrip(".")
        if "://" in host:
            host = host.split("://", 1)[1].split("/", 1)[0]
        if host.startswith("[") and "]" in host:
            host = host[1 : host.index("]")]
        elif host.count(":") == 1:
            host = host.rsplit(":", 1)[0]
        if host and host not in seen:
            seen.add(host)
            normalized.append(host)
    return tuple(normalized)


def evaluate_candidate(
    candidate: Candidate,
    max_latency_ms: float = DEFAULT_MAX_LATENCY_MS,
) -> Decision:
    if (
        not math.isfinite(max_latency_ms)
        or max_latency_ms < 0
        or max_latency_ms > DEFAULT_MAX_LATENCY_MS
    ):
        raise ValueError("max_latency_ms must be finite and between 0 and the 1500 ms hard ceiling")
    reasons: list[str] = []
    country_code = candidate.country_code.strip().upper()
    network_type = candidate.network_type.strip().lower()

    if country_code not in ALLOWED_COUNTRIES:
        reasons.append("country_not_allowed")
    if network_type not in ALLOWED_NETWORK_TYPES:
        reasons.append("network_type_not_allowed")
    if candidate.latency_ms is None:
        reasons.append("latency_missing")
    elif candidate.latency_ms > max_latency_ms:
        reasons.append("latency_over_limit")

    relays = normalize_relay_hosts(candidate.relay_hosts)
    if len(relays) < REQUIRED_RELAY_COUNT:
        reasons.append("fewer_than_two_distinct_relays")

    accepted = not reasons
    return Decision(
        candidate=candidate,
        accepted=accepted,
        reasons=tuple(reasons),
        selected_relays=relays[:REQUIRED_RELAY_COUNT] if accepted else (),
    )


def apply_country_caps(
    decisions: Iterable[Decision],
    max_residential_per_country: int = MAX_RESIDENTIAL_PER_COUNTRY,
    max_mobile_per_country: int = MAX_MOBILE_PER_COUNTRY,
) -> tuple[list[Decision], list[Decision]]:
    """Keep residential candidates first, then mobile, within Owner-approved caps."""
    if not 0 <= max_residential_per_country <= MAX_RESIDENTIAL_PER_COUNTRY:
        raise ValueError("residential cap cannot exceed 8 per country")
    if not 0 <= max_mobile_per_country <= MAX_MOBILE_PER_COUNTRY:
        raise ValueError("mobile cap cannot exceed 4 per country")
    accepted = [item for item in decisions if item.accepted]
    rejected = [item for item in decisions if not item.accepted]
    network_order = {"residential": 0, "mobile": 1}
    accepted.sort(
        key=lambda item: (
            item.candidate.country_code.upper(),
            network_order.get(item.candidate.network_type, 9),
            item.candidate.latency_ms if item.candidate.latency_ms is not None else math.inf,
            item.candidate.candidate_id,
        )
    )

    caps = {
        "residential": max_residential_per_country,
        "mobile": max_mobile_per_country,
    }
    counts: Counter[tuple[str, str]] = Counter()
    selected: list[Decision] = []
    for item in accepted:
        key = (item.candidate.country_code.upper(), item.candidate.network_type)
        if counts[key] >= caps[item.candidate.network_type]:
            rejected.append(
                Decision(
                    candidate=item.candidate,
                    accepted=False,
                    reasons=("country_type_cap_exceeded",),
                    selected_relays=(),
                )
            )
            continue
        counts[key] += 1
        selected.append(item)
    return selected, rejected


def fixture_candidates() -> list[Candidate]:
    """Return synthetic TEST-only records; no real endpoint is contacted."""
    relay_pair = ("relay-a.example.invalid", "relay-b.example.invalid")
    return [
        Candidate("fixture", "fixture-hk-res-01", "HK", "residential", 120, relay_pair),
        Candidate("fixture", "fixture-jp-mobile-01", "JP", "mobile", 380, relay_pair),
        Candidate("fixture", "fixture-sg-dc-01", "SG", "datacenter", 80, relay_pair),
        Candidate("fixture", "fixture-us-unknown-01", "US", "unknown", 140, relay_pair),
        Candidate("fixture", "fixture-us-slow-01", "US", "residential", 1501, relay_pair),
        Candidate("fixture", "fixture-de-res-01", "DE", "residential", 110, relay_pair),
        Candidate("fixture", "fixture-jp-res-boundary-01", "JP", "residential", 1500, relay_pair),
        Candidate(
            "fixture",
            "fixture-hk-one-relay-01",
            "HK",
            "residential",
            200,
            ("relay-a.example.invalid",),
        ),
    ]


def run_simulation() -> dict[str, object]:
    candidates = fixture_candidates()
    evaluated = [evaluate_candidate(candidate) for candidate in candidates]
    accepted, rejected = apply_country_caps(evaluated)
    rejection_reasons: Counter[str] = Counter(
        reason for decision in rejected for reason in decision.reasons
    )

    return {
        "schema_version": 1,
        "mode": "offline_simulation",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "policy": {
            "allowed_countries": sorted(ALLOWED_COUNTRIES),
            "allowed_network_types": ["residential", "mobile"],
            "excluded_network_types": ["datacenter", "unknown"],
            "residential_first": True,
            "max_export_latency_ms": DEFAULT_MAX_LATENCY_MS,
            "max_residential_per_country": MAX_RESIDENTIAL_PER_COUNTRY,
            "max_mobile_per_country": MAX_MOBILE_PER_COUNTRY,
            "required_distinct_relay_hostnames": REQUIRED_RELAY_COUNT,
        },
        "providers": [dict(item) for item in PROVIDER_CATALOG],
        "summary": {
            "discovered": len(candidates),
            "accepted": len(accepted),
            "rejected": len(rejected),
            "rejection_reasons": dict(sorted(rejection_reasons.items())),
        },
        "accepted_candidates": [item.to_dict() for item in accepted],
        "rejected_candidates": [item.to_dict() for item in rejected],
        "safety": {
            "network_requests_made": False,
            "provider_credentials_read": False,
            "cloudflare_worker_called": False,
            "subscription_written": False,
            "github_pages_deployed": False,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the offline provider-lab simulation.")
    parser.add_argument("--mode", choices=("simulate",), default="simulate")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("provider-lab-report.json"),
        help="Path for the local simulation report.",
    )
    args = parser.parse_args(argv)

    report = run_simulation()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    summary = report["summary"]
    print(
        "Provider Lab simulation: "
        f"discovered={summary['discovered']} "
        f"accepted={summary['accepted']} "
        f"rejected={summary['rejected']}"
    )
    print(f"Report: {args.output}")
    return 0
