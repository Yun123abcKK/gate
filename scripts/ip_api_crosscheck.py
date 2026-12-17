#!/usr/bin/env python3
"""One-shot, diagnostic-only cross-check using IP-API's free batch endpoint.

The free endpoint is HTTP-only and non-commercial. This script sends only public
VPN exit IP addresses (never credentials, node hosts, or SSTP URLs), makes one
batch request, and never retries or changes export eligibility.
"""

from __future__ import annotations

import ipaddress
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

API_URL = "http://ip-api.com/batch"
API_FIELDS = (
    "status,message,countryCode,isp,org,as,asname,mobile,proxy,hosting,query"
)
MAX_BATCH_SIZE = 100


def classify_ip_api_network(mobile: Any, hosting: Any) -> str:
    """Interpret only positive mobile/hosting evidence; false/false is not residential proof."""
    mobile_flag = mobile if isinstance(mobile, bool) else None
    hosting_flag = hosting if isinstance(hosting, bool) else None

    if mobile_flag is True and hosting_flag is True:
        return "conflicting_positive_flags"
    if hosting_flag is True:
        return "datacenter"
    if mobile_flag is True:
        return "mobile"
    if mobile_flag is False and hosting_flag is False:
        return "non_mobile_non_hosting_unverified"
    return "unknown"


def _safe_ip(value: Any) -> str | None:
    query = str(value or "").strip()
    try:
        address = ipaddress.ip_address(query)
    except ValueError:
        return None
    return query if address.is_global else None


def build_crosscheck_report(
    target_document: dict[str, Any],
    responses: list[dict[str, Any]],
    requested_at: str,
    rate_limit_remaining: str | None = None,
    rate_limit_ttl: str | None = None,
) -> dict[str, Any]:
    targets = target_document.get("targets")
    if not isinstance(targets, list):
        raise ValueError("ip-api-targets.json must contain a targets array")

    response_by_ip: dict[str, dict[str, Any]] = {}
    for item in responses:
        if not isinstance(item, dict):
            continue
        query = _safe_ip(item.get("query"))
        if query:
            response_by_ip[query] = item

    records: list[dict[str, Any]] = []
    counts = {
        "successful": 0,
        "failed_or_missing": 0,
        "mobile_positive": 0,
        "hosting_positive": 0,
        "proxy_positive": 0,
        "non_mobile_non_hosting_unverified": 0,
        "source_disagreements": 0,
    }
    country_summary: dict[str, dict[str, int]] = {}

    for target in targets:
        if not isinstance(target, dict):
            continue
        query = _safe_ip(target.get("query"))
        if not query:
            continue

        result = response_by_ip.get(query)
        api_status = str(result.get("status") or "missing") if result else "missing"
        api_mobile = result.get("mobile") if result and isinstance(result.get("mobile"), bool) else None
        api_hosting = result.get("hosting") if result and isinstance(result.get("hosting"), bool) else None
        api_proxy = result.get("proxy") if result and isinstance(result.get("proxy"), bool) else None
        api_type = classify_ip_api_network(api_mobile, api_hosting)

        current_type = str(target.get("iplocate_network_type") or "unknown")
        current_country = str(target.get("iplocate_country_code") or "").upper()
        api_country = str(result.get("countryCode") or "").upper() if result else ""
        flags: list[str] = []

        if api_status != "success":
            flags.append("ip_api_lookup_failed_or_missing")
            counts["failed_or_missing"] += 1
        else:
            counts["successful"] += 1
            if api_country and current_country and api_country != current_country:
                flags.append("country_code_disagreement")
            if api_mobile is True:
                counts["mobile_positive"] += 1
                if current_type != "mobile":
                    flags.append("ip_api_mobile_positive_not_reflected_by_iplocate")
            if api_mobile is True and api_hosting is True:
                flags.append("ip_api_mobile_and_hosting_both_true")
            elif api_mobile is False and current_type == "mobile":
                flags.append("iplocate_mobile_not_confirmed_by_ip_api")

            if api_hosting is True:
                counts["hosting_positive"] += 1
                if current_type != "datacenter":
                    flags.append("ip_api_hosting_positive_not_reflected_by_iplocate")
            elif api_hosting is False and current_type == "datacenter":
                flags.append("iplocate_datacenter_not_confirmed_by_ip_api")

            if api_proxy is True:
                counts["proxy_positive"] += 1
            if api_type == "non_mobile_non_hosting_unverified":
                counts["non_mobile_non_hosting_unverified"] += 1

        if any(flag != "ip_api_lookup_failed_or_missing" for flag in flags):
            counts["source_disagreements"] += 1

        country_summary.setdefault(
            current_country or "??",
            {
                "ips": 0,
                "api_success": 0,
                "mobile_positive": 0,
                "hosting_positive": 0,
                "proxy_positive": 0,
                "unverified_non_mobile_non_hosting": 0,
                "disagreements": 0,
            },
        )
        summary = country_summary[current_country or "??"]
        summary["ips"] += 1
        if api_status == "success":
            summary["api_success"] += 1
            summary["mobile_positive"] += int(api_mobile is True)
            summary["hosting_positive"] += int(api_hosting is True)
            summary["proxy_positive"] += int(api_proxy is True)
            summary["unverified_non_mobile_non_hosting"] += int(
                api_type == "non_mobile_non_hosting_unverified"
            )
            summary["disagreements"] += int(
                any(flag != "ip_api_lookup_failed_or_missing" for flag in flags)
            )

        records.append(
            {
                "query": query,
                "iplocate": {
                    "country_code": current_country or None,
                    "network_type": current_type,
                    "is_mobile": target.get("iplocate_is_mobile"),
                    "is_datacenter": target.get("iplocate_is_datacenter"),
                    "company_name": target.get("iplocate_company_name"),
                    "asn_org": target.get("iplocate_asn_org"),
                    "sample_latency_ms": target.get("sample_latency_ms"),
                },
                "ip_api": {
                    "status": api_status,
                    "country_code": api_country or None,
                    "isp": result.get("isp") if result else None,
                    "org": result.get("org") if result else None,
                    "as": result.get("as") if result else None,
                    "asname": result.get("asname") if result else None,
                    "mobile": api_mobile,
                    "hosting": api_hosting,
                    "proxy": api_proxy,
                    "message": result.get("message") if result else "No response for this IP",
                },
                "ip_api_network_evidence": api_type,
                "flags": flags,
            }
        )

    return {
        "schema_version": 1,
        "mode": "diagnostic_only",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "requested_at": requested_at,
        "source": "IP-API free batch endpoint",
        "request": {
            "method": "POST",
            "endpoint": API_URL,
            "transport": "HTTP (not encrypted)",
            "requests_sent": 1,
            "max_ips_per_batch": MAX_BATCH_SIZE,
            "target_ip_count": len(records),
            "rate_limit_remaining": rate_limit_remaining,
            "rate_limit_ttl_seconds": rate_limit_ttl,
            "free_endpoint_use": "non-commercial testing only",
        },
        "policy": {
            "residential_confirmation": "NOT_PROVIDED_BY_IP_API_FIELDS",
            "false_mobile_and_false_hosting_is_not_residential_proof": True,
            "proxy_flag_does_not_determine_access_network_type": True,
            "automatic_reclassification": "NOT_AUTHORIZED",
            "export_latency_hard_ceiling_ms": 1500,
            "publication": "NOT_RUN",
            "worker_deployment": "NOT_TOUCHED",
            "pages_deployment": "NOT_RUN",
        },
        "counts": counts,
        "country_summary": dict(sorted(country_summary.items())),
        "records": records,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# IP-API one-shot cross-check",
        "",
        f"- Requested: {report['requested_at']}",
        f"- Generated: {report['generated_at']}",
        f"- Targets: {report['request']['target_ip_count']}",
        "- Transport: HTTP only; public exit IPs only; no credentials or SSTP URLs sent",
        "- Usage: free endpoint, non-commercial testing only",
        "- Formal export latency hard ceiling: 1,500 ms (unchanged)",
        "- No automatic reclassification, publication, Pages deployment, or Worker deployment",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "| :--- | ---: |",
    ]
    for key, value in report["counts"].items():
        lines.append(f"| {key} | {value} |")

    lines.extend(
        [
            "",
            "## Per-IP comparison",
            "",
            "| Exit IP | Country | IPLocate type | IP-API mobile | IP-API hosting | IP-API proxy | IP-API evidence | Flags |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for item in report["records"]:
        api = item["ip_api"]
        lines.append(
            f"| {item['query']} | {item['iplocate']['country_code'] or '—'} "
            f"| {item['iplocate']['network_type']} | {api['mobile']} "
            f"| {api['hosting']} | {api['proxy']} "
            f"| {item['ip_api_network_evidence']} "
            f"| {', '.join(item['flags']) or '—'} |"
        )

    lines.extend(
        [
            "",
            "## Interpretation guardrails",
            "",
            "- mobile=true is positive evidence of a mobile connection, not proof of a particular radio access technology.",
            "- hosting=true is positive evidence of hosting/data-center infrastructure.",
            "- mobile=false and hosting=false does not prove residential broadband.",
            "- proxy=true describes proxy/VPN/Tor anonymity, not whether the access network is residential or mobile.",
            "- Source disagreements are review flags only; they do not change subscription eligibility.",
            "",
        ]
    )
    return "\n".join(lines)


def write_failure(output_dir: Path, requested_at: str, message: str, status_code: int | None = None) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    document = {
        "schema_version": 1,
        "mode": "diagnostic_only",
        "requested_at": requested_at,
        "source": "IP-API free batch endpoint",
        "status": "unavailable",
        "http_status": status_code,
        "error": message[:1000],
        "automatic_reclassification": "NOT_AUTHORIZED",
        "publication": "NOT_RUN",
        "worker_deployment": "NOT_TOUCHED",
        "pages_deployment": "NOT_RUN",
    }
    (output_dir / "ip-api-crosscheck-error.json").write_text(
        json.dumps(document, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def main() -> int:
    output_dir = Path("diagnostics")
    targets_path = output_dir / "ip-api-targets.json"
    if not targets_path.is_file():
        print("FAIL: diagnostics/ip-api-targets.json is missing", file=sys.stderr)
        return 2

    target_document = json.loads(targets_path.read_text(encoding="utf-8"))
    targets = target_document.get("targets")
    if not isinstance(targets, list) or not targets:
        print("FAIL: no public target-country exit IPs to query", file=sys.stderr)
        return 2

    ips: list[str] = []
    for item in targets:
        if not isinstance(item, dict):
            raise SystemExit("FAIL: invalid target record")
        query = _safe_ip(item.get("query"))
        if not query:
            raise SystemExit("FAIL: target list contains a non-public or invalid IP")
        if query not in ips:
            ips.append(query)

    if len(ips) > MAX_BATCH_SIZE:
        raise SystemExit(f"FAIL: {len(ips)} targets exceeds the single-batch limit of {MAX_BATCH_SIZE}")

    requested_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    try:
        response = requests.post(
            API_URL,
            params={"fields": API_FIELDS},
            json=ips,
            timeout=(5, 30),
        )
    except requests.RequestException as exc:
        write_failure(output_dir, requested_at, f"{type(exc).__name__}: {exc}")
        print(f"FAIL: IP-API request failed: {type(exc).__name__}", file=sys.stderr)
        return 1

    if response.status_code != 200:
        write_failure(
            output_dir,
            requested_at,
            f"IP-API returned HTTP {response.status_code}; no retry was attempted",
            response.status_code,
        )
        print(
            f"FAIL: IP-API returned HTTP {response.status_code}; no retry was attempted",
            file=sys.stderr,
        )
        return 1

    try:
        payload = response.json()
    except ValueError:
        write_failure(output_dir, requested_at, "IP-API returned invalid JSON", response.status_code)
        print("FAIL: IP-API returned invalid JSON", file=sys.stderr)
        return 1

    if not isinstance(payload, list):
        write_failure(output_dir, requested_at, "IP-API batch response was not a JSON array", response.status_code)
        print("FAIL: IP-API batch response was not a JSON array", file=sys.stderr)
        return 1

    (output_dir / "ip-api-raw.json").write_text(
        json.dumps(
            {
                "requested_at": requested_at,
                "http_status": response.status_code,
                "x_rl": response.headers.get("X-Rl"),
                "x_ttl": response.headers.get("X-Ttl"),
                "responses": payload,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    report = build_crosscheck_report(
        target_document,
        payload,
        requested_at,
        response.headers.get("X-Rl"),
        response.headers.get("X-Ttl"),
    )
    (output_dir / "ip-api-crosscheck.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (output_dir / "ip-api-crosscheck.md").write_text(
        render_markdown(report) + "\n",
        encoding="utf-8",
    )

    counts = report["counts"]
    print(
        "PASS: one IP-API batch request completed; "
        f"targets={report['request']['target_ip_count']}, "
        f"successful={counts['successful']}, "
        f"failed_or_missing={counts['failed_or_missing']}, "
        f"mobile_positive={counts['mobile_positive']}, "
        f"hosting_positive={counts['hosting_positive']}, "
        f"source_disagreements={counts['source_disagreements']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
