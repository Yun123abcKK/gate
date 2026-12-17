# Provider Lab — offline-first multi-provider test framework

## Purpose

Add a separate, provider-neutral test pipeline before creating URnetwork, Windscribe, or other provider accounts. The first stage is deliberately offline: it proves candidate normalization, country/type/latency filtering, relay selection, reporting, and CI artifact handling without contacting a VPN service.

## Existing production boundary

- .github/workflows/check.yml remains the existing VPN Gate workflow. Its schedule, Cloudflare Worker calls, GitHub Pages publication, and current subscription are not changed by this feature.
- GATE-R2 remains in its existing Draft PR. This change does not merge it, alter its branch, deploy a Worker, or publish a subscription. PR #2's current candidate hard export latency ceiling is 1500 ms; it remains Draft and requires separate Owner approval before any merge.
- .github/workflows/provider-lab.yml is a separate manual/PR validation workflow. It has read-only repository permissions and does not use provider secrets.

## Current test policy

The simulation mirrors the current GATE-R2 candidate policy:

- Exit country allowlist: HK, JP, SG, US.
- Residential first; mobile is allowed as a supplement.
- Datacenter and unknown network types are excluded.
- Hard export latency ceiling: 1500 ms. The boundary is inclusive (1500 ms accepted; 1501 ms rejected). Diagnostic thresholds never change export eligibility.
- At least two different relay hostnames are required for each accepted candidate. Two ports on the same hostname count as one relay.
- Per country: up to 8 residential and 4 mobile candidates.

Distinct relay hostnames are a configuration check only; they do not prove physical or routing-path independence. That requires later live measurement.

## Provider readiness

| Provider | Current state | Integration direction |
| --- | --- | --- |
| VPN Gate | Existing pipeline | Keep using the current workflow; not re-run by this simulator |
| URnetwork | Awaiting user account | Review the account's permitted HTTPS hosted-proxy path before implementing its adapter |
| Windscribe | Awaiting user account | Review the official Linux client and supported local proxy-gateway path |
| Fixture | Ready | Synthetic records for deterministic offline tests |

No undocumented provider API is called by this stage. Provider-specific code will be added one provider at a time after account setup, official documentation review, and credential handling approval.

## Run locally

    python -m provider_lab --mode simulate --output provider-lab-report.json
    pytest -q tests/test_provider_lab.py
    ruff check provider_lab tests/test_provider_lab.py

## Run on GitHub

Open Actions → Provider Lab Offline Simulation → Run workflow. The workflow creates a short-lived provider-lab-offline-report artifact. It does not deploy GitHub Pages, call the Cloudflare Worker, write nodes.txt, or modify the current subscription.

The fixture records are synthetic and are not real VPN nodes, real IP addresses, or evidence of live provider quality.

## Next stages

1. Finish and verify the offline workflow.
2. Verify the existing EdgeTunnel `/admin/check` runtime before creating provider accounts. The current source expects `request.fetcher.connect`, which must be confirmed in the deployed Worker.
3. Create provider accounts only after the user is ready.
4. Review official terms and integration documentation for one provider at a time.
5. Implement the provider adapter and secret handling without putting credentials in source, logs, or artifacts.
6. Run a no-publish live test and inspect the actual exit IP, ASN, network type, country, latency, stability, and two relay hostnames.
7. Obtain explicit approval before any production subscription or Worker change.
