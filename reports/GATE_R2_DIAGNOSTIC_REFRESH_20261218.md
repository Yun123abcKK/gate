# GATE-R2 Diagnostic Refresh — 2026-12-18

## Provenance

- GitHub Actions run: https://github.com/Yun123abcKK/gate/actions/runs/50151684084
- Run ID: `50151684084`
- Result: `success`
- Workflow commit: `d44772bff825b03d01fb7e5bdc3fa7bbcb67189f`
- Scanner source base: `a06e93f99998a865f6012c7b8a904f256319294e`
- Artifact ID: `17161871318`
- Artifact SHA256: `7d6c00a01cee8b5e3d31da627eb883e095c53f4bb5383aaa2cdbb35459633edb`

The scan was run on an isolated diagnostic branch. It did not modify `main`, PR #2, PR #4, Cloudflare, Pages, KV, or the public subscription.

## Execution contract

- Diagnostic-only mode.
- Maximum 288 candidate nodes; exactly 288 were checked.
- Concurrency 4; per-node timeout 25 seconds; retries 0.
- Existing Gate Worker only.
- Worker request budget: 288.
- IP-API was NOT called. The scanner generated a local IP-API target-list file as a diagnostic side effect; the workflow removed it before artifact upload.
- Formal export latency hard ceiling: 1,500 ms, unchanged.
- 2,000 ms and 2,500 ms are diagnostic-only thresholds.
- Subscription publication: NOT RUN.
- GitHub Pages deployment: NOT RUN.
- Cloudflare Worker deployment: NOT TOUCHED.
- `public/`: unchanged; workflow assertion passed.

## Run summary

- Raw VPN Gate rows: 380.
- Parsed SSTP rows: 338.
- Deduplicated unique candidates: 316.
- Checked: 288 (28 deduplicated candidates were outside this run's approved cap).
- Successful: 137.
- Failed: 151.
- Success ratio: 47.57%.
- Worker errors: 0.
- Worker requests: 288 (about 0.29% of the stated 100,000 daily request budget).
- Runtime: 341.2 seconds.
- Successful nodes missing exit metadata: 0.
- Successful nodes missing country metadata: 0.

## Exit distribution

| Exit country | Successful node records | Unique exit IPs |
|---|---:|---:|
| Japan (JP) | 84 | 54 |
| United States (US) | 1 | 1 |
| Hong Kong (HK) | 0 | 0 |
| Singapore (SG) | 0 | 0 |

Other successful exit countries outside the target allowlist: KR 45, TH 4, AE 1, GE 1, UA 1.

## Target-country network classifications

Counts below are successful node records, not unique IP counts.

| Country | Residential | Mobile | Datacenter | Unknown | Fastest latency |
|---|---:|---:|---:|---:|---:|
| JP | 6 | 0 | 41 | 37 | 1,757 ms |
| US | 0 | 0 | 1 | 0 | 3,649 ms |

There were no mobile-positive exits. SoftBank Mobile / NTT DOCOMO BUSINESS keyword review flags did not provide positive per-IP mobile evidence; those records remain Unknown.

## Latency thresholds — diagnostic only

| Threshold | All records (unique IPs) | Residential | Mobile | Datacenter | Unknown |
|---|---:|---:|---:|---:|---:|
| <=1,500 ms | 0 (0) | 0 (0) | 0 (0) | 0 (0) | 0 (0) |
| <=2,000 ms | 4 (4) | 0 (0) | 0 (0) | 0 (0) | 4 (4) |
| <=2,500 ms | 29 (24) | 1 (1) | 0 (0) | 13 (8) | 15 (15) |

The fastest residential node record was 2,070 ms. It is not export-eligible under the frozen 1,500 ms rule. There were zero export-eligible nodes in this run.

## Decision

1. Do not add any node from this run to the public subscription.
2. Do not relax the 1,500 ms hard ceiling.
3. Keep mobile candidates Unknown unless a positive per-IP mobile signal exists.
4. Do not begin URnetwork integration yet.
5. The remaining 28 deduplicated candidates were not checked because this run was capped at 288. A separate approval is required before scanning them.
6. A production KV canary or EdgeTunnel subscription write was not authorized by this scan and was not performed.

## CI and repository isolation

- Diagnostic workflow: PASS.
- Repository CI on the isolated branch: PASS.
- `main` remains `31d95cb821060656b9e6aa8e2d605fca793edf64`.
- PR #2 remains OPEN / DRAFT / NOT MERGED.
- PR #4 remains OPEN / DRAFT / NOT MERGED.
