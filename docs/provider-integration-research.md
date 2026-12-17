# Provider integration research and safe test plan

Research date: 2026-12-18

## Scope and non-goals

This is a test-only integration plan for the existing EdgeTunnel + GitHub Actions + Cloudflare resources. It does not create accounts, read credentials, call provider APIs, change the production Worker/Pages, publish a new subscription, add a server, or merge GATE-R2.

Existing resources to preserve:

- EdgeTunnel Pages/project: \`541001\`, custom domain \`541001.xyz\`, KV \`541001\`.
- Existing EdgeTunnel Worker deployment: version shown by the user as \`v2.1.20261215150914\`.
- Existing Gate repository: \`Yun123abcKK/gate\`.
- Existing Gate probe Worker: \`check-socks5-test.ganlouta.workers.dev\`; the Gate workflow calls its \`/check?sstp=vpn:vpn@\` route.
- Existing GitHub Actions secret: \`DOMAIN\`.
- Existing GATE-R2 PR #2 stays Draft. This research document does not authorize merging it or changing production; any merge requires separate explicit Owner approval. The 1,500 ms export hard ceiling remains frozen.

## 1. EdgeTunnel integration is present in upstream source, but the deployed runtime still needs a live check

The upstream \`cmliu/edgetunnel\` \`_worker.js\` source at commit \`fc736822f42c8fe3ce400ae6c638471fdcf459c6\` contains:

1. An authenticated \`/admin/check\` route. It accepts one of \`socks5\`, \`http\`, \`https\`, \`turn\`, or \`sstp\` as a query parameter.
2. The check opens a tunnel to \`cloudflare.com:443\`, requests \`/cdn-cgi/trace\`, and returns JSON with \`success\`, \`proxy\`, \`ip\`, \`loc\`, and \`responseTime\`.
3. The route calls \`request.fetcher.connect(options)\` through a helper. If \`request.fetcher.connect\` is absent, the helper throws \`request.fetcher.connect unavailable\`.
4. The subscription parser recognizes a remark suffix such as \`$https://host:port\` (as well as \`$sstp://...\`) and converts it into an EdgeTunnel \`/video/\` chained-proxy path.

The user's screenshot version string matches the source's \`Version = '2026-12-15 15:09:14'\` marker. This is strong source correspondence, not proof that the deployed runtime successfully executes the route.

**Runtime concern:** Cloudflare's standard Request documentation lists the supported incoming Request extensions, but does not document a \`request.fetcher\` property. Cloudflare documents outbound TCP through \`connect()\` from \`cloudflare:sockets\`. Therefore, do not assume \`request.fetcher.connect\` works merely because it exists in upstream source. The deployed \`/admin/check\` route must be tested first.

The \`/admin/check\` response reports exit IP, country/colo code and response time; it does not itself report ASN, ISP, residential/mobile classification. Those require a separate IP-intelligence step.

### Required EdgeTunnel preflight

1. Sign in to the existing \`https://541001.xyz/admin\` page in the user's browser.
2. Use one currently known-good SSTP endpoint from the existing Gate subscription against \`/admin/check?sstp=...\`.
3. Record the returned JSON without sharing any admin password or session cookie.
4. Pass only if \`success=true\`, the returned IP/location are present, and response time is finite.
5. If the response says \`request.fetcher.connect unavailable\`, stop. Do not register providers or change the production Worker while the transport path is unresolved.

The existing Gate \`/check?sstp=...\` test is a different Worker path and does not prove that EdgeTunnel's \`request.fetcher.connect\` route works.

## 2. URnetwork: best fit for a hosted HTTPS upstream, with strict free-plan limits

Official URnetwork documentation describes hosted HTTPS proxies that can be used by ordinary HTTP clients such as curl, Python requests, and Node. The HTTPS proxy URL is of the form:

\`https://<token>.<host>:<port>\`

The token is embedded in the hostname and is the proxy credential. Anyone with the URL can use the proxy and consume the account's data. Removing the proxy invalidates the token.

Current free-plan facts documented by URnetwork:

- 30 GiB of data per day.
- One active hosted proxy.
- Five new proxy creations per minute.
- HTTPS hosted proxies are available on every plan.
- SOCKS5 and WireGuard are Pro features.
- Unique-exit IP and residential-only exit selection are Pro features.

Consequences for this project:

- Use HTTPS only; do not build the free adapter around SOCKS5 or WireGuard.
- The free plan's one-active-proxy limit means country tests must be sequential: create/select one country, test it, remove that client, then test the next country. Do not promise four simultaneous country proxies.
- A free hosted proxy is not guaranteed to be residential-only. URnetwork describes the provider network as mostly home connections, but the free plan does not expose the Pro residential-only exit lock or unique-exit feature. Measure the actual exit IP/ASN and classify it; never label every URnetwork exit as residential.
- The location list is dynamic. After account setup, query provider locations and select the exact country-level result; do not assume HK, JP, SG and US all have active providers at test time.

Official API path:

1. A signed-in user creates a short-lived auth code or an API key.
2. The auth code is short-lived and limited-use; the JWT returned by it expires with the session that created the code.
3. For ongoing GitHub automation, prefer a revocable long-lived API key beginning \`urn_\`, created through the official account API. Store it only as a GitHub Actions secret such as \`URNETWORK_API_KEY\`.
4. Find a country-level location with \`POST /network/find-provider-locations\`.
5. Create the hosted proxy with \`POST /network/auth-client\`, using \`proxy_config\` and \`initial_device_state.location.connect_location_id.location_id\`.
6. Keep the returned \`client_id\` for cleanup. Remove it through \`POST /network/remove-client\` when the test finishes.

The API may return HTTP 200 with an \`error\` object for plan limits; the adapter must inspect the JSON body and must not retry a plan-limit error in a loop.

**Credential and publication rule:** Never commit the proxy URL, token, API key or auth code. Never write a URnetwork URL into the public GitHub Pages \`nodes.txt\` or a public Actions artifact. The EdgeTunnel \`/video/\` path encoder in upstream source is XOR plus Base64 obfuscation, not cryptographic encryption; it does not make a raw URL safe to publish in a public source subscription. Use a short-lived proxy for the manual EdgeTunnel test and revoke it afterward.

For a direct GitHub-runner probe, \`lock_caller_ip\` can restrict a temporary proxy to the runner's caller IP. That restriction is not appropriate if the subsequent probe is performed from the Cloudflare EdgeTunnel Worker instead, because that request originates from a different network. Choose one test path and do not silently mix the two.

## 3. Windscribe: useful secondary egress test, not a hosted residential node

Windscribe's current official free-plan information states:

- 2 GB per month without email confirmation.
- 10 GB per month after confirming an email address.
- Ten free countries, including Hong Kong and the United States; the published list does not include Japan or Singapore.
- The free plan can use the Linux CLI.

Windscribe provides a Linux CLI-only build for headless machines. The supported commands include \`windscribe-cli login\`, \`connect\`, \`status\`, and \`locations\`. Its Linux CLI configuration supports a local proxy-sharing gateway with HTTP or SOCKS mode and a \`ShareProxyGatewayWhileConnected\` switch. Authentication is enabled by default in current configuration.

Important limitations:

- The proxy gateway is a local service bound to the machine's primary interface IPv4 address, not a provider-hosted proxy endpoint.
- A GitHub-hosted runner is temporary; a gateway started there exists only during that job and is not a stable public EdgeTunnel upstream.
- CLI login can require 2FA or a CAPTCHA. The official CLI guidance says a CAPTCHA requires a terminal; an unattended runner must stop rather than loop or attempt to bypass it.
- Recent public issue #274 reported SOCKS proxy-gateway problems in a Linux VM/LXC setup, with HTTP working in the reporter's test. This is one report, not proof that SOCKS always fails. Test HTTP first if/when an account exists.
- Windscribe free exits should be classified from measured IP/ASN data. Do not assume they are residential or mobile.

Conclusion: keep Windscribe as an optional secondary provider for controlled CLI egress tests. Do not count it as a stable residential source or publish its local gateway as a node.

## 4. Output compatibility and architecture

The current Gate \`nodes.txt\` format is SSTP-oriented. EdgeTunnel's upstream subscription parser can interpret a \`$https://...\` chain suffix, so the protocol family is compatible at the EdgeTunnel parser layer. However:

- The public Gate Pages subscription must not carry a live URnetwork token.
- The EdgeTunnel source-level parser support is not a live runtime pass.
- The EdgeTunnel admin check provides connectivity/IP/location/latency, while ASN and residential/mobile classification need a separate IP-intelligence source.
- The current Gate probe Worker is already used for SSTP checks; do not assume its existing \`/check\` route accepts URnetwork HTTPS URLs.

Recommended staged design:

1. **Preflight:** verify existing EdgeTunnel \`/admin/check\` with an existing SSTP node. No provider account, code change, or deployment.
2. **URnetwork manual proof:** after the user creates an account, create one temporary HTTPS proxy for one country, test it through EdgeTunnel \`/admin/check?https=...\`, record the redacted result, and remove the proxy.
3. **URnetwork automation:** only after the manual proof passes, implement a GitHub Actions adapter using \`URNETWORK_API_KEY\`, a country-level location lookup, one active HTTPS proxy at a time, IP/ASN classification, and guaranteed cleanup. No token in logs or artifacts.
4. **Windscribe proof:** after a separate user decision to create an account, test the headless CLI and authenticated HTTP proxy gateway in an isolated job. Treat it as test-only egress, not a persistent public node.
5. **Other free providers:** add only when they have a documented, automatable protocol compatible with EdgeTunnel and a sustainable free allowance. Keep residential/mobile/datacenter/unknown classification based on observed exit data.

## 5. Frozen boundaries

- No new VPS, Oracle VM, server, Worker, or Pages project.
- Do not change the existing EdgeTunnel production Worker, Pages project, KV, or old subscription.
- Do not merge GATE-R2 PR #2.
- Do not rebuild \`tcp-socket-probe\`.
- Do not publish provider credentials or a provider proxy URL.
- Any production Worker, Pages, subscription, or main-branch policy change requires separate explicit approval.

## Sources

- URnetwork hosted proxies: https://ur.io/docs/hosted-proxies
- URnetwork plans: https://ur.io/products
- URnetwork developer/API skill: https://github.com/urnetwork/skill/blob/main/SKILL.md
- URnetwork API specification: https://github.com/urnetwork/connect/blob/main/api/bringyour.yml
- Windscribe free plan: https://windscribe.com/features/use-for-free
- Windscribe Linux headless CLI: https://windscribe.com/knowledge-base/articles/how-to-use-windscribe-on-linux-cli-and-headless
- Windscribe Linux CLI configuration: https://github.com/Windscribe/Desktop-App/wiki/Linux-CLI-configuration-file-reference
- Windscribe proxy-gateway issue #274: https://github.com/Windscribe/Desktop-App/issues/274
- EdgeTunnel upstream source: https://github.com/cmliu/edgetunnel/blob/fc736822f42c8fe3ce400ae6c638471fdcf459c6/_worker.js
- Cloudflare Request API: https://developers.cloudflare.com/workers/runtime-apis/request/
- Cloudflare Worker protocols and outbound TCP: https://developers.cloudflare.com/workers/reference/protocols/


## 6. Cloudflare live inventory — read-only verification on 2026-12-18

The connected Cloudflare account was inspected read-only. No Worker, Pages, KV, secret, route, or deployment was changed.

### Pages project 541001

- Project name: 541001.
- Production branch metadata: main.
- Custom domain 541001.xyz: active.
- Latest production deployment: 29737789-ad8f-4024-b90e-c92cbeb30b3e.
- Deployment created: 2026-12-16T16:46:59Z; deployment stage: success.
- Deployment trigger: ad_hoc.
- Deployment metadata has an empty commit hash and no Git source configuration was returned.
- The Pages deployment API did not provide a verifiable source bundle hash. Its functions metadata was null; this alone does not prove that no advanced-mode _worker.js was bundled.

**Consequence:** the Pages project and domain are confirmed active, but the exact deployed source bytes are not proven to match the archived EdgeTunnel source. Do not claim source-to-deployment parity from the version label alone.

### Standalone Worker check-socks5-test

- Cloudflare lists one standalone Worker script: check-socks5-test.
- Latest deployment source: quick_editor, created 2026-12-17T13:46:20Z, 100% traffic.
- Its read-only source inspection found a /check route, but no admin/check route and no request.fetcher.connect implementation.
- It has bindings named IPLOCATE_API_KEY (secret_text) and IPLOCATE_CACHE (KV namespace). Secret values were not read or printed.

**Consequence:** check-socks5-test is the Gate probe Worker and must not be mistaken for the EdgeTunnel admin/check runtime.

### Archived EdgeTunnel source candidate

The conversation archive contains Pages v2.1.20261215150914.zip and a separately packaged upgrade ZIP. Their _worker.js files are byte-identical:

- Version marker: 2026-12-15 15:09:14.
- _worker.js SHA256: 5e98830ced61242619b5b2d279c7da203fff7a28c713488dcea2d96188f76411.
- The source contains an admin/check route and a helper that expects request.fetcher.connect.

These hashes identify the archived candidate source only; they do not prove that the active Pages deployment contains those exact bytes.

### Required next gate

Before creating URnetwork credentials or changing any production resource, manually preflight the existing EdgeTunnel admin/check route with one known-good SSTP endpoint. Record only a redacted JSON response. Do not paste the full proxy URL, username/password, admin cookie, or token into chat.

Pass requires success=true, a public exit IP/location, and a finite response time. If the route reports request.fetcher.connect unavailable, TCP Loop detected, or another transport failure, stop and resolve the runtime path first. Do not deploy a replacement Worker or Pages bundle as part of this preflight.


### Free mobile-carrier discovery — possible supplement, not a pinned hosted exit

The current official Network API also documents a public, no-credential mobile-carrier discovery path:

- POST /network/find-provider-carriers lists carriers for a country/region/city only when at least five active providers in that location have recent egress observations on that mobile ASN.
- POST /network/find-providers2 accepts the corresponding carrier filter without UR Pro and without a credential.
- The response is aggregate/provider-discovery evidence; it does not disclose an individual provider's carrier, ASN or exit IP.
- The documentation does not establish that the free hosted-proxy create call can pin its single HTTPS proxy to one selected carrier.

Use this only as a possible mobile-provider discovery filter. It does not prove that a particular hosted-proxy exit is mobile, and it does not replace final exit-IP/ASN classification. Keep the final measured mobile decision fail-closed.

Official source: https://ur.io/docs/api/network


## 7. Existing pipeline acceptance review — 2026-12-18

This is a read-only runtime review plus candidate-branch offline work. No production deployment, subscription publication, Worker setting, KV, Secret, or Pages configuration was changed.

### 7.1 Gate probe Worker is the proven current check path

Cloudflare's current standalone Worker inventory contains `check-socks5-test`. Its latest deployed version is Version 9, with 100% traffic, created 2026-12-17T13:46:20Z.

The exact live Worker source was read through the Cloudflare Script Content API and hashed:

- Source bytes: 285,150.
- SHA256: `c63425904ac7aa7ae05e7152567c022e731537e7088d44a3ff33e3047639aa91`.
- Entry import: `import { connect } from 'cloudflare:sockets'`.
- Supports the existing `/check` route and the SSTP check path.
- Does not use `request.fetcher.connect`.

Therefore, the earlier statement that the Gate probe Worker used `request.fetcher.connect` was incorrect. The EdgeTunnel archive uses that request-level interface; the Gate probe Worker uses the public `cloudflare:sockets` module. Keep those runtime paths separate.

### 7.2 One existing no-publish scan proves the Gate path is operational

Run: https://github.com/Yun123abcKK/gate/actions/runs/50134077582

- 288 candidates checked; 122 succeeded; 166 failed; Worker errors 0.
- 66 successful target-country node records; 39 unique target-country exit IPs.
- The target-country exits in this run were Japan only.
- Minimum measured target-country latency: 1,671 ms.
- At the frozen 1,500 ms export ceiling: zero candidates.
- At 2,000 ms: one residential candidate (diagnostic only).
- At 2,500 ms: three residential, five datacenter, and five unknown unique exits (diagnostic only).

The 2,000/2,500 ms bands are evidence only. They do not relax the Owner-approved 1,500 ms export hard ceiling. No node from this run is eligible for production export. The R2 candidate's `write_outputs` raises `ConfigError` when the filtered subscription would be empty, preserving the previous subscription.

This establishes that the Gate probe path can complete real SSTP checks for some nodes; it does not prove that the EdgeTunnel Pages `/admin/check` path works.

### 7.3 EdgeTunnel Pages remains a separate unresolved runtime

Cloudflare Pages project `541001` has active custom domain `541001.xyz` and a successful ad-hoc production deployment. Its Pages-managed script name is `pages-worker--12926538-production`, but the standard Workers Script Content API returns 404 for that Pages-managed script. The Pages deployment metadata does not expose a verifiable source SHA.

The Pages production environment has an `ADMIN` binding of type `plain_text`; its value was not read. The production `KV` binding points to the existing shared namespace. No configuration was changed.

The archived EdgeTunnel source uses `request.fetcher.connect` and its previous `/admin/check` tests failed at `sstp.socket.connect.call`. The same error from a temporary direct-socket probe is not sufficient to conclude that all account-level TCP egress is unavailable: the live Gate scan above completed 122 checks. Treat the EdgeTunnel error as a separate, unresolved runtime/path issue, not as a blocker for the already-working Gate probe pipeline.

### 7.4 Credential handling must be hardened before any private provider

The live Gate Worker has observability enabled, with invocation logs enabled and persisted. Its `redact_query_string` setting is not configured (the default is not redacted).

The Worker source's normal `/check` response includes `username`, `password`, and a full `link` field. Credential redaction is applied only in its versioned-test diagnostic mode; normal production `/check` responses are not redacted by that branch.

Consequences:
- Do not send URnetwork or other private-provider credentials in GET query strings.
- Do not add private-provider tokens to `nodes.txt`, public artifacts, or workflow logs.
- Before private-provider integration, implement a separate authenticated POST/body path or equivalent secret-safe adapter contract, redact response fields, and enable query-string redaction after Owner approval.
- The Pages `ADMIN` value should be migrated from plain text to a Secret binding during an explicitly approved maintenance window. The value was not read or changed here.

### 7.5 Deterministic output-order regression fixed in candidates

A real flaky CI failure was found: `check_all` appended futures in `as_completed` order, so equal-latency candidates could change subscription order depending on thread completion timing. The integration test expected source priority, but a push run selected a different candidate first.

A narrow fix now restores original prioritized input order after all concurrent checks. A regression test deliberately completes requests in reverse order.

- PR #4 branch `fix/provider-lab-owner-policy-1500ms-20261218`: push CI PASS, PR CI PASS, 59 tests PASS; Provider Lab simulation PASS (8 discovered, 3 accepted, 5 rejected; no external side effects).
- PR #2 branch `candidate/region-filter-mobile-2relay-r1-20261217`: latest push CI PASS, PR CI PASS, 84 and 91 tests PASS respectively.
- Both PRs remain Draft / OPEN / NOT MERGED.
- The PR #2 branch is still 2 commits behind current `main`; rebase/merge-base reconciliation is a separate review step and has not been performed.

### 7.6 Current next gate

1. Keep the existing Gate probe Worker as the current SSTP check path.
2. Complete the R2 candidate review and reconcile its branch with current `main`; do not merge or publish until separately approved.
3. Preserve the 1,500 ms ceiling and fail-closed empty-output guard.
4. Resolve EdgeTunnel Pages source/runtime identity and the `ADMIN` Secret handling separately.
5. Only after the current pipeline is accepted and the credential-safe adapter contract is ready should URnetwork be connected.

No URnetwork account, token, or adapter has been created or used.


## 8. Gate → EdgeTunnel ADD.txt ingestion contract — verified from archived source and live KV metadata

This section corrects the earlier assumption that Gate and EdgeTunnel were entirely separate outputs. Their intended data format is compatible, but the live integration has not yet been performed.

### 8.1 Exact format compatibility

The GATE-R2 candidate emits each selected node in this shape:

`relay-host:port#remark$sstp://vpn:vpn@upstream-host:port`

The archived EdgeTunnel source confirms:

- Authenticated `POST /admin/ADD.txt` reads the raw request body and replaces the KV key `ADD.txt`.
- `GET /admin/ADD.txt` returns the stored text.
- When local subscription generation is enabled and random-IP mode is disabled, the subscription generator reads `ADD.txt`.
- It parses each line as a preferred relay address plus remark.
- It explicitly recognizes `$sstp://...` inside the remark, parses the SSTP upstream credentials/host/port, and builds a chained-proxy route for that upstream.

Therefore the GATE-R2 `relay#remark$sstp://upstream` line shape is compatible with the EdgeTunnel chain-proxy parser. This is the intended handoff format; it is not an ordinary list of VPN hosts.

### 8.2 Current live EdgeTunnel ADD.txt state (read-only)

The current bound KV namespace was inspected through Cloudflare's read-only KV API. Only aggregate metadata was returned; raw values were not exposed.

- Key `ADD.txt`: exists.
- Non-empty lines: 77.
- Unique relay hostnames: 75.
- SSTP chain-proxy lines: 0.
- Credential patterns present: false.

This confirms that the live EdgeTunnel list has not yet been populated with Gate SSTP chain entries. The two pipelines are not yet connected in production.

### 8.3 Important overwrite and runtime constraints

- `POST /admin/ADD.txt` replaces the entire `ADD.txt` value; it is not append-only.
- A direct upload of the Gate output would replace the current 77-line list. Preserve a rollback copy and do not overwrite it until a single canary has passed.
- The Gate candidate's fail-closed output guard prevents an empty or ineligible result from replacing its previous `nodes.txt`.
- The EdgeTunnel chain-proxy path calls the same archived `创建请求TCP连接器(request)` / `request.fetcher.connect` helper used by `/admin/check`. Thus a successful format parse alone does not prove the upstream SSTP tunnel can connect.
- The current Gate probe Worker and EdgeTunnel use different TCP APIs. Gate scan success is not proof that the EdgeTunnel chain-proxy runtime works.

### 8.4 Safe integration order

1. Keep the existing 77-line EdgeTunnel ADD.txt untouched.
2. Select exactly one Gate-verified upstream SSTP candidate and construct one temporary canary line using the Gate output format.
3. Back up the existing ADD.txt value, then write the old list plus the single canary line through the authenticated path or a narrowly scoped KV token.
4. Verify the EdgeTunnel subscription contains the canary and perform one controlled client connection test.
5. If the connection fails, restore the original ADD.txt immediately; do not add more providers.
6. Only after the canary passes should an automated GitHub Actions sync be considered. Prefer a Cloudflare API token scoped to this KV namespace over storing the EdgeTunnel admin password in GitHub Secrets.

No ADD.txt value was written, replaced, or appended during this review. No canary has been run. URnetwork remains inactive.
