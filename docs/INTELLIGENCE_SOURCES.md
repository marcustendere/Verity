# Intelligence sources

VERITY ingests public scam/phishing intelligence with **bounded scheduled
jobs** (never in the scan request path) and stores it as hashed indicators
with source, retrieval time, expiry and a confidence label. Feed listings are
observations or allegations *from that source*; the Safe Engine remains the
verdict authority. VERITY does **not** have, and does not claim parity with,
proprietary consumer databases such as Bitdefender Scamio's.

Every source below was checked against its own terms page on **2026-12-28**.
`usePolicy` is enforced in code (`packages/intelligence/src/feeds/sources.ts`,
`adapterGate`): `needs_key` adapters run only when their env var is set;
`needs_agreement` adapters stay disabled until permission is recorded.

## Wired sources

| Source | Kind | Endpoint (verified 2026-12-28) | Licence / terms | Redistribution | Policy |
|---|---|---|---|---|---|
| **PhishStats** | phishing URLs | `GET https://api.phishstats.info/api/phishing?_sort=-id&_size=100` (JSON). The old `phish_score.csv` returns **410 Gone** (retired 2025). | [Terms of Service](https://phishstats.info/terms) (Jun 2026): "limited … licence to access and use the Service for lawful security research, threat intelligence, and related purposes"; anonymous API 50 req/day/IP, free key 150/day; "avoid polling more often than our 90-minute data refresh cycle". | **Forbidden** ("Share, resell, or redistribute raw PhishStats data feeds without our written permission"). We store hashes only and never republish. | enabled (polled every 2 h) |
| **GOV.UK news & communications** | advisories | `https://www.gov.uk/search/news-and-communications.atom?keywords=scam` and `…keywords=fraud` (Atom) | [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/) | Allowed with attribution: "Contains public sector information licensed under the Open Government Licence v3.0". | enabled (hourly) |
| **NCSC** | advisories | `https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml` (RSS) | [NCSC terms](https://www.ncsc.gov.uk/section/about-this-website/terms-and-conditions): Crown copyright, reusable under OGL v3.0 with acknowledgement | Allowed with attribution | enabled (hourly) |
| **Certificate Transparency** (Let's Encrypt Sycamore 2027h1, Willow 2027h1) | early warning | static-ct-api tiles: `https://mon.sycamore.ct.letsencrypt.org/2027h1/checkpoint`, `…/tile/data/<path>`; log list `https://www.gstatic.com/ct/log_list/v3/log_list.json` | Public CT logs ([c2sp.org/static-ct-api](https://c2sp.org/static-ct-api)); logs exist to be monitored by anyone | Allowed (public certificate data) | enabled (every 15 min) |
| **abuse.ch URLhaus** | malware URLs | `https://urlhaus-api.abuse.ch/v2/files/exports/<Auth-Key>/recent.csv`. Legacy `/downloads/*` return **410 Gone** since 21 Oct 2026. | [abuse.ch Terms of Use](https://abuse.ch/terms-of-use/) (updated 21 Oct 2026): authenticated users only; free for **not-for-profit** use within fair-use limits; commercial/for-profit use may require a Spamhaus subscription; no AI training on the data. | Unclear (no explicit grant) — we do not redistribute. | **needs key** (`ABUSECH_AUTH_KEY`) and a not-for-profit determination |
| **abuse.ch ThreatFox** | malware IOCs | `POST https://threatfox-api.abuse.ch/api/v1/` `{"query":"get_iocs","days":1}` with `Auth-Key` header | same as URLhaus | Unclear | **needs key** |
| **PhishTank (Cisco Talos)** | verified phishing URLs | `https://data.phishtank.com/data/<app-key>/online-valid.json`; without a key the redirect target returned 404 in testing ("Without this key, you will be limited to a few downloads per day"). | [Developer info](https://phishtank.org/developer_info.php); Cisco terms | Unclear | **needs key** (`PHISHTANK_APP_KEY`) |
| **FCA Warning List** (warnings RSS) | unauthorised/clone firms | `https://www.fca.org.uk/news/warnings/rss.xml` (latest 20 warnings; the Warning List page itself is bot-protected) | [FCA legal terms](https://www.fca.org.uk/legal): 3.3 "You must not reproduce or store any part of this site … in any public or private electronic retrieval system or service without our prior written permission"; 4.8 prohibits automated monitoring without written consent. | Forbidden | **needs agreement** (`FCA_REUSE_PERMISSION=granted` only after written permission). Parser built and verified (verify-only run). |
| **Companies House API** | registry lookup | `https://api.company-information.service.gov.uk/search/companies`, `/company/{number}` (HTTP Basic, key as username; 401 without key) | [Developer hub](https://developer.company-information.service.gov.uk/) | Allowed with attribution ("Contains Companies House data") | **needs key** (`COMPANIES_HOUSE_API_KEY`); adapter only, used for enrichment |
| Google Safe Browsing | URL reputation | existing adapter | Google terms (Lookup API non-commercial restrictions) | — | needs key (existing) |

## Reviewed and not wired

| Source | Why |
|---|---|
| OpenPhish Community Feed (now served from `raw.githubusercontent.com/openphish/public_feed`) | [Terms](https://openphish.com/terms.html): personal/academic research only; explicitly forbids "security operations, threat intelligence, detection, enrichment, product development, automation, customer protection" without written consent. |
| Which? scam alerts (`https://www.which.co.uk/news/feed` exists) | [General terms](https://www.which.co.uk/help/general-terms-aYhBS9Y7TTtE): content for personal use; no commercial use. Needs an agreement. |
| Action Fraud / Report Fraud | `actionfraud.police.uk/rss` returned HTTP 522; `reportfraud.police.uk` publishes no machine-readable alerts (bot-protected pages). Kept as an official link-out resource. |
| CertStream public server | `wss://certstream.calidog.io/` accepted connections but sent no messages in testing; CT logs are read directly instead. |
| crt.sh | Works intermittently (502s, 30–60 s queries); its substring search did not return newly issued lookalikes, and Sectigo's website terms (which list crt.sh) restrict automated/commercial use. Not used. |
| abuse.ch Feodo Tracker / SSLBL | CC0 and keyless, but botnet C2 IPs/certificates are not consumer-scam indicators. |
| Bitdefender Scamio | Proprietary; no public feed. |

## Storage, hashing and expiry

* Indicators are stored as `sha256("url:"+canonicalUrl)`, `sha256("domain:"+host)`, etc.
  Raw URLs are never persisted. Only early-warning lookalike **domains** (public
  CT data) keep a defanged display value, enforced by a DB check constraint.
* A URL listing also records its host hash so a scan of the same host matches
  at host level (downgraded to *suspicious*), except on shared hosting
  platforms (Weebly, Google Sites, workers.dev, …) where one URL must never taint the host.
* Each source has a TTL (`ttlHours`); the `expire` job deletes expired rows.
* Dedupe key: `(source_id, indicator_type, indicator_hash)`.
* Conditional requests (ETag / If-Modified-Since), per-source minimum
  intervals, timeouts, bounded retries with backoff on 429/5xx, host
  allowlists re-checked on redirects, and response size caps.
* Logs (including public GitHub Actions logs) contain counts and statuses only.
* Third-party feed data is **never committed** to this public repository and
  never uploaded as a workflow artifact. Test fixtures reproduce each
  provider's *format* with reserved `.example`/`.test` values.

## How it reaches a scan (latency)

The web server loads the latest snapshot in the background (local cache file
or Supabase) into an in-memory `IndicatorIndex`. `FeedCacheProvider` answers
with O(1) `Map` lookups and **no network I/O**. Feed allegations strengthen a
result but cannot produce `confirmed_threat` on their own (only `verified`
assertions can); CT lookalikes are passed as `inference`.

## Operating it

* `pnpm intel:refresh [--schedule=fast|hourly|bihourly|all] [--jobs=…] [--dry-run]`
* `.github/workflows/intel-refresh.yml` runs every 15 min / hourly / 2-hourly,
  and exits immediately unless `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY`
  secrets exist. Add `ABUSECH_AUTH_KEY`, `PHISHTANK_APP_KEY`, etc. to enable
  key-gated sources.
* Ops page → "Intelligence sources" shows last run, last success, status and
  active records per source; Scam Radar shows per-source "updated" times.
