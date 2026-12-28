# Early warning signals

VERITY's predictive tooling produces **early warning signals and scenarios**.
They help people know what to look out for. They are never presented as
"predicted scams", never accuse a specific site or person, and never feed the
Safe Engine's verdict.

## 1. Certificate Transparency lookalike watcher

`packages/intelligence/src/early-warning/ct-log.ts`, `ct-watcher.ts`

* Reads the newest tiles of Let's Encrypt's Sycamore and Willow logs
  (static-ct-api), parses each (pre)certificate with `node:crypto`
  `X509Certificate`, and extracts SAN names. In the sandbox this reads
  ~25,600 certificates in ~1.7 s per log.
* Matches names against a UK watchlist (HMRC, DVLA, GOV.UK, Royal Mail, Evri,
  NHS, TV Licensing, Ofgem, major banks, PayPal, Amazon/Apple/Netflix,
  retailers, utilities) using VERITY's existing lookalike engine
  (`analyseUrl`: homoglyph, typo, brand-on-other-suffix, brand-in-domain).
* False-positive controls: tokens must start a label/segment (short tokens
  must be a whole segment); brand-owned domains and brand TLDs (`.amazon`),
  `gov.uk`/`nhs.uk`/`nhs.scot` are excluded; generic brand words need a lure
  word nearby; developer contexts ("clone", "demo", "staging") and random
  machine labels are skipped; a token found only in a subdomain flags that
  host, never the whole registrable domain.
* Output: `lookalike_precampaign` observations, `verdict=suspicious`,
  `confidence=low`, `assertion=inference` (DB-enforced), expiring after 14 days,
  labelled "early warning signal: newly certified lookalike domain, unverified".
  If a phishing/regulator feed later lists the same domain, `enrich` marks it
  corroborated (confidence medium; still an inference). In Supabase the item is
  linked into the shared Trust Graph as `domain IMPERSONATES brand`
  (`inference`/`inferred`/`low`), which existing RLS hides from users.

## 2. Campaign trend detection

`early-warning/trends.ts`: counts events per brand / lure / channel /
category in the current window (24 h) against the previous 7 windows; flags a
surge when count ≥ 3, ratio ≥ 2× and Poisson z ≥ 2. Sources without a full
8-day history are excluded (`eventsWithHistory`) so a first ingest of "the
newest 100 records" is not mistaken for a surge.

## 3. Scenario generator

`early-warning/scenarios.ts`, `calendar.ts`, `ontology.ts`

Combines lure × brand × channel × payment method with a rule-based UK
calendar (Self Assessment 31 Jan, tax-year end, Ofgem price-cap changes,
Black Friday, Christmas delivery peak, January sales, student finance
payments, winter support) plus evidence from trends, CT lookalikes, feed
volume and official advisories. Each scenario carries
`label: scenario_not_prediction`, a `priority_index_not_probability` score,
plain-English advice, and every piece of evidence that drove its rank.
At most two scenarios per lure keep the list diverse.

## 4. Jev ranking (optional)

`jev.ts`: TypeSafe Jev (`POST https://api.typesafe.ai/v1/systemone`, Bearer
`TYPESAFE_API_KEY`) scores each scenario/cluster 0–1 for "how important to
warn UK consumers about in the next 2–4 weeks". Final order = 60 % Jev +
40 % normalised deterministic score. Only VERITY-authored scenario text is
sent. If the key is missing, the call fails, or any answer is missing, the
deterministic order is used. Jev never sets or changes a verdict.

## 5. The bounded "24/7" job loop

`agent/jobs.ts`: `ingest → ct_watch → enrich → cluster → scenario_rank → expire`,
each with a time budget and an audit record (`intel_job_runs`). Jobs read
public sources and write VERITY's own store only: no reporting, takedowns,
messages, payments, or policy changes. Clusters are review candidates and are
never published automatically.
