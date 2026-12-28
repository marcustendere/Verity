# How VERITY compares (honest note)

Benchmark: **Bitdefender Scamio**, per its public product page
(<https://www.bitdefender.com/en-gb/consumer/scamio>, read 27 Dec 2026): a free AI chatbot on web,
WhatsApp, Messenger and Discord that accepts text, links, QR codes and screenshots or a description,
compares content against predefined rules and Bitdefender's database of known scams, tells you whether
it looks safe or not, and gives tips. It requires a Bitdefender account.

| Area | Scamio (as publicly described) | VERITY (this repository) |
|---|---|---|
| Inputs | Text, links, QR, screenshots, chat description; 4 channels | Text, links, phone numbers, email content, QR (on-device); web + Expo app. No chat channels, no OCR yet |
| Threat intelligence | Bitdefender's large proprietary database | **No live threat feed by default.** Optional Google Safe Browsing adapter; demo blocklist only uses reserved test domains. Detection breadth is therefore **narrower** than a vendor with a large database |
| Verdict | Safe / not safe style answer with tips | Five states incl. explicit "unable to assess"; separate confidence, potential impact, freshness; every finding cites evidence, source, time and rule version; contradictions shown |
| After a scam | Tips | Guided Caseworker → prioritised UK plan (bank via 159, APP reimbursement rules, chargeback/Section 75, crypto, account takeover, identity) with verified official links |
| Case management | — (not described) | Incidents, timeline, private Evidence Vault, Markdown/JSON export |
| Family | Encourages sharing the tool | Consent-based family group: counts-only sharing, preview before consent, revocable, audited |
| Transparency | Chat answer | "What was checked / not checked", limitations, Trust Graph (claims vs inferences) |
| Privacy | Account required | Works without an account in demo mode; nothing stored unless the user opts in; redacted previews; export/delete |

**What we do not claim:** that VERITY detects more scams than Scamio, any accuracy or speed figure
beyond the synthetic regression results in `docs/EVALUATION.md`, or that the features above are live
for the public — nothing is deployed. VERITY does not copy Scamio's code, branding or wording; the
comparison is limited to publicly described capabilities.
