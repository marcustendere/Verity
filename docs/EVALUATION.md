# Evaluation (synthetic corpus — regression signal only)

`tests/fixtures/eval-corpus.ts` holds 40 **synthetic** labelled examples written for VERITY
(benign, malicious, borderline, obfuscated/punycode, unseen tactics), split into `dev` (the rules were
written against these) and `holdout` (written afterwards; not used for tuning). Run with:

```bash
pnpm vitest run tests/eval
```

Results recorded on 27 Dec 2026 (Node v22.24.0, arm64 sandbox). "Flagged" = suspicious, high_risk or confirmed_threat; borderline excluded.

| Split | n | TP | FP | TN | FN | Precision | Recall | FPR |
|---|---|---|---|---|---|---|---|---|
| dev | 18 | 10 | 0 | 8 | 0 | 1.00 | 1.00 | 0.00 |
| holdout | 20 | 11 | 0 | 8 | 1 | 1.00 | 0.92 | 0.00 |

Holdout miss: `h-m10` (job/task scam asking for a "training deposit") — task scams are not yet covered
by a dedicated rule. Borderline: a generic overdue-library "urgent" message and a bare `bit.ly` link
both returned `no_known_threat` (the shortener is surfaced as a weak signal and a limitation).

**These numbers are NOT real-world accuracy.** The corpus is tiny, synthetic and written by the same
team as the rules. A real evaluation needs a large, independently labelled, multilingual corpus split
by campaign and time, with calibration and per-modality FP/FN reporting (Framework v2 §6, §14).

## Local latency (deterministic engine, no network)

400 runs over the corpus: p50 0.31 ms, p95 0.80 ms, p99 2.29 ms (same environment). The v2 target for
local rule assessment is P95 ≤ 250 ms. End-to-end API latency, provider latency and cold starts were
**not** measured.
