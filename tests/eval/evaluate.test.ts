import { describe, expect, it } from 'vitest';
import { assess } from '@verity/core';
import { EVAL_CORPUS, type EvalCase } from '../fixtures/eval-corpus';

/**
 * Offline evaluation on the synthetic corpus. "Flagged" = suspicious, high_risk
 * or confirmed_threat. Borderline cases are reported but excluded from
 * precision/recall. Results are printed so they can be recorded honestly in
 * docs/EVALUATION.md; thresholds below are regression guards only.
 */
const flagged = (v: string) => v === 'suspicious' || v === 'high_risk' || v === 'confirmed_threat';

function metrics(cases: EvalCase[]) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  const misses: string[] = [];
  for (const c of cases.filter((x) => x.label !== 'borderline')) {
    const f = flagged(assess(c.modality, c.content).verdict);
    if (c.label === 'malicious' && f) tp++;
    else if (c.label === 'malicious') { fn++; misses.push(`FN ${c.id}`); }
    else if (f) { fp++; misses.push(`FP ${c.id}`); }
    else tn++;
  }
  return { n: tp + fp + tn + fn, tp, fp, tn, fn, precision: tp / Math.max(1, tp + fp), recall: tp / Math.max(1, tp + fn), fpr: fp / Math.max(1, fp + tn), misses };
}

describe('evaluation corpus (synthetic; regression signal only)', () => {
  it('reports precision/recall by split and modality', () => {
    const report: Record<string, unknown> = {};
    for (const split of ['dev', 'holdout'] as const) {
      const cases = EVAL_CORPUS.filter((c) => c.split === split);
      report[split] = metrics(cases);
      for (const m of ['text', 'url', 'email', 'phone'] as const) report[`${split}:${m}`] = (({ n, tp, fp, tn, fn }) => ({ n, tp, fp, tn, fn }))(metrics(cases.filter((c) => c.modality === m)));
    }
    report.borderline = EVAL_CORPUS.filter((c) => c.label === 'borderline').map((c) => `${c.id}: ${assess(c.modality, c.content).verdict}`);
    console.info(`EVAL_REPORT ${JSON.stringify(report)}`);
    const dev = report.dev as ReturnType<typeof metrics>;
    expect(dev.recall).toBe(1);
    expect(dev.fp).toBe(0);
  });

  it('measures local assessment latency (environment-dependent; not a performance claim)', () => {
    const sample = EVAL_CORPUS.map((c) => c);
    const times: number[] = [];
    for (let i = 0; i < 400; i++) {
      const c = sample[i % sample.length]!;
      const t = performance.now();
      assess(c.modality, c.content);
      times.push(performance.now() - t);
    }
    times.sort((a, b) => a - b);
    const pct = (p: number) => times[Math.min(times.length - 1, Math.floor((p / 100) * times.length))]!;
    console.info(`LATENCY_REPORT ${JSON.stringify({ runs: times.length, p50: +pct(50).toFixed(2), p95: +pct(95).toFixed(2), p99: +pct(99).toFixed(2), unit: 'ms', node: process.version, arch: process.arch })}`);
    expect(pct(95)).toBeLessThan(250); // Framework v2 target for local rule assessment (hypothesis)
  });
});
