/**
 * Campaign trend detection over time windows. Flags SURGES of a lure, brand
 * or channel relative to its own recent baseline. Output is an early warning
 * signal for analysts and Scam Radar, never a statement that a campaign exists.
 */
export interface TrendEvent { at: string; sourceId: string; brands?: string[]; lures?: string[]; channels?: string[]; categories?: string[] }
export type TrendDimension = 'brand' | 'lure' | 'channel' | 'category';

export interface TrendSignal {
  key: string;
  dimension: TrendDimension;
  value: string;
  current: number;
  baselineMean: number;
  ratio: number;
  z: number;
  windowHours: number;
  sources: string[];
  label: 'early_warning_signal';
}

export interface TrendOptions { now: Date; windowHours?: number; baselineWindows?: number; minCount?: number; minRatio?: number; minZ?: number }

export function detectTrends(events: TrendEvent[], o: TrendOptions): TrendSignal[] {
  const W = (o.windowHours ?? 24) * 3_600_000;
  const B = o.baselineWindows ?? 7;
  const minCount = o.minCount ?? 3;
  const minRatio = o.minRatio ?? 2;
  const minZ = o.minZ ?? 2;
  const now = o.now.getTime();
  const counts = new Map<string, { dim: TrendDimension; value: string; buckets: number[]; sources: Set<string> }>();
  for (const e of events) {
    const t = Date.parse(e.at);
    if (!Number.isFinite(t) || t > now) continue;
    const bucket = Math.floor((now - t) / W); // 0 = current window
    if (bucket > B) continue;
    const dims: [TrendDimension, string[] | undefined][] = [['brand', e.brands], ['lure', e.lures], ['channel', e.channels], ['category', e.categories]];
    for (const [dim, values] of dims) {
      for (const v of new Set(values ?? [])) {
        const k = `${dim}:${v}`;
        let c = counts.get(k);
        if (!c) counts.set(k, (c = { dim, value: v, buckets: new Array(B + 1).fill(0), sources: new Set() }));
        c.buckets[bucket]!++;
        if (bucket === 0) c.sources.add(e.sourceId);
      }
    }
  }
  const out: TrendSignal[] = [];
  for (const [key, c] of counts) {
    const current = c.buckets[0]!;
    const base = c.buckets.slice(1);
    const mean = base.reduce((a, b) => a + b, 0) / Math.max(1, base.length);
    const ratio = current / Math.max(mean, 0.5);
    const z = (current - mean) / Math.sqrt(Math.max(mean, 1)); // Poisson approximation
    if (current >= minCount && ratio >= minRatio && z >= minZ) {
      out.push({ key, dimension: c.dim, value: c.value, current, baselineMean: Math.round(mean * 100) / 100, ratio: Math.round(ratio * 100) / 100, z: Math.round(z * 100) / 100, windowHours: W / 3_600_000, sources: [...c.sources].sort(), label: 'early_warning_signal' });
    }
  }
  return out.sort((a, b) => b.z - a.z || b.current - a.current);
}
