import type { AdapterContext, AdapterResult, FeedSourceInfo } from '../types';
import { adapterGate } from '../types';

export function skipped(info: FeedSourceInfo, reason: string, ctx: AdapterContext): AdapterResult {
  return { sourceId: info.id, status: 'skipped', reason, observations: [], advisories: [], fetchedAt: ctx.now().toISOString(), durationMs: 0, rawCount: 0, state: ctx.state };
}

export function failed(info: FeedSourceInfo, e: unknown, ctx: AdapterContext, started: number): AdapterResult {
  const status = (e as { status?: number }).status;
  return { sourceId: info.id, status: 'error', reason: e instanceof Error ? e.message : String(e), observations: [], advisories: [], fetchedAt: ctx.now().toISOString(), durationMs: Date.now() - started, rawCount: 0, httpStatus: status, state: ctx.state };
}

export function gateOrSkip(info: FeedSourceInfo, ctx: AdapterContext): AdapterResult | null {
  const g = adapterGate(info, ctx.env);
  return g.allowed ? null : skipped(info, g.reason ?? 'not allowed', ctx);
}

/** True when the last successful fetch is newer than the source's minimum interval. */
export function tooSoon(info: FeedSourceInfo, ctx: AdapterContext): boolean {
  const last = ctx.state?.lastFetchedAt ? Date.parse(ctx.state.lastFetchedAt) : NaN;
  return Number.isFinite(last) && ctx.now().getTime() - last < info.minIntervalMinutes * 60_000 - 30_000;
}

export const addHours = (d: Date, h: number) => new Date(d.getTime() + h * 3_600_000).toISOString();

/** Parses one CSV line with quoted fields. */
export function csvLine(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let q = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (q) {
      if (ch === '"' && line[i + 1] === '"') { cur += '"'; i++; } else if (ch === '"') q = false; else cur += ch;
    } else if (ch === '"') q = true;
    else if (ch === ',') { out.push(cur); cur = ''; } else cur += ch;
  }
  out.push(cur);
  return out;
}
