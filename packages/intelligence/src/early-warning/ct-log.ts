import { X509Certificate } from 'node:crypto';
import { feedFetch } from '../feeds/http';

/**
 * Minimal reader for Certificate Transparency logs that implement the
 * static-ct-api (c2sp.org/static-ct-api), e.g. Let's Encrypt Sycamore/Willow.
 * Logs exist so that anyone can monitor them; tiles are immutable and CDN-cached.
 * We read only the most recent tiles and extract DNS names from each
 * (pre)certificate. Nothing is persisted except names that match the watchlist.
 */
export interface CtLogConfig { name: string; monitoringUrl: string; host: string }

export const DEFAULT_CT_LOGS: CtLogConfig[] = [
  { name: "Let's Encrypt Sycamore 2027h1", monitoringUrl: 'https://mon.sycamore.ct.letsencrypt.org/2027h1/', host: 'mon.sycamore.ct.letsencrypt.org' },
  { name: "Let's Encrypt Willow 2027h1", monitoringUrl: 'https://mon.willow.ct.letsencrypt.org/2027h1/', host: 'mon.willow.ct.letsencrypt.org' },
];

export interface CtEntry { index: number; timestamp: string; names: string[] }

export function tilePath(n: number): string {
  const parts: string[] = [];
  do {
    parts.unshift(String(n % 1000).padStart(3, '0'));
    n = Math.floor(n / 1000);
  } while (n > 0);
  return parts.map((p, i) => (i < parts.length - 1 ? `x${p}` : p)).join('/');
}

export function parseCheckpoint(text: string): { origin: string; size: number } {
  const [origin, size] = text.split('\n');
  const n = Number(size);
  if (!origin || !Number.isSafeInteger(n)) throw new Error('invalid checkpoint');
  return { origin, size: n };
}

function sanNames(der: Uint8Array): string[] {
  try {
    const c = new X509Certificate(der);
    const san = c.subjectAltName ?? '';
    const names = san.split(/,\s*/).filter((s) => s.startsWith('DNS:')).map((s) => s.slice(4).toLowerCase());
    if (!names.length) {
      const cn = /CN=([^\n,]+)/.exec(c.subject)?.[1];
      if (cn) names.push(cn.toLowerCase());
    }
    return names;
  } catch {
    return [];
  }
}

/** Parses a static-ct-api data tile (TileLeaf entries). */
export function parseDataTile(buf: Uint8Array, firstIndex: number): CtEntry[] {
  const b = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
  const out: CtEntry[] = [];
  let o = 0;
  const u24 = () => { const v = b.readUIntBE(o, 3); o += 3; return v; };
  while (o < b.length) {
    const ts = Number(b.readBigUInt64BE(o)); o += 8;
    const type = b.readUInt16BE(o); o += 2;
    let der: Uint8Array;
    if (type === 0) {
      const l = u24(); der = b.subarray(o, o + l); o += l;
      const ext = b.readUInt16BE(o); o += 2 + ext;
    } else if (type === 1) {
      o += 32; // issuer_key_hash
      const tbs = u24(); o += tbs;
      const ext = b.readUInt16BE(o); o += 2 + ext;
      const pl = u24(); der = b.subarray(o, o + pl); o += pl;
    } else throw new Error(`unknown CT entry type ${type}`);
    const fp = b.readUInt16BE(o); o += 2 + fp; // chain fingerprints (byte length)
    out.push({ index: firstIndex + out.length, timestamp: new Date(ts).toISOString(), names: sanNames(der) });
  }
  return out;
}

export interface CtReadOptions { log: CtLogConfig; tiles: number; concurrency?: number; fetchImpl?: typeof fetch; startTile?: number; /** Skip this many newest tiles (sample an older window). */ offsetTiles?: number; deadlineMs?: number }

/** Reads the newest `tiles` full tiles (256 entries each) of a log. */
export async function readRecentEntries(opts: CtReadOptions): Promise<{ entries: CtEntry[]; size: number; firstTile: number; lastTile: number; tilesRead: number; errors: number }> {
  const cp = await feedFetch({ url: `${opts.log.monitoringUrl}checkpoint`, allowedHosts: [opts.log.host], fetchImpl: opts.fetchImpl, timeoutMs: 10_000 });
  const { size } = parseCheckpoint(cp.body);
  const lastTile = Math.floor(size / 256) - 1;
  const firstTile = Math.max(0, opts.startTile ?? lastTile - (opts.offsetTiles ?? 0) - opts.tiles + 1);
  const queue: number[] = [];
  for (let t = firstTile; t <= lastTile && queue.length < opts.tiles; t++) queue.push(t);
  const entries: CtEntry[] = [];
  let tilesRead = 0;
  let errors = 0;
  const deadline = Date.now() + (opts.deadlineMs ?? 90_000);
  const worker = async () => {
    while (queue.length && Date.now() < deadline) {
      const t = queue.shift()!;
      try {
        const res = await feedFetch({ url: `${opts.log.monitoringUrl}tile/data/${tilePath(t)}`, allowedHosts: [opts.log.host], fetchImpl: opts.fetchImpl, timeoutMs: 15_000, retries: 1 }, true);
        entries.push(...parseDataTile(res.bytes!, t * 256));
        tilesRead++;
      } catch {
        errors++;
      }
    }
  };
  await Promise.all(Array.from({ length: opts.concurrency ?? 8 }, worker));
  return { entries, size, firstTile, lastTile, tilesRead, errors };
}
