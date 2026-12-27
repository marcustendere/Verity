/**
 * Reference isolated URL inspector worker. See README.md for the isolation
 * requirements. Accepts POST {"url": "..."} with a bearer secret and returns a
 * LiveInspection JSON document.
 */
import { createServer } from 'node:http';
import { lookup } from 'node:dns/promises';
import { timingSafeEqual } from 'node:crypto';
import { inspectUrlLive } from '../../packages/intelligence/src/inspector';

const secret = process.env.URL_INSPECTOR_SECRET ?? '';
if (secret.length < 16) throw new Error('URL_INSPECTOR_SECRET must be at least 16 characters');
const resolve = async (h: string) => (await lookup(h, { all: true })).map((a) => a.address);
let inFlight = 0;

createServer(async (req, res) => {
  const send = (status: number, body: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
  };
  if (req.method !== 'POST') return send(405, { error: 'method not allowed' });
  const auth = Buffer.from(req.headers.authorization ?? '');
  const expected = Buffer.from(`Bearer ${secret}`);
  if (auth.length !== expected.length || !timingSafeEqual(auth, expected)) return send(401, { error: 'unauthorised' });
  if (inFlight >= 4) return send(503, { error: 'busy' });
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 4096) return send(413, { error: 'too large' });
  }
  try {
    const { url } = JSON.parse(raw) as { url?: string };
    if (typeof url !== 'string' || url.length > 2048) return send(422, { error: 'url required' });
    inFlight++;
    const report = await inspectUrlLive(url, { resolve, worker: 'verity-url-inspector' });
    send(200, report);
  } catch {
    send(400, { error: 'bad request' });
  } finally {
    inFlight = Math.max(0, inFlight - 1);
  }
}).listen(Number(process.env.PORT ?? 8787));
