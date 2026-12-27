import { z } from 'zod';
import { lookup } from 'node:dns/promises';
import { assess, inspectUrlStatic, liveNotEnabled } from '@verity/core';
import { RemoteUrlInspector } from '@verity/intelligence';
import { enforceRateLimit, limiter, parseJson, route } from '@/lib/api';

export const runtime = 'nodejs';

const Body = z.object({ url: z.string().trim().min(3, 'Enter a web address.').max(2048), live: z.boolean().optional().default(false) });

/**
 * Website Inspector. Static analysis always runs (no network access). Live
 * inspection only runs when an ISOLATED worker is configured
 * (URL_INSPECTOR_ENDPOINT + URL_INSPECTOR_SECRET); this process never fetches
 * the target URL itself.
 */
export const POST = route(
  async ({ actor, req }) => {
    enforceRateLimit(limiter('inspect', 10, 5), actor.userId);
    const body = await parseJson(req, Body);
    const staticReport = inspectUrlStatic(body.url);
    const endpoint = process.env.URL_INSPECTOR_ENDPOINT ?? '';
    const secret = process.env.URL_INSPECTOR_SECRET ?? '';
    let live = liveNotEnabled();
    if (body.live && endpoint && secret.length >= 16 && staticReport.normalised) {
      const resolve = async (h: string) => (await lookup(h, { all: true })).map((a) => a.address);
      live = await new RemoteUrlInspector(endpoint, secret, resolve).inspect(staticReport.normalised);
    }
    const assessment = assess('url', body.url, { enrichmentPending: false });
    return { static: staticReport, live, assessment, liveAvailable: !!(endpoint && secret.length >= 16) };
  },
  { auth: 'create' },
);
