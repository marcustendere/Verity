import { NextResponse } from 'next/server';
import { radarAdvisories } from '@verity/core';
import { serverEnv } from '@/lib/env';

export function GET(req: Request) {
  const url = new URL(req.url);
  const channel = url.searchParams.get('channel') || undefined;
  const region = url.searchParams.get('region') || 'GB';
  const includeDemo = serverEnv().mode === 'demo';
  const advisories = radarAdvisories({ includeDemo, channel, region });
  const lastUpdated = advisories.map((a) => a.retrievedAt).sort().pop() ?? null;
  return NextResponse.json({ advisories, lastUpdated, includesDemo: includeDemo }, { headers: { 'cache-control': 'public, max-age=300' } });
}
