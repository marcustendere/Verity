import { NextResponse } from 'next/server';
import { RULESET_VERSION } from '@verity/core';
import { serverEnv } from '@/lib/env';
import { dependencyStatus } from '@/lib/services';

export function GET() {
  const env = serverEnv();
  return NextResponse.json(
    { status: 'ok', version: env.appVersion, rulesetVersion: RULESET_VERSION, mode: env.mode, dependencies: dependencyStatus(), time: new Date().toISOString() },
    { headers: { 'cache-control': 'no-store' } },
  );
}
