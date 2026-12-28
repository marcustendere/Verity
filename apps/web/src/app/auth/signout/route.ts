import { NextResponse } from 'next/server';
import { clearDemoSession, supabaseServerClient } from '@/lib/session';
import { serverEnv } from '@/lib/env';

export async function POST(req: Request) {
  if (serverEnv().mode === 'supabase') await (await supabaseServerClient()).auth.signOut();
  else await clearDemoSession();
  return NextResponse.redirect(new URL('/', req.url), { status: 303 });
}
