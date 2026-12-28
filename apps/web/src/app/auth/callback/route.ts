import { NextResponse } from 'next/server';
import { supabaseServerClient } from '@/lib/session';
import { serverEnv } from '@/lib/env';

/** Supabase Auth PKCE callback: exchanges the one-time code for a session cookie. */
export async function GET(req: Request) {
  const url = new URL(req.url);
  const code = url.searchParams.get('code');
  if (serverEnv().mode !== 'supabase' || !code) return NextResponse.redirect(new URL('/', url));
  const supabase = await supabaseServerClient();
  const { error } = await supabase.auth.exchangeCodeForSession(code);
  return NextResponse.redirect(new URL(error ? '/signin?error=link' : '/', url));
}
