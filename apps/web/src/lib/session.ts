import 'server-only';
import { cookies } from 'next/headers';
import { createServerClient } from '@supabase/ssr';
import { signToken, verifyToken } from '@verity/security';
import { serverEnv } from './env';

export interface Actor {
  userId: string;
  mode: 'demo' | 'supabase';
  isAdmin: boolean;
  email?: string | null;
}

export const DEMO_COOKIE = 'verity_demo_session';
const DEMO_TTL_SECONDS = 60 * 60 * 24 * 30;

export async function supabaseServerClient() {
  const env = serverEnv();
  const store = await cookies();
  return createServerClient(env.supabaseUrl, env.supabaseAnonKey, {
    cookies: {
      getAll: () => store.getAll(),
      setAll: (list) => {
        try {
          for (const c of list) store.set(c.name, c.value, c.options);
        } catch {
          // Called from a Server Component: cookies are read-only there; the proxy refreshes sessions.
        }
      },
    },
  });
}

/**
 * Resolves the authenticated actor.
 * - supabase mode: the Supabase Auth user from the session cookie (RLS enforces data access).
 * - demo mode: an HMAC-signed, httpOnly cookie identifying a local demo user.
 *   When `create` is true and no session exists, a new demo user is issued.
 */
export async function getActor(opts: { create?: boolean } = {}): Promise<Actor | null> {
  const env = serverEnv();
  if (env.mode === 'supabase') {
    const supabase = await supabaseServerClient();
    const { data } = await supabase.auth.getUser();
    if (!data.user) return null;
    return { userId: data.user.id, mode: 'supabase', email: data.user.email, isAdmin: env.adminUserIds.includes(data.user.id) };
  }
  const store = await cookies();
  const raw = store.get(DEMO_COOKIE)?.value;
  if (raw) {
    const payload = await verifyToken<{ uid: string }>(raw, env.sessionSecret);
    if (payload?.uid) return { userId: payload.uid, mode: 'demo', isAdmin: env.adminUserIds.includes(payload.uid) || process.env.VERITY_DEMO_ADMIN === '1' };
  }
  if (!opts.create) return null;
  const uid = globalThis.crypto.randomUUID();
  const token = await signToken({ uid }, env.sessionSecret, DEMO_TTL_SECONDS);
  store.set(DEMO_COOKIE, token, { httpOnly: true, sameSite: 'lax', secure: env.isProduction, path: '/', maxAge: DEMO_TTL_SECONDS });
  return { userId: uid, mode: 'demo', isAdmin: process.env.VERITY_DEMO_ADMIN === '1' };
}

export async function clearDemoSession() {
  const store = await cookies();
  store.delete(DEMO_COOKIE);
}
