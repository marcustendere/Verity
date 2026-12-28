'use client';

import { useState } from 'react';
import { createBrowserClient } from '@supabase/ssr';
import { ErrorState, Notice, PageHead } from '@/components/ui';

const url = process.env.NEXT_PUBLIC_SUPABASE_URL ?? '';
const key = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? '';

/** Passwordless email sign-in (Supabase Auth). Only used when Supabase is configured. */
export default function SignInPage() {
  const [email, setEmail] = useState('');
  const [sent, setSent] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  if (!url || !key) {
    return (
      <div className="stack" style={{ maxWidth: 560 }}>
        <PageHead title="Sign in" />
        <Notice>This VERITY server is running in demo mode, so no sign-in is needed. Your session is private to this browser.</Notice>
      </div>
    );
  }
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const supabase = createBrowserClient(url, key);
    const { error: err } = await supabase.auth.signInWithOtp({ email, options: { emailRedirectTo: `${window.location.origin}/auth/callback` } });
    setBusy(false);
    if (err) setError(new Error(err.message));
    else setSent(true);
  }
  return (
    <div className="stack" style={{ maxWidth: 560 }}>
      <PageHead title="Sign in">We&apos;ll email you a one-time sign-in link. No password to remember.</PageHead>
      {sent ? (
        <Notice tone="success">Check your inbox for a sign-in link from VERITY. It expires shortly. VERITY will never ask you for this link or code by phone or message.</Notice>
      ) : (
        <form className="card stack" onSubmit={submit}>
          <div className="field">
            <label htmlFor="email">Email address</label>
            <input id="email" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
          </div>
          {error ? <ErrorState error={error} /> : null}
          <div><button className="btn btn-primary" disabled={busy || !email}>{busy ? 'Sending…' : 'Email me a sign-in link'}</button></div>
        </form>
      )}
    </div>
  );
}
