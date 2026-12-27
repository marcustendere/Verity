'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { ErrorState } from '@/components/ui';
import { api } from '@/lib/client';

export default function WelcomePage() {
  const router = useRouter();
  const [step, setStep] = useState(0);
  const [name, setName] = useState('');
  const [storeChecks, setStoreChecks] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function finish() {
    setBusy(true);
    setError(null);
    try {
      await api('/api/me', { method: 'PATCH', json: { displayName: name.trim(), storeChecks, onboarded: true } });
      router.push('/');
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card" style={{ maxWidth: 640, margin: '0 auto' }}>
      <p className="small muted">Step {step + 1} of 3</p>
      <div className="progress" aria-hidden><span style={{ width: `${((step + 1) / 3) * 100}%` }} /></div>
      {step === 0 && (
        <div className="stack" style={{ marginTop: 16 }}>
          <h1>Welcome to VERITY</h1>
          <p className="lead">A calm second opinion when something feels off — and a clear plan if something has already happened.</p>
          <ul>
            <li><strong>Check</strong> messages, links, phone numbers and screenshots.</li>
            <li><strong>See the evidence</strong> — every finding shows its source and what we could not check.</li>
            <li><strong>Get help</strong> with tailored UK recovery steps and official contacts.</li>
          </ul>
          <p className="small muted">VERITY never opens suspicious links, contacts your bank, moves money or changes your accounts.</p>
          <button className="btn btn-primary" onClick={() => setStep(1)}>Get started</button>
        </div>
      )}
      {step === 1 && (
        <div className="stack" style={{ marginTop: 16 }}>
          <h1>What should we call you?</h1>
          <div className="field">
            <label htmlFor="name">First name <span className="hint">(optional — shown only to you and family members you invite)</span></label>
            <input id="name" type="text" value={name} maxLength={60} onChange={(e) => setName(e.target.value)} autoComplete="given-name" />
          </div>
          <div className="row">
            <button className="btn btn-secondary" onClick={() => setStep(0)}>Back</button>
            <button className="btn btn-primary" onClick={() => setStep(2)}>Continue</button>
          </div>
        </div>
      )}
      {step === 2 && (
        <div className="stack" style={{ marginTop: 16 }}>
          <h1>Your privacy choices</h1>
          <label className="check-row">
            <input type="checkbox" checked={storeChecks} onChange={(e) => setStoreChecks(e.target.checked)} />
            <span>
              <strong>Allow saving checks to my history</strong>
              <br />
              <span className="hint">You still choose per check. We keep a redacted preview (no card numbers, codes or contact details) and the result, deleted automatically after 90 days unless you change it.</span>
            </span>
          </label>
          <p className="small muted">You can export or delete everything at any time in Settings.</p>
          {error ? <ErrorState error={error} /> : null}
          <div className="row">
            <button className="btn btn-secondary" onClick={() => setStep(1)}>Back</button>
            <button className="btn btn-primary" onClick={finish} disabled={busy}>{busy ? 'Saving…' : 'Finish setup'}</button>
          </div>
        </div>
      )}
    </div>
  );
}
