'use client';

import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { Suspense } from 'react';
import { assess, LIMITS, type Assessment, type InputType } from '@verity/core';
import { ActionList, FindingsList, TransparencyPanel } from '@/components/Assessment';
import { CaseDocketCard } from '@/components/CaseDocket';
import { ErrorState, Notice, PageHead, Skeleton, useOnline } from '@/components/ui';
import { api, ClientApiError } from '@/lib/client';

type Tab = 'text' | 'url' | 'phone' | 'email' | 'image';
const TABS: { id: Tab; label: string; placeholder: string; help: string }[] = [
  { id: 'text', label: 'Message', placeholder: 'Paste the text message, WhatsApp or social media message here…', help: 'Include the whole message and any links. You can remove personal details first.' },
  { id: 'url', label: 'Link', placeholder: 'e.g. royalmail-redelivery.com/track', help: 'Paste the exact address. VERITY never opens it.' },
  { id: 'phone', label: 'Phone number', placeholder: 'e.g. 07700 900123', help: 'We can explain the number type, but cannot confirm who owns it.' },
  { id: 'email', label: 'Email', placeholder: 'Paste the email including the sender address and subject…', help: 'Tip: include the "From" line — it often gives the game away.' },
  { id: 'image', label: 'Screenshot / QR', placeholder: '', help: 'We read QR codes on your device. Your image is not uploaded.' },
];

type ScanResult = Assessment & { checkId: string; stored: boolean; pending?: string[] };

async function decodeQr(file: File): Promise<string | null> {
  const { default: jsQR } = await import('jsqr');
  const bitmap = await createImageBitmap(file);
  const scale = Math.min(1, 1600 / Math.max(bitmap.width, bitmap.height));
  const canvas = document.createElement('canvas');
  canvas.width = Math.round(bitmap.width * scale);
  canvas.height = Math.round(bitmap.height * scale);
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;
  ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
  const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
  return jsQR(img.data, img.width, img.height)?.data ?? null;
}

function CheckInner() {
  const router = useRouter();
  const params = useSearchParams();
  const online = useOnline();
  const incidentId = params.get('incident') ?? undefined;
  const [tab, setTab] = useState<Tab>('text');
  const [content, setContent] = useState('');
  const [save, setSave] = useState(true);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [offlineResult, setOfflineResult] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [qr, setQr] = useState<{ status: 'idle' | 'reading' | 'found' | 'none' | 'error'; text?: string }>({ status: 'idle' });
  const [creating, setCreating] = useState(false);
  const resultRef = useRef<HTMLDivElement>(null);

  const resultKey = result?.assessmentId;
  useEffect(() => {
    if (resultKey) resultRef.current?.focus();
  }, [resultKey]);

  // Provisional results: poll for the enriched assessment (remote checks finish in the background).
  const pendingId = result && result.status === 'provisional' && result.pending?.length ? result.checkId : null;
  useEffect(() => {
    if (!pendingId) return;
    let stop = false;
    let tries = 0;
    const tick = async () => {
      if (stop || tries++ > 8) return;
      try {
        const r = await api<{ done: boolean; assessment: Assessment | null }>(`/api/v1/scan/${encodeURIComponent(pendingId)}`);
        if (r.done && r.assessment && !stop) {
          setResult((prev) => (prev && prev.checkId === pendingId ? { ...prev, ...r.assessment!, pending: [] } : prev));
          return;
        }
      } catch { /* keep the provisional result */ }
      setTimeout(tick, 1200);
    };
    const t = setTimeout(tick, 800);
    return () => { stop = true; clearTimeout(t); };
  }, [pendingId]);

  const active = TABS.find((t) => t.id === tab)!;
  const effectiveType: InputType = tab === 'image' ? (qr.text && /^(https?:\/\/|www\.)/i.test(qr.text) ? 'url' : 'text') : tab;
  const submitText = tab === 'image' ? (qr.text ?? '') : content;

  async function runCheck() {
    setError(null);
    setResult(null);
    if (!submitText.trim()) {
      setError(new ClientApiError(422, tab === 'image' ? 'Choose an image with a QR code first, or type the text you can see.' : 'Paste or type something to check.'));
      return;
    }
    setBusy(true);
    try {
      if (!online) throw new ClientApiError(0, 'offline', undefined, undefined, true);
      const r = await api<ScanResult>('/api/v1/scan', { method: 'POST', json: { inputType: effectiveType, content: submitText, consentToStore: save, incidentId } });
      setOfflineResult(false);
      setResult(r);
    } catch (e) {
      if (e instanceof ClientApiError && e.offline) {
        // Offline fallback: the same deterministic engine runs in the browser. Nothing is stored.
        const local = assess(effectiveType, submitText);
        setOfflineResult(true);
        setResult({ ...local, checkId: `local-${local.assessmentId}`, stored: false });
      } else setError(e);
    } finally {
      setBusy(false);
    }
  }

  async function createIncident() {
    if (!result) return;
    setCreating(true);
    try {
      const r = await api<{ incident: { id: string } }>('/api/v1/incidents', {
        method: 'POST',
        json: { title: `Suspicious ${active.label.toLowerCase()} — ${new Date().toLocaleDateString('en-GB')}`, incidentType: 'phishing_message', summary: result.summary.slice(0, 500), fromCheckId: result.stored ? result.checkId : undefined },
      });
      router.push(`/incidents/${r.incident.id}`);
    } catch (e) {
      setError(e);
      setCreating(false);
    }
  }

  async function onImage(file: File | undefined) {
    if (!file) return;
    if (file.size > LIMITS.maxEvidenceBytes) {
      setQr({ status: 'error', text: undefined });
      return;
    }
    setQr({ status: 'reading' });
    try {
      const text = await decodeQr(file);
      setQr(text ? { status: 'found', text } : { status: 'none' });
    } catch {
      setQr({ status: 'error' });
    }
  }

  return (
    <div className="stack">
      <PageHead title="Check something suspicious">Universal Scan: one place for messages, links, phone numbers, emails and QR codes.</PageHead>
      {incidentId && <Notice>This check will be linked to your incident.</Notice>}
      <section className="card stack" aria-label="What would you like to check?">
        <div className="tabs" role="tablist" aria-label="Type of content">
          {TABS.map((t) => (
            <button key={t.id} role="tab" type="button" className="tab" aria-selected={tab === t.id} aria-controls="scan-panel" id={`tab-${t.id}`} onClick={() => { setTab(t.id); setResult(null); setError(null); }}>
              {t.label}
            </button>
          ))}
        </div>
        <div id="scan-panel" role="tabpanel" aria-labelledby={`tab-${tab}`} className="stack">
          {tab !== 'image' ? (
            <div className="field">
              <label htmlFor="scan-input">{active.label}</label>
              <span className="hint" id="scan-help">{active.help}</span>
              {tab === 'text' || tab === 'email' ? (
                <textarea id="scan-input" aria-describedby="scan-help" value={content} maxLength={LIMITS.maxCheckChars} placeholder={active.placeholder} onChange={(e) => setContent(e.target.value)} />
              ) : (
                <input id="scan-input" type="text" inputMode={tab === 'phone' ? 'tel' : 'url'} aria-describedby="scan-help" value={content} maxLength={2048} placeholder={active.placeholder} onChange={(e) => setContent(e.target.value)} autoComplete="off" spellCheck={false} />
              )}
              <span className="hint">{content.length.toLocaleString('en-GB')} / {LIMITS.maxCheckChars.toLocaleString('en-GB')} characters</span>
            </div>
          ) : (
            <div className="stack">
              <div className="field">
                <label htmlFor="scan-image">Screenshot or photo of a QR code</label>
                <span className="hint">{active.help} Text recognition (OCR) is not enabled in this version — if there is no QR code, type the words you can see into the Message tab.</span>
                <input id="scan-image" type="file" accept="image/png,image/jpeg,image/webp,image/gif" onChange={(e) => onImage(e.target.files?.[0])} />
              </div>
              {qr.status === 'reading' && <Skeleton lines={1} label="Reading QR code" />}
              {qr.status === 'none' && <Notice tone="warning">No QR code found in that image. Try a sharper crop, or type the text into the Message tab.</Notice>}
              {qr.status === 'error' && <Notice tone="error">We could not read that image. Use a PNG, JPEG, WebP or GIF under 10 MB.</Notice>}
              {qr.status === 'found' && (
                <div className="field">
                  <label htmlFor="qr-text">We found this in the QR code — confirm before checking</label>
                  <span className="hint">Do not open it. Edit if needed, then press Check.</span>
                  <input id="qr-text" type="text" value={qr.text ?? ''} onChange={(e) => setQr({ status: 'found', text: e.target.value })} spellCheck={false} />
                </div>
              )}
            </div>
          )}
          <label className="check-row">
            <input type="checkbox" checked={save} onChange={(e) => setSave(e.target.checked)} />
            <span>
              Save this check to my history
              <br />
              <span className="hint">Stores a redacted preview and the result. Untick to check without saving anything.</span>
            </span>
          </label>
          {error ? <ErrorState error={error} /> : null}
          <div className="row">
            <button type="button" className="btn btn-primary" onClick={runCheck} disabled={busy}>
              {busy ? 'Checking…' : 'Check'}
            </button>
            {(content || result) && (
              <button type="button" className="btn btn-ghost" onClick={() => { setContent(''); setResult(null); setQr({ status: 'idle' }); setError(null); }}>
                Clear
              </button>
            )}
          </div>
        </div>
      </section>

      {busy && <div className="card"><Skeleton lines={5} label="Checking" /></div>}

      {result && (
        <div ref={resultRef} tabIndex={-1} className="stack" aria-live="polite">
          <CaseDocketCard a={result} checkId={result.checkId} inputType={effectiveType} preview={null} offline={offlineResult} onSaveToCase={offlineResult ? undefined : createIncident} savingToCase={creating} />
          <ActionList actions={result.recommendedActions} />
          <FindingsList a={result} />
          <TransparencyPanel a={result} />
          <section className="card row">
            <Link href={`/caseworker?check=${encodeURIComponent(result.checkId)}`} className="btn btn-primary">I already responded — help me</Link>
            {!offlineResult && (
              <button type="button" className="btn btn-secondary" onClick={createIncident} disabled={creating}>
                {creating ? 'Creating…' : 'Save as an incident'}
              </button>
            )}
            {result.stored && <Link href={`/checks/${result.checkId}`} className="btn btn-ghost">Open saved check</Link>}
            {!result.stored && !offlineResult && <span className="small muted">Not saved — nothing was stored.</span>}
          </section>
        </div>
      )}
    </div>
  );
}

export default function CheckPage() {
  return (
    <Suspense fallback={<Skeleton />}>
      <CheckInner />
    </Suspense>
  );
}
