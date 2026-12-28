'use client';

import Link from 'next/link';
import { useEffect, useState, type ReactNode } from 'react';
import { ClientApiError } from '@/lib/client';
import { Icon } from './Icon';

export function Skeleton({ lines = 3, label = 'Loading' }: { lines?: number; label?: string }) {
  return (
    <div role="status" aria-live="polite" className="stack-sm">
      <span className="visually-hidden">{label}…</span>
      {Array.from({ length: lines }, (_, i) => (
        <div key={i} className="skeleton" style={{ width: `${90 - i * 12}%`, height: i === 0 ? 24 : 16 }} />
      ))}
    </div>
  );
}

const EMOJI_ICON: Record<string, string> = { '🔍': 'scan', '🗂': 'cases', '🔒': 'lock', '👪': 'family', '📡': 'radar', '🧭': 'compass' };

export function EmptyState({ emoji, title, children, action }: { emoji: string; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty">
      <span className="emoji" aria-hidden><Icon name={EMOJI_ICON[emoji] ?? 'shield'} size={34} /></span>
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {action && <div style={{ marginTop: 12 }}>{action}</div>}
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const e = error instanceof ClientApiError ? error : null;
  return (
    <div className="alert alert-error" role="alert">
      <p style={{ margin: 0 }}><strong>{e?.offline ? 'You are offline' : 'That did not work'}</strong> — {e?.message ?? 'Something went wrong.'}</p>
      {e?.correlationId && <p className="small" style={{ margin: '4px 0 0' }}>Reference: {e.correlationId}</p>}
      {onRetry && (
        <button type="button" className="btn btn-secondary btn-sm" style={{ marginTop: 8 }} onClick={onRetry}>
          Try again
        </button>
      )}
    </div>
  );
}

export function Notice({ tone = 'info', children }: { tone?: 'info' | 'success' | 'warning' | 'error'; children: ReactNode }) {
  return (
    <div className={`alert alert-${tone}`} role={tone === 'error' ? 'alert' : 'status'}>
      {children}
    </div>
  );
}

export function PageHead({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <header className="page-head row between" style={{ alignItems: 'flex-end' }}>
      <div>
        <h1>{title}</h1>
        {children && <p className="lead">{children}</p>}
      </div>
      {action}
    </header>
  );
}

export function OfflineBanner() {
  const [offline, setOffline] = useState(false);
  useEffect(() => {
    const update = () => setOffline(!navigator.onLine);
    update();
    window.addEventListener('online', update);
    window.addEventListener('offline', update);
    return () => {
      window.removeEventListener('online', update);
      window.removeEventListener('offline', update);
    };
  }, []);
  if (!offline) return null;
  return (
    <div className="banner banner-offline" role="status">
      You are offline. Checks still run on this device; saving, incidents and Family need a connection.
    </div>
  );
}

export function useOnline() {
  const [online, setOnline] = useState(true);
  useEffect(() => {
    const u = () => setOnline(navigator.onLine);
    u();
    window.addEventListener('online', u);
    window.addEventListener('offline', u);
    return () => {
      window.removeEventListener('online', u);
      window.removeEventListener('offline', u);
    };
  }, []);
  return online;
}

export function ConfirmButton({ label, confirmLabel, onConfirm, className = 'btn btn-danger btn-sm', disabled }: { label: string; confirmLabel: string; onConfirm: () => void | Promise<void>; className?: string; disabled?: boolean }) {
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  if (!asking)
    return (
      <button type="button" className={className} onClick={() => setAsking(true)} disabled={disabled}>
        {label}
      </button>
    );
  return (
    <span className="row" role="group" aria-label="Confirm action">
      <button
        type="button"
        className="btn btn-danger btn-sm"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          try {
            await onConfirm();
          } finally {
            setBusy(false);
            setAsking(false);
          }
        }}
      >
        {busy ? 'Working…' : confirmLabel}
      </button>
      <button type="button" className="btn btn-secondary btn-sm" onClick={() => setAsking(false)}>
        Cancel
      </button>
    </span>
  );
}

export function ExternalLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer">
      {children}
      <span className="visually-hidden"> (opens in a new tab)</span> ↗
    </a>
  );
}

export function BackLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <p className="small" style={{ marginBottom: 12 }}>
      <Link href={href}>← {children}</Link>
    </p>
  );
}
