'use client';

/** Browser-side API helper: same-origin JSON calls with friendly, safe errors. */
export class ClientApiError extends Error {
  constructor(public status: number, message: string, public correlationId?: string, public fields?: Record<string, string[]>, public offline = false) {
    super(message);
  }
}

export async function api<T>(path: string, init: RequestInit & { json?: unknown } = {}): Promise<T> {
  const { json, ...rest } = init;
  let res: Response;
  try {
    res = await fetch(path, {
      ...rest,
      headers: { ...(json !== undefined ? { 'content-type': 'application/json' } : {}), ...(rest.headers ?? {}) },
      body: json !== undefined ? JSON.stringify(json) : rest.body,
      credentials: 'same-origin',
      cache: 'no-store',
    });
  } catch {
    throw new ClientApiError(0, "You appear to be offline, or VERITY couldn't be reached. Check your connection and try again.", undefined, undefined, true);
  }
  if (res.status === 401 && typeof window !== 'undefined' && !window.location.pathname.startsWith('/signin')) {
    window.location.assign('/signin');
  }
  if (!res.ok) {
    let body: { error?: { message?: string; correlationId?: string; fields?: Record<string, string[]> } } = {};
    try {
      body = await res.json();
    } catch {
      /* non-JSON error */
    }
    throw new ClientApiError(res.status, body.error?.message ?? 'Something went wrong. Please try again.', body.error?.correlationId, body.error?.fields);
  }
  return (await res.json()) as T;
}

export function formatDate(iso: string | null | undefined, withTime = true) {
  if (!iso) return '—';
  return new Date(iso).toLocaleString('en-GB', { timeZone: 'Europe/London', day: 'numeric', month: 'short', year: 'numeric', ...(withTime ? { hour: '2-digit', minute: '2-digit' } : {}) });
}

export function formatBytes(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
