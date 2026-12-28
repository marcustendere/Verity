import { createHash } from 'node:crypto';
import { normaliseUrl } from '@verity/core';
import { parse as parseDomain } from 'tldts';

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

/** Canonical host: lowercase, no trailing dot, no leading www. */
export function canonicalHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
}

/** Canonical URL used for hashing: scheme + lowercased host + path + query, no fragment, no default port. */
export function canonicalUrl(raw: string): string | null {
  const u = normaliseUrl(raw.replace(/^hxxp/i, 'http').replace(/\[\.\]/g, '.'));
  if (!u || !/^https?:$/.test(u.protocol)) return null;
  const host = canonicalHost(u.hostname);
  const port = u.port && !['80', '443'].includes(u.port) ? `:${u.port}` : '';
  const path = u.pathname === '/' ? '/' : u.pathname.replace(/\/+$/, '') || '/';
  return `${u.protocol}//${host}${port}${path}${u.search}`;
}

export function registrableDomain(host: string): string | null {
  const p = parseDomain(canonicalHost(host));
  return p.domain ?? null;
}

export const hashUrl = (raw: string) => {
  const c = canonicalUrl(raw);
  return c ? sha256Hex(`url:${c}`) : null;
};
export const hashDomain = (host: string) => sha256Hex(`domain:${canonicalHost(host)}`);
export const hashEmail = (email: string) => sha256Hex(`email:${email.trim().toLowerCase()}`);
export const hashPhone = (phone: string) => sha256Hex(`phone:${phone.replace(/[^\d+]/g, '')}`);
