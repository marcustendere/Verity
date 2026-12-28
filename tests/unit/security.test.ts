import { describe, expect, it } from 'vitest';
import {
  assertSafeOutboundUrl, canViewFamilyScope, createRateLimiter, isPrivateAddress, randomToken, redact, redactedPreview, redactForLog,
  safeFetch, sha256Hex, signToken, SsrfError, validateUpload, verifyToken,
} from '@verity/security';

describe('redaction', () => {
  it('removes card numbers, sort codes, NI numbers, emails, phones, OTPs and passwords', () => {
    const r = redact('card 4111 1111 1111 1111 sort 12-34-56 NI QQ123456C email a.b@example.com call 07700 900123 code 123456 password: hunter22');
    expect(r).not.toMatch(/4111|12-34-56|QQ123456C|a\.b@example|07700|123456|hunter22/);
  });
  it('redacts secrets and JWTs', () => {
    expect(redact('token=abcdefghijklmnop1234')).toContain('[secret]');
    expect(redact('sk_live_abcdefghijkl')).toContain('[secret]');
  });
  it('log redaction omits message bodies entirely', () => {
    expect(redactForLog({ content: 'my password is x', path: '/api/check', nested: { email: 'a@b.com' } })).toEqual({ content: '[omitted]', path: '/api/check', nested: { email: '[omitted]' } });
  });
  it('preview is truncated', () => {
    expect(redactedPreview('a'.repeat(500)).length).toBeLessThanOrEqual(281);
  });
});

describe('SSRF protection', () => {
  const pub = async () => ['93.184.216.34'];
  const priv = async () => ['10.0.0.5'];
  it.each(['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '0.0.0.0', '::1', 'fd00::1', '::ffff:127.0.0.1', '100.64.0.1'])('blocks %s', (ip) => {
    expect(isPrivateAddress(ip)).toBe(true);
  });
  it('allows public addresses', () => {
    expect(isPrivateAddress('8.8.8.8')).toBe(false);
  });
  it('rejects non-https, credentials, odd ports, localhost and private DNS', async () => {
    await expect(assertSafeOutboundUrl('http://example.com', { resolve: pub })).rejects.toThrow(SsrfError);
    await expect(assertSafeOutboundUrl('https://u:p@example.com', { resolve: pub })).rejects.toThrow(/Credentials/);
    await expect(assertSafeOutboundUrl('https://example.com:8443', { resolve: pub })).rejects.toThrow(/Port/);
    await expect(assertSafeOutboundUrl('https://localhost/', { resolve: pub })).rejects.toThrow(/Private/);
    await expect(assertSafeOutboundUrl('https://169.254.169.254/latest', { resolve: pub })).rejects.toThrow(/Private/);
    await expect(assertSafeOutboundUrl('https://rebind.example.com', { resolve: priv })).rejects.toThrow(/private/);
    await expect(assertSafeOutboundUrl('https://other.com', { resolve: pub, allowedHosts: ['api.example.com'] })).rejects.toThrow(/allowlist/);
    await expect(assertSafeOutboundUrl('https://api.example.com/x', { resolve: pub, allowedHosts: ['api.example.com'] })).resolves.toBeInstanceOf(URL);
  });
  it('re-validates redirects and blocks a redirect to a private address', async () => {
    const fetchImpl = (async (url: string) => {
      if (url.startsWith('https://api.example.com')) return new Response(null, { status: 302, headers: { location: 'https://internal.example.com/' } });
      return new Response('secret');
    }) as unknown as typeof fetch;
    const resolve = async (h: string) => (h === 'internal.example.com' ? ['10.0.0.1'] : ['93.184.216.34']);
    await expect(safeFetch('https://api.example.com/', { resolve, fetchImpl })).rejects.toThrow(/private/);
  });
});

describe('upload validation', () => {
  const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3]);
  it('accepts a real PNG with matching extension', () => {
    expect(validateUpload('shot.png', png, 1000)).toEqual({ ok: true, mediaType: 'image/png' });
  });
  it('rejects mismatched extensions, executables, HTML/SVG, empty and oversize files', () => {
    expect(validateUpload('shot.pdf', png, 1000).ok).toBe(false);
    expect(validateUpload('a.png', new Uint8Array([0x4d, 0x5a, 0, 0]), 1000).ok).toBe(false);
    expect(validateUpload('a.txt', new TextEncoder().encode('<svg onload=alert(1)>'), 1000).ok).toBe(false);
    expect(validateUpload('a.txt', new Uint8Array(), 1000).ok).toBe(false);
    expect(validateUpload('a.png', png, 5).ok).toBe(false);
    expect(validateUpload('../../etc/passwd.png', png, 1000).ok).toBe(false);
  });
  it('accepts plain text', () => {
    expect(validateUpload('message.txt', new TextEncoder().encode('Hello, this is a message'), 1000).mediaType).toBe('text/plain');
  });
  it('hashes content with SHA-256', async () => {
    expect(await sha256Hex(new TextEncoder().encode('abc'))).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });
});

describe('signed tokens', () => {
  const secret = 'test-secret-at-least-16-chars';
  it('round-trips and expires', async () => {
    const t = await signToken({ id: 'e1' }, secret, 60, 1_000_000);
    expect(await verifyToken(t, secret, 1_000_000 + 30_000)).toMatchObject({ id: 'e1' });
    expect(await verifyToken(t, secret, 1_000_000 + 61_000)).toBeNull();
  });
  it('rejects tampering and wrong secrets', async () => {
    const t = await signToken({ id: 'e1' }, secret, 60);
    // Tamper a character in the middle of the signature (the final base64url char can carry only padding bits).
    const [body, sig] = t.split('.') as [string, string];
    const mid = Math.floor(sig.length / 2);
    const tampered = `${body}.${sig.slice(0, mid)}${sig[mid] === 'A' ? 'B' : 'A'}${sig.slice(mid + 1)}`;
    expect(await verifyToken(tampered, secret)).toBeNull();
    const forgedBody = `${body.slice(0, -2)}${body.endsWith('A') ? 'B' : 'A'}${body.slice(-1)}.${sig}`;
    expect(await verifyToken(forgedBody, secret)).toBeNull();
    expect(await verifyToken(t, 'another-secret-of-16-chars')).toBeNull();
    expect(randomToken().length).toBeGreaterThan(20);
  });
});

describe('rate limiting', () => {
  it('blocks after capacity and refills over time', () => {
    let t = 0;
    const rl = createRateLimiter({ capacity: 3, refillPerMinute: 3, now: () => t });
    expect([1, 2, 3].map(() => rl.consume('u').allowed)).toEqual([true, true, true]);
    const denied = rl.consume('u');
    expect(denied.allowed).toBe(false);
    expect(denied.retryAfterSeconds).toBeGreaterThan(0);
    expect(rl.consume('other').allowed).toBe(true);
    t += 20_000;
    expect(rl.consume('u').allowed).toBe(true);
  });
});

describe('family access rules', () => {
  const m = { groupOwnerId: 'owner', userId: 'member', role: 'member' as const, scopes: ['high_risk_alerts' as const], consentedAt: '2026-01-01', revokedAt: null };
  it('owner sees only consented scopes', () => {
    expect(canViewFamilyScope('owner', m, 'high_risk_alerts')).toBe(true);
    expect(canViewFamilyScope('owner', m, 'incident_status')).toBe(false);
    expect(canViewFamilyScope('stranger', m, 'high_risk_alerts')).toBe(false);
  });
  it('no access before consent or after revocation', () => {
    expect(canViewFamilyScope('owner', { ...m, consentedAt: null }, 'high_risk_alerts')).toBe(false);
    expect(canViewFamilyScope('owner', { ...m, revokedAt: '2026-02-01' }, 'high_risk_alerts')).toBe(false);
  });
});
