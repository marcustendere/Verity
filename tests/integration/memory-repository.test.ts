import { describe, expect, it } from 'vitest';
import { assess, buildTrustGraph } from '@verity/core';
import { createMemoryStore, MemoryRepository, readBlob } from '../../apps/web/src/lib/repo/memory';

const SECRET = 'integration-test-secret-123456';
const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3]);

function setup() {
  const store = createMemoryStore();
  return { store, a: new MemoryRepository(store, 'user-a', SECRET), b: new MemoryRepository(store, 'user-b', SECRET) };
}

describe('demo repository enforces the same ownership boundaries as RLS', () => {
  it('incidents, events, evidence and checks are invisible and immutable to other users', async () => {
    const { a, b } = setup();
    const inc = await a.createIncident({ title: 'Parcel scam', incidentType: 'phishing_message' });
    const ev = await a.addEvidence(inc.id, { fileName: 'shot.png', mediaType: 'image/png', bytes: png, sha256: '' });
    const a1 = assess('text', 'Pay the fee at royalmail-fee.com now');
    const chk = await a.saveCheck({ incidentId: inc.id, inputType: 'text', redactedInput: 'x', verdict: a1.verdict, status: a1.status, confidence: a1.confidence, severity: a1.severity, explanation: a1, retentionDays: 30 });
    await a.saveTrustGraph(chk.id, buildTrustGraph(a1));

    expect(await b.getIncident(inc.id)).toBeNull();
    expect(await b.listIncidents()).toEqual([]);
    expect(await b.listEvents(inc.id)).toEqual([]);
    expect(await b.listEvidence()).toEqual([]);
    expect(await b.getCheck(chk.id)).toBeNull();
    expect(await b.getTrustGraph(chk.id)).toBeNull();
    expect(await b.updateIncident(inc.id, { title: 'hacked' })).toBeNull();
    expect(await b.addEvent(inc.id, 'note', { text: 'x' })).toBeNull();
    expect(await b.addEvidence(inc.id, { fileName: 'x.png', mediaType: 'image/png', bytes: png, sha256: '' })).toBeNull();
    expect(await b.deleteEvidence(ev!.id)).toBeNull();
    expect(await b.createEvidenceUrl(ev!.id, 'http://x')).toBeNull();
    expect(await b.deleteIncident(inc.id)).toBe(false);
    expect(await b.deleteCheck(chk.id)).toBe(false);
    expect(await b.linkCheck(inc.id, chk.id)).toBe(false);
    expect((await a.getIncident(inc.id))!.title).toBe('Parcel scam');
  });

  it('timeline records lifecycle events in order and deletion cascades', async () => {
    const { store, a } = setup();
    const inc = await a.createIncident({ title: 'Account takeover', incidentType: 'account_takeover' });
    await a.updateIncident(inc.id, { status: 'monitoring' });
    const ev = await a.addEvidence(inc.id, { fileName: 'note.txt', mediaType: 'text/plain', bytes: new TextEncoder().encode('hello'), sha256: '' });
    expect(readBlob(store, ev!.storagePath)).not.toBeNull();
    expect((await a.listEvents(inc.id)).map((e) => e.eventType)).toEqual(['created', 'status_changed', 'evidence_added']);
    expect(ev!.storagePath.startsWith(`user-a/${inc.id}/`)).toBe(true);
    const url = await a.createEvidenceUrl(ev!.id, 'http://localhost');
    expect(url).toMatch(/\/api\/evidence\/download\?token=/);
    await a.deleteIncident(inc.id);
    expect(readBlob(store, ev!.storagePath)).toBeNull();
    expect(await a.listEvents(inc.id)).toEqual([]);
  });

  it('checks expire after the retention period', async () => {
    const store = createMemoryStore();
    let now = new Date('2026-12-01T00:00:00Z');
    const a = new MemoryRepository(store, 'user-a', SECRET, () => now);
    const x = assess('text', 'hello there friend, see you soon at the match');
    await a.saveCheck({ incidentId: null, inputType: 'text', redactedInput: 'x', verdict: x.verdict, status: x.status, confidence: x.confidence, severity: x.severity, explanation: x, retentionDays: 30 });
    expect(await a.listChecks()).toHaveLength(1);
    now = new Date('2027-01-05T00:00:00Z');
    expect(await a.listChecks()).toHaveLength(0);
  });

  it('family: preview, consent, scoped summaries, single-use tokens and revocation', async () => {
    const { store, a, b } = setup();
    const c = new MemoryRepository(store, 'user-c', SECRET);
    await b.updateSettings({ displayName: 'Grace' });
    expect(await a.createInvitation({ inviteeLabel: 'Mum', role: 'member', scopes: ['high_risk_alerts'] })).toBeNull(); // no group yet
    await a.createFamilyGroup('Family');
    const { token } = (await a.createInvitation({ inviteeLabel: 'Mum', role: 'member', scopes: ['high_risk_alerts'] }))!;
    expect(await a.acceptInvitation(token)).toBeNull(); // cannot accept own invitation
    expect((await b.previewInvitation(token))!.scopes).toEqual(['high_risk_alerts']);
    const { membershipId } = (await b.acceptInvitation(token))!;
    expect(await c.acceptInvitation(token)).toBeNull(); // single use
    const hr = assess('text', 'Move your savings to a safe account today, do not tell the bank.');
    await b.saveCheck({ incidentId: null, inputType: 'text', redactedInput: 'secret content', verdict: hr.verdict, status: hr.status, confidence: hr.confidence, severity: hr.severity, explanation: hr, retentionDays: 30 });
    await b.createIncident({ title: 'Private', incidentType: 'other' });
    const fam = await a.getFamily();
    expect(fam.members).toHaveLength(1);
    expect(fam.members[0]).toMatchObject({ displayName: 'Grace', highRiskChecks30d: 1, openIncidents: null });
    expect(JSON.stringify(fam)).not.toContain('secret content');
    expect(await c.revokeMembership(membershipId)).toBe(false); // strangers cannot revoke
    expect(await b.revokeMembership(membershipId)).toBe(true);
    expect((await a.getFamily()).members).toHaveLength(0);
  });

  it('account deletion removes all of the user\'s data but not other users\' data', async () => {
    const { a, b } = setup();
    await a.createIncident({ title: 'A incident', incidentType: 'other' });
    await b.createIncident({ title: 'B incident', incidentType: 'other' });
    await a.deleteAccount();
    expect(await a.listIncidents()).toEqual([]);
    expect(await b.listIncidents()).toHaveLength(1);
    const exported = await b.exportAll();
    expect(exported.format).toBe('verity-export-v1');
  });
});
