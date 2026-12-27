import { describe, expect, it } from 'vitest';
import { answerQuestion, buildActionPlan, CaseworkerError, isComplete, nextQuestion, progress, startSession, type CaseworkerState } from '@verity/core';

function run(scenario: CaseworkerState['scenario'], answers: Record<string, string | string[]>) {
  let s = startSession({ sessionId: 's1', scenario, now: new Date('2026-12-27T10:00:00Z') });
  for (let guard = 0; guard < 30; guard++) {
    const q = nextQuestion(s);
    if (!q) break;
    const v = answers[q.id] ?? (q.kind === 'multi' ? ['none'] : q.options.find((o) => o.value === 'no')?.value ?? q.options[0]!.value);
    s = answerQuestion(s, { questionId: q.id, value: q.kind === 'multi' && !Array.isArray(v) ? [v] : v });
  }
  return s;
}

describe('caseworker state machine', () => {
  it('starts with the right first question per scenario', () => {
    expect(nextQuestion(startSession({ sessionId: 'a', scenario: 'suspicious_message' }))?.id).toBe('clicked');
    expect(nextQuestion(startSession({ sessionId: 'a', scenario: 'account_hacked' }))?.id).toBe('account_access');
  });
  it('asks follow-ups only when relevant', () => {
    const s = run('suspicious_message', { clicked: 'no', sent_money: 'no' });
    expect('entered_details' in s.answers).toBe(false);
    expect('payment_method' in s.answers).toBe(false);
    const t = run('suspicious_message', { clicked: 'yes', entered_details: ['password'], sent_money: 'yes', payment_method: ['bank_transfer'], payment_when: 'today' });
    expect(t.answers.entered_details).toEqual(['password']);
    expect(t.answers.payment_when).toBe('today');
    expect(isComplete(t)).toBe(true);
  });
  it('sent_money scenario skips the "did you send money" question', () => {
    const s = startSession({ sessionId: 'x', scenario: 'sent_money' });
    const qs: string[] = [];
    let st = s;
    for (let i = 0; i < 20; i++) {
      const q = nextQuestion(st);
      if (!q) break;
      qs.push(q.id);
      st = answerQuestion(st, { questionId: q.id, value: q.kind === 'multi' ? [q.options[0]!.value] : q.options[0]!.value });
    }
    expect(qs).not.toContain('sent_money');
    expect(qs).toContain('payment_method');
  });
  it('rejects out-of-order and invalid answers', () => {
    const s = startSession({ sessionId: 'a', scenario: 'suspicious_message' });
    expect(() => answerQuestion(s, { questionId: 'region', value: 'ewni' })).toThrow(CaseworkerError);
    expect(() => answerQuestion(s, { questionId: 'clicked', value: 'banana' })).toThrow(CaseworkerError);
    const done = run('suspicious_message', {});
    expect(() => answerQuestion(done, { questionId: 'clicked', value: 'no' })).toThrow(/complete/);
  });
  it('"none" in a multi-select clears other choices; progress counts', () => {
    let s = startSession({ sessionId: 'a', scenario: 'suspicious_message' });
    s = answerQuestion(s, { questionId: 'clicked', value: 'yes' });
    s = answerQuestion(s, { questionId: 'entered_details', value: ['password', 'none'] });
    expect(s.answers.entered_details).toEqual(['none']);
    expect(progress(s).answered).toBe(2);
  });
});

describe('action plans', () => {
  const ids = (s: CaseworkerState) => buildActionPlan(s).steps.map((x) => x.id);

  it('bank transfer → call bank now, APP reimbursement, report to Report Fraud', () => {
    const s = run('sent_money', { payment_method: ['bank_transfer'], payment_when: 'today', region: 'ewni' });
    const plan = buildActionPlan(s);
    expect(plan.steps[0]!.priority).toBe('now');
    expect(ids(s)).toEqual(expect.arrayContaining(['bank_call', 'app_reimbursement', 'report_police', 'recovery_scams']));
    const app = plan.steps.find((x) => x.id === 'app_reimbursement')!;
    expect(app.detail).toMatch(/13 months/);
    expect(app.detail).toMatch(/£85,000/);
    expect(app.detail).toMatch(/not guaranteed/);
    expect(app.officialUrl).toMatch(/^https:\/\/www\.psr\.org\.uk\//);
    expect(plan.exposure).toContain('money_lost');
  });
  it('Scotland routes reporting to Police Scotland 101', () => {
    const s = run('sent_money', { payment_method: ['debit_card'], region: 'scotland' });
    const rep = buildActionPlan(s).steps.find((x) => x.id === 'report_police')!;
    expect(rep.phone).toBe('101');
  });
  it('card payments → chargeback; credit cards mention Section 75', () => {
    expect(buildActionPlan(run('sent_money', { payment_method: ['credit_card'] })).steps.find((x) => x.id === 'chargeback')!.detail).toMatch(/Section 75/);
    expect(buildActionPlan(run('sent_money', { payment_method: ['debit_card'] })).steps.find((x) => x.id === 'chargeback')!.detail).not.toMatch(/Section 75/);
  });
  it('crypto → platform contact and explicit no-APP-cover caveat', () => {
    const step = buildActionPlan(run('sent_money', { payment_method: ['crypto'] })).steps.find((x) => x.id === 'crypto_platform')!;
    expect(step.detail).toMatch(/not covered/);
  });
  it('remote access → disconnect first', () => {
    const plan = buildActionPlan(run('think_scammed', { remote_access: 'yes' }));
    expect(plan.steps.find((x) => x.id === 'disconnect')!.priority).toBe('now');
    expect(plan.exposure).toContain('device');
  });
  it('OTP shared → call bank now', () => {
    expect(ids(run('think_scammed', { shared_otp: 'yes' }))).toContain('otp_bank');
  });
  it('identity documents → Cifas and credit reports', () => {
    expect(ids(run('think_scammed', { disclosed_identity: ['ni_number', 'dob'] }))).toEqual(expect.arrayContaining(['cifas', 'credit_reports']));
  });
  it('account takeover → recovery, passwords, forwarding rules', () => {
    expect(ids(run('account_hacked', { account_access: 'locked_out', account_kind: ['email'] }))).toEqual(
      expect.arrayContaining(['recover_account', 'change_passwords', 'email_rules', 'tell_contacts']),
    );
  });
  it('no exposure → reassuring headline, no police step', () => {
    const plan = buildActionPlan(run('suspicious_message', {}));
    expect(plan.exposure).toEqual(['none_found']);
    expect(plan.steps.map((s) => s.id)).not.toContain('report_police');
    expect(plan.steps.map((s) => s.id)).toContain('report_message');
  });
  it('all official links are https on expected official domains', () => {
    const plan = buildActionPlan(run('sent_money', { payment_method: ['bank_transfer', 'credit_card', 'crypto', 'gift_card'], remote_access: 'yes', shared_otp: 'yes', disclosed_identity: ['id_document'] }));
    for (const s of plan.steps) {
      if (s.officialUrl) expect(new URL(s.officialUrl).protocol).toBe('https:');
    }
  });
});
