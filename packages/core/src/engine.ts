import { BRANDS } from './brands';
import { classifyPhone, extractEmails, extractPaymentHandles, extractPhones, FREEMAIL_DOMAINS } from './extract';
import { runTextRules, RULESET_VERSION, type TextRule } from './rules';
import type {
  Assessment,
  Evidence,
  InputType,
  RecommendedAction,
  ScoreBand,
  Verdict,
} from './schemas';
import { analyseUrl, defang, extractUrls, hostMatchesDomain, type UrlAnalysis } from './url';
import { resource } from './resources';

export const ENGINE_SOURCE = `VERITY deterministic rules v${RULESET_VERSION}`;

/** Result from a configured reputation provider, normalised by @verity/intelligence. */
export interface ProviderObservation {
  provider: string;
  indicator: string;
  indicatorType: 'url' | 'domain' | 'phone' | 'email';
  verdict: 'malicious' | 'suspicious' | 'clean' | 'unknown' | 'unavailable';
  retrievedAt: string;
  expiresAt?: string;
  responseMs?: number;
  detail?: string;
  isDemo?: boolean;
}

export interface AssessOptions {
  now?: Date;
  observations?: ProviderObservation[];
  /** Names of reputation providers configured for this run (empty = none). */
  providersConfigured?: string[];
}

export const VERDICT_COPY: Record<Verdict, { title: string; short: string; tone: 'danger' | 'warning' | 'neutral' | 'calm' }> = {
  likely_malicious: {
    title: 'Likely malicious',
    short: 'Strong evidence this is a scam or harmful.',
    tone: 'danger',
  },
  suspicious: {
    title: 'Suspicious',
    short: 'Several warning signs, but not enough to be certain.',
    tone: 'warning',
  },
  unclear: {
    title: 'Unclear',
    short: 'Not enough information, or the signals conflict.',
    tone: 'neutral',
  },
  no_significant_indicators: {
    title: 'No significant indicators found',
    short: 'We did not find warning signs. This is not a guarantee that it is safe.',
    tone: 'calm',
  },
};

const STRENGTH_WEIGHT = { strong: 40, meaningful: 15, weak: 5, context: 0 } as const;

/**
 * Strong signals that describe clearly harmful behaviour on their own (the
 * brief's "clearly harmful behaviour" clause), so a single one is enough for
 * "likely malicious".
 */
export const DECISIVE_SIGNALS = new Set([
  'text.otp_request', 'text.safe_account', 'text.gift_card_payment', 'text.remote_access_install', 'text.secrecy',
  'combo.family_money', 'url.dangerous_scheme', 'url.userinfo', 'url.lookalike_homoglyph',
]);

export function mapVerdict(evidence: (Pick<Evidence, 'strength' | 'type'> & { id?: string })[], opts: { providerMalicious?: boolean; insufficientInput?: boolean } = {}): Verdict {
  const strong = evidence.filter((e) => e.strength === 'strong').length;
  const meaningful = evidence.filter((e) => e.strength === 'meaningful').length;
  const weak = evidence.filter((e) => e.strength === 'weak').length;
  if (opts.providerMalicious) return 'likely_malicious';
  if (evidence.some((e) => e.id && DECISIVE_SIGNALS.has(e.id))) return 'likely_malicious';
  if (strong >= 2 || (strong >= 1 && meaningful >= 1)) return 'likely_malicious';
  if (strong === 1 || meaningful >= 2 || (meaningful >= 1 && weak >= 2)) return 'suspicious';
  if (meaningful === 1 || weak >= 2) return 'unclear';
  if (opts.insufficientInput) return 'unclear';
  return 'no_significant_indicators';
}

export function scoreBandFor(verdict: Verdict): ScoreBand {
  return ({ likely_malicious: 'high', suspicious: 'elevated', unclear: 'low', no_significant_indicators: 'minimal' } as const)[verdict];
}

/** Internal, NON-PROBABILISTIC sort key (0-100). Never present this as a likelihood. */
export function sortingScore(evidence: Pick<Evidence, 'strength'>[]): number {
  return Math.min(100, evidence.reduce((acc, e) => acc + STRENGTH_WEIGHT[e.strength], 0));
}

function reliabilityFor(strength: Evidence['strength']): Evidence['reliability'] {
  return strength === 'strong' ? 'high' : strength === 'meaningful' ? 'medium' : 'low';
}

interface Ctx {
  evidence: Evidence[];
  now: string;
  seen: Set<string>;
}

function push(ctx: Ctx, e: Omit<Evidence, 'observedAt' | 'source' | 'reliability'> & Partial<Pick<Evidence, 'source' | 'reliability'>>) {
  const key = `${e.id}|${e.indicator ?? ''}`;
  if (ctx.seen.has(key)) return;
  ctx.seen.add(key);
  ctx.evidence.push({
    source: ENGINE_SOURCE,
    reliability: reliabilityFor(e.strength),
    observedAt: ctx.now,
    ...e,
  });
}

function mentionedBrands(text: string) {
  const lower = text.toLowerCase();
  return BRANDS.filter((b) => b.keywords.some((k) => new RegExp(`(^|[^a-z])${k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}([^a-z]|$)`, 'i').test(lower)));
}

export function assess(inputType: InputType, rawContent: string, options: AssessOptions = {}): Assessment {
  const now = (options.now ?? new Date()).toISOString();
  const content = rawContent.normalize('NFKC').slice(0, 20_000);
  const ctx: Ctx = { evidence: [], now, seen: new Set() };
  const limitations: string[] = [];
  const checked: string[] = [];
  const notChecked: string[] = [
    'VERITY did not open, visit or download anything from links in this content.',
    'Who really owns a phone number or email address cannot be confirmed from the text alone.',
  ];

  // ---------- Extraction ----------
  let urlStrings = extractUrls(content);
  if (inputType === 'url' && urlStrings.length === 0 && content.trim()) urlStrings = [content.trim()];
  const emails = extractEmails(content);
  const phones = inputType === 'url' ? [] : extractPhones(content);
  if (inputType === 'phone' && phones.length === 0 && /\d/.test(content)) phones.push(classifyPhone(content.trim()));
  const payments = extractPaymentHandles(content);
  const brandsInText = mentionedBrands(content);

  // ---------- URL analysis ----------
  const analyses: UrlAnalysis[] = urlStrings.slice(0, 20).map(analyseUrl);
  if (urlStrings.length > 20) limitations.push('Only the first 20 links were analysed.');
  if (analyses.length) checked.push(`${analyses.length} link${analyses.length > 1 ? 's' : ''} (address structure, look-alike brands, hosting patterns)`);
  for (const a of analyses) {
    const indicator = a.hostname ? defang(a.unicodeHostname ?? a.hostname) : defang(a.input.slice(0, 80));
    if (a.parseError && inputType === 'url') {
      push(ctx, { id: 'input.unparseable_url', type: 'input', strength: 'context', label: 'Could not read the web address', detail: a.parseError, indicator });
    }
    for (const s of a.signals) {
      push(ctx, { id: s.id, type: s.id.startsWith('url.official') ? 'domain' : 'url', strength: s.strength, label: s.label, detail: s.detail, indicator });
    }
    // Brand mentioned in text but link goes elsewhere.
    if (a.hostname && !a.officialBrand) {
      for (const b of brandsInText) {
        const official = b.officialDomains.some((d) => hostMatchesDomain(a.hostname!, d));
        if (!official && !a.signals.some((s) => s.brandId === b.id)) {
          push(ctx, {
            id: 'text.brand_link_mismatch',
            type: 'domain',
            strength: 'meaningful',
            label: `Mentions ${b.name} but links to a different website`,
            detail: `The message refers to ${b.name}, but the link goes to ${defang(a.registrableDomain ?? a.hostname)}, which is not one of its known domains.`,
            indicator,
          });
          break;
        }
      }
    }
  }
  if (analyses.some((a) => a.signals.some((s) => s.id === 'url.shortener'))) {
    limitations.push('A shortened link hides its final destination. VERITY does not follow links, so the destination is unknown.');
  }

  // ---------- Text rules ----------
  let fired: TextRule[] = [];
  if (inputType !== 'url' && inputType !== 'phone') {
    fired = runTextRules(content);
    checked.push('message wording (pressure, requests for codes, payments, logins and personal data)');
    // Remote-access mention is redundant if install rule fired.
    const hasInstall = fired.some((r) => r.id === 'text.remote_access_install');
    for (const r of fired) {
      if (hasInstall && r.id === 'text.remote_access_mention') continue;
      push(ctx, { id: r.id, type: 'text', strength: r.strength, label: r.label, detail: r.detail });
    }
    // Combination: family impersonation + money request.
    if (fired.some((r) => r.id === 'text.family_impersonation') && /(pay|transfer|send|money|bill|£\s?\d|cash|borrow|lend)/i.test(content)) {
      push(ctx, {
        id: 'combo.family_money',
        type: 'text',
        strength: 'strong',
        label: 'New-number "family member" asking for money',
        detail: 'A message from an unknown number claiming to be family and asking for money is one of the most common UK scams. Call them on their old number first.',
      });
    }
  }

  // ---------- Email indicators ----------
  if (emails.length) checked.push(`${emails.length} email address${emails.length > 1 ? 'es' : ''}`);
  for (const email of emails.slice(0, 10)) {
    const domain = email.split('@')[1] ?? '';
    if (FREEMAIL_DOMAINS.has(domain) && brandsInText.length) {
      push(ctx, {
        id: 'email.freemail_brand',
        type: 'email',
        strength: 'meaningful',
        label: `Claims to be ${brandsInText[0]!.name} but uses a free email address`,
        detail: `${defang(email)} is a personal-style address. Organisations like ${brandsInText[0]!.name} send from their own domains.`,
        indicator: defang(email),
      });
    }
    const a = analyseUrl(domain);
    for (const s of a.signals.filter((x) => x.id.startsWith('url.lookalike') || x.id === 'url.brand_in_domain' || x.id === 'url.brand_wrong_suffix')) {
      push(ctx, { id: `email.${s.id.slice(4)}`, type: 'email', strength: s.strength, label: `Email address: ${s.label.toLowerCase()}`, detail: s.detail, indicator: defang(email) });
    }
  }

  // ---------- Phone indicators ----------
  if (phones.length) checked.push(`${phones.length} phone number${phones.length > 1 ? 's' : ''} (number type only)`);
  for (const p of phones.slice(0, 10)) {
    const indicator = p.normalised;
    if (p.kind === 'uk_premium') {
      push(ctx, { id: 'phone.premium', type: 'phone', strength: 'meaningful', label: 'Premium-rate number', detail: 'Numbers starting 09 can cost a lot per minute. Scams use them to make money from your call.', indicator });
    } else if (p.kind === 'uk_personal') {
      push(ctx, { id: 'phone.personal_070', type: 'phone', strength: 'weak', label: '070 "personal number"', detail: '070 numbers can forward to anywhere in the world and cost more to call. They look like mobiles but are not.', indicator });
    } else if (p.kind === 'international') {
      push(ctx, { id: 'phone.international', type: 'phone', strength: 'weak', label: 'International number', detail: 'An overseas number claiming to be a UK organisation is worth double-checking.', indicator });
    } else if (p.kind === 'uk_short' && p.normalised === '159') {
      push(ctx, { id: 'phone.159', type: 'phone', strength: 'context', label: 'Mentions 159', detail: '159 is the genuine short code that connects you to your bank.', indicator });
    }
  }
  if (inputType === 'phone') {
    limitations.push('Caller ID and text sender names can be faked ("spoofed"). A familiar-looking number is not proof of who is calling.');
    if (phones.length === 0) {
      push(ctx, { id: 'input.unparseable_phone', type: 'input', strength: 'context', label: 'Could not read a phone number', detail: 'Enter the number with its area or mobile code, e.g. 07700 900123.' });
    }
  }
  if (brandsInText.length && phones.length && fired.some((r) => ['authority', 'threat', 'payment_redirect', 'lure'].includes(r.category))) {
    push(ctx, {
      id: 'phone.callback_request',
      type: 'phone',
      strength: 'weak',
      label: 'Asks you to call a number given in the message',
      detail: `Do not use numbers in unexpected messages. Find ${brandsInText[0]!.name}'s number yourself, or call 159 for your bank.`,
    });
  }

  // ---------- Payment handles ----------
  for (const p of payments) {
    push(ctx, {
      id: `payment.${p.kind}`,
      type: 'payment',
      strength: p.kind === 'gift_card_code' ? 'strong' : 'meaningful',
      label: p.kind === 'uk_bank_details' ? 'Includes bank details to pay into' : `Includes a ${p.display.toLowerCase()}`,
      detail: 'Unexpected requests to pay a specific account deserve extra checks. Confirm with the person or company using contact details you already trust.',
    });
  }

  // ---------- Provider observations ----------
  const obs = options.observations ?? [];
  const configured = options.providersConfigured ?? [];
  let providerMalicious = false;
  for (const o of obs) {
    if (o.verdict === 'malicious' || o.verdict === 'suspicious') {
      if (o.verdict === 'malicious' && !o.isDemo) providerMalicious = true;
      push(ctx, {
        id: `provider.${o.verdict}`,
        type: 'provider',
        strength: o.verdict === 'malicious' ? 'strong' : 'meaningful',
        label: `${o.provider} lists this ${o.indicatorType} as ${o.verdict}${o.isDemo ? ' (demo data)' : ''}`,
        detail: o.detail ?? `Reported by ${o.provider}.`,
        indicator: defang(o.indicator),
        source: o.provider,
        reliability: o.isDemo ? 'low' : 'high',
      });
      ctx.evidence[ctx.evidence.length - 1]!.observedAt = o.retrievedAt;
    } else if (o.verdict === 'clean') {
      push(ctx, {
        id: 'provider.clean',
        type: 'provider',
        strength: 'context',
        label: `${o.provider} has no record of this ${o.indicatorType}`,
        detail: 'Absence from a list does not mean something is safe — new scam sites appear constantly.',
        indicator: defang(o.indicator),
        source: o.provider,
        reliability: 'medium',
      });
    }
  }
  const unavailable = obs.filter((o) => o.verdict === 'unavailable');
  if (unavailable.length) {
    limitations.push(`Reputation lookup unavailable from: ${[...new Set(unavailable.map((u) => u.provider))].join(', ')}. The result relies on VERITY's own rules.`);
  }
  if (configured.length === 0 && (analyses.length || emails.length)) {
    limitations.push('No external reputation service is configured, so links and domains were not compared with live threat lists.');
  } else if (configured.length) {
    checked.push(`reputation lookup: ${configured.join(', ')}`);
  }

  // ---------- Verdict ----------
  const meaningfulInput = content.replace(/\s+/g, ' ').trim();
  const insufficientInput = meaningfulInput.length < 25 && analyses.length === 0 && phones.length === 0 && emails.length === 0;
  if (insufficientInput) limitations.push('There was very little to analyse. Paste the full message for a more useful check.');
  limitations.push('Rule-based checks can miss brand-new scams and occasionally flag genuine messages. Use this as one input, not the final word.');

  const verdict = mapVerdict(ctx.evidence, { providerMalicious, insufficientInput });
  const order = { strong: 0, meaningful: 1, weak: 2, context: 3 } as const;
  const evidence = [...ctx.evidence].sort((a, b) => order[a.strength] - order[b.strength]);
  const categories = new Set(fired.map((r) => r.category));

  return {
    verdict,
    scoreBand: scoreBandFor(verdict),
    sortingScore: sortingScore(evidence),
    summary: buildSummary(verdict, evidence),
    evidence,
    limitations,
    checked,
    notChecked,
    recommendedActions: recommendActions(verdict, inputType, categories, evidence),
    indicators: {
      urls: analyses.map((a) => defang(a.normalised ?? a.input)),
      domains: [...new Set(analyses.map((a) => a.registrableDomain).filter((d): d is string => !!d))],
      emails: emails.map(defang),
      phones: phones.map((p) => p.normalised),
      paymentHandles: payments.map((p) => p.display),
    },
    rulesetVersion: RULESET_VERSION,
    assessedAt: now,
    explanationSource: 'deterministic',
  };
}

function buildSummary(verdict: Verdict, evidence: Evidence[]): string {
  const top = evidence.filter((e) => e.strength !== 'context').slice(0, 2).map((e) => e.label.toLowerCase());
  switch (verdict) {
    case 'likely_malicious':
      return `This shows strong signs of a scam${top.length ? `: ${top.join('; ')}` : ''}. Do not click, reply or pay.`;
    case 'suspicious':
      return `We found warning signs${top.length ? ` (${top.join('; ')})` : ''}. Treat it with caution and verify independently.`;
    case 'unclear':
      return top.length
        ? `We found a possible warning sign (${top.join('; ')}) but not enough to be confident either way.`
        : 'There was not enough information to reach a view. Verify using contact details you already trust.';
    default:
      return 'We did not find significant warning signs. That is not a guarantee of safety — still be careful with unexpected requests for money, codes or personal details.';
  }
}

export function recommendActions(
  verdict: Verdict,
  inputType: InputType,
  categories: Set<string>,
  evidence: Evidence[],
): RecommendedAction[] {
  const actions: RecommendedAction[] = [];
  const risky = verdict === 'likely_malicious' || verdict === 'suspicious';
  const hasLink = evidence.some((e) => e.type === 'url' || e.type === 'domain');

  if (risky) {
    actions.push({ priority: 1, title: 'Do not click, reply or pay', description: 'Leave the message alone. If it claims to be from an organisation, contact them using a number or website you find yourself.' });
  }
  if (categories.has('payment_redirect') || categories.has('authority') || categories.has('otp')) {
    const r = resource('stopScams159');
    actions.push({ priority: 1, title: 'Check with your bank on 159', description: 'If this is about your bank account, hang up or ignore it and call 159 to reach your bank safely. Never move money because someone tells you to.', phone: r.phone, officialUrl: r.url });
  }
  if (categories.has('remote_access')) {
    const r = resource('fcaScreenSharing');
    actions.push({ priority: 1, title: 'Do not install remote-access apps', description: 'If you already installed one, disconnect from the internet, uninstall it and contact your bank from another device.', officialUrl: r.url });
  }
  if (risky) {
    actions.push({ priority: 2, title: 'Already responded? Get a tailored plan', description: 'If you clicked, replied, shared details or paid, the Caseworker will build a step-by-step recovery plan.', internalHref: '/caseworker' });
  }
  if (risky || verdict === 'unclear') {
    if (inputType === 'email' || evidence.some((e) => e.type === 'email')) {
      const r = resource('ncscReportEmail');
      actions.push({ priority: 2, title: 'Report the email to the NCSC', description: `Forward it to ${r.email}. It's free and helps take scam sites down.`, officialUrl: r.url });
    } else if (inputType === 'text') {
      const r = resource('ncscReportText');
      actions.push({ priority: 2, title: 'If it was a text, forward it to 7726', description: 'Forwarding to 7726 is free on most UK networks and helps your provider block the sender.', officialUrl: r.url, phone: r.phone });
    }
    if (hasLink) {
      const r = resource('ncscReportWebsite');
      actions.push({ priority: 3, title: 'Report the website', description: 'Copy the link carefully (do not open it) into the NCSC suspicious website form.', officialUrl: r.url });
    }
  }
  if (categories.has('investment') || categories.has('crypto')) {
    const r = resource('fcaFirmChecker');
    actions.push({ priority: 2, title: 'Check the firm with the FCA', description: 'Search the FCA Firm Checker and Warning List before investing. Use contact details from the register, not from the message.', officialUrl: r.url });
  }
  if (categories.has('family_impersonation')) {
    actions.push({ priority: 1, title: 'Call them on the number you already have', description: 'Speak to your family member directly before sending anything. A voice call is the quickest way to confirm.' });
  }
  if (risky) {
    actions.push({ priority: 3, title: 'Save it as evidence', description: 'Keep the message and a screenshot. Create an incident to keep everything in one timeline.', internalHref: '/incidents/new' });
  }
  if (verdict === 'unclear') {
    actions.push({ priority: 1, title: 'Verify independently before acting', description: 'Contact the sender through an official website, app or a number you already trust. If in doubt, ask someone you trust.' });
    const r = resource('citizensAdviceScams');
    actions.push({ priority: 3, title: 'Get a second opinion', description: 'Citizens Advice has a free scam checker and adviser line.', officialUrl: r.url });
  }
  if (verdict === 'no_significant_indicators') {
    actions.push({ priority: 2, title: 'Still take care', description: 'Be wary of any later request for money, codes, passwords or remote access, even if this message looks fine.' });
    actions.push({ priority: 3, title: 'Not sure? Check again with more detail', description: 'Paste the full message including sender details, or the exact link, for a more thorough check.', internalHref: '/check' });
  }
  // de-duplicate by title, keep order, sort by priority
  const seen = new Set<string>();
  return actions.filter((a) => (seen.has(a.title) ? false : (seen.add(a.title), true))).sort((a, b) => a.priority - b.priority);
}
