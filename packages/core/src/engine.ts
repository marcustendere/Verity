import { BRANDS } from './brands';
import { classifyPhone, extractEmails, extractPaymentHandles, extractPhones, FREEMAIL_DOMAINS } from './extract';
import { runTextRules, RULESET_VERSION, type TextRule } from './rules';
import type {
  Assessment,
  AssessmentStatus,
  Confidence,
  EvidenceRecord,
  Finding,
  FindingCategory,
  Freshness,
  ImpactSeverity,
  InputType,
  PatternMatch,
  RecommendedAction,
  Reliability,
  SourceRecord,
  Strength,
  Verdict,
} from './schemas';
import { analyseUrl, defang, extractUrls, hostMatchesDomain, type UrlAnalysis } from './url';
import { resource } from './resources';
import { matchPatternLibrary, PATTERN_LIBRARY_VERSION, patternCategory } from './pattern';

/** Safe Engine decision policy version (Framework v2 §4). Bump on any policy change. */
/** UUID v4 that also works on runtimes without crypto.randomUUID (e.g. React Native). */
export function newId(): string {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (c?.randomUUID) return c.randomUUID();
  const b = new Uint8Array(16);
  if (c?.getRandomValues) c.getRandomValues(b);
  else for (let i = 0; i < 16; i++) b[i] = Math.floor(Math.random() * 256);
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const h = [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export const POLICY_VERSION = '2.0.0';
export const ENGINE_SOURCE = `VERITY deterministic rules v${RULESET_VERSION}`;
export const RULE_ENGINE_SOURCE_ID = 'src.verity.rules';
export const PATTERN_SOURCE_ID = 'src.verity.patterns';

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
  /**
   * Epistemic status of the listing. Defaults to 'verified' for non-demo
   * providers. Early-warning sources (e.g. Certificate Transparency lookalikes)
   * pass 'inference' so they can never be presented as verified facts.
   */
  assertion?: 'observation' | 'inference' | 'allegation' | 'verified';
  /** Stable source id (e.g. src.feed.phishstats). Derived from the name when absent. */
  sourceId?: string;
}

export interface AssessOptions {
  now?: Date;
  observations?: ProviderObservation[];
  /** Names of reputation providers configured for this run (empty = none). */
  providersConfigured?: string[];
  /** Tenant-scoped matches against the user's own history (computed by the caller). */
  historyMatches?: PatternMatch[];
  /** Set when enrichment is still running (e.g. isolated URL inspection queued). */
  enrichmentPending?: boolean;
  assessmentId?: string;
}

export const VERDICT_COPY: Record<Verdict, { title: string; short: string; tone: 'danger' | 'warning' | 'neutral' | 'calm' }> = {
  confirmed_threat: { title: 'Confirmed threat', short: 'An authoritative source has listed this as malicious.', tone: 'danger' },
  high_risk: { title: 'High-risk indicators', short: 'Strong warning signs consistent with a scam or harmful content.', tone: 'danger' },
  suspicious: { title: 'Suspicious indicators', short: 'Some warning signs. Not enough to be certain — verify before acting.', tone: 'warning' },
  no_known_threat: { title: 'No known threat found', short: 'We found no significant warning signs. This is not proof that it is safe.', tone: 'calm' },
  unable_to_assess: { title: 'Unable to assess', short: 'There was not enough usable information to reach a view.', tone: 'neutral' },
};

/** Display order for the verdict scale (most to least concerning; abstention shown separately). */
export const VERDICT_SCALE: Verdict[] = ['confirmed_threat', 'high_risk', 'suspicious', 'no_known_threat'];

const STRENGTH_WEIGHT = { strong: 40, meaningful: 15, weak: 5, context: 0 } as const;

/**
 * Strong signals that describe clearly harmful behaviour on their own, so a
 * single one is enough for "high_risk".
 */
export const DECISIVE_SIGNALS = new Set([
  'text.otp_request', 'text.safe_account', 'text.gift_card_payment', 'text.remote_access_install', 'text.secrecy',
  'combo.family_money', 'url.dangerous_scheme', 'url.userinfo', 'url.lookalike_homoglyph', 'url.executable_download',
]);

/** Internal signal produced by extractors/rules before policy is applied. */
export interface Signal {
  id: string;
  type: EvidenceRecord['type'];
  label: string;
  detail: string;
  strength: Strength;
  source: string;
  sourceId: string;
  observedAt: string;
  expiresAt?: string | null;
  reliability: Reliability;
  indicator?: string;
  assertion?: Finding['assertion'];
  category?: FindingCategory;
  brandId?: string;
}

export function mapVerdict(
  signals: (Pick<Signal, 'strength'> & { id?: string })[],
  opts: { confirmedByAuthority?: boolean; insufficientInput?: boolean } = {},
): Verdict {
  const strong = signals.filter((e) => e.strength === 'strong').length;
  const meaningful = signals.filter((e) => e.strength === 'meaningful').length;
  const weak = signals.filter((e) => e.strength === 'weak').length;
  if (opts.confirmedByAuthority) return 'confirmed_threat';
  if (signals.some((e) => e.id && DECISIVE_SIGNALS.has(e.id))) return 'high_risk';
  if (strong >= 2 || (strong >= 1 && meaningful >= 1)) return 'high_risk';
  if (strong === 1 || meaningful >= 1 || weak >= 2) return 'suspicious';
  if (opts.insufficientInput) return 'unable_to_assess';
  return 'no_known_threat';
}

/** Heuristic sort index (0-100). NON-PROBABILISTIC — never present as a likelihood. */
export function riskIndex(signals: Pick<Signal, 'strength'>[]): number {
  return Math.min(100, signals.reduce((acc, e) => acc + STRENGTH_WEIGHT[e.strength], 0));
}
/** @deprecated v1 name kept for compatibility. */
export const sortingScore = riskIndex;

const CATEGORY_BY_PREFIX: [RegExp, FindingCategory][] = [
  [/^(url\.(lookalike|brand_|punycode)|text\.brand_link_mismatch|email\.|text\.authority|text\.family_impersonation)/, 'impersonation'],
  [/^(text\.(credentials|otp_request|personal_data)|url\.(lure_path|userinfo|free_hosting))/, 'credential_harvesting'],
  [/^(text\.(safe_account|gift_card_payment|crypto_payment|guaranteed_returns|delivery_fee|prize_refund)|payment\.|phone\.premium|combo\.family_money)/, 'payment_pressure'],
  [/^(text\.remote_access|url\.(dangerous_scheme|executable_download))/, 'malware'],
  [/^url\.embedded_redirect/, 'credential_harvesting'],
];

export function categoryFor(signalId: string): FindingCategory {
  if (signalId.startsWith('pattern.')) return patternCategory(signalId.slice('pattern.'.length));
  return CATEGORY_BY_PREFIX.find(([re]) => re.test(signalId))?.[1] ?? 'other';
}

export function freshnessOf(observedAt: string, expiresAt: string | null | undefined, now: Date): Freshness {
  if (expiresAt && new Date(expiresAt) < now) return 'stale';
  const ageH = (now.getTime() - new Date(observedAt).getTime()) / 3_600_000;
  if (ageH <= 24) return 'current';
  if (ageH <= 24 * 7) return 'ageing';
  return 'stale';
}

function reliabilityFor(strength: Strength): Reliability {
  return strength === 'strong' ? 'high' : strength === 'meaningful' ? 'medium' : 'low';
}

interface Ctx {
  signals: Signal[];
  now: string;
  seen: Set<string>;
}

type PushInput = Omit<Signal, 'observedAt' | 'source' | 'sourceId' | 'reliability'> & Partial<Pick<Signal, 'source' | 'sourceId' | 'reliability' | 'observedAt'>>;

function push(ctx: Ctx, e: PushInput) {
  const key = `${e.id}|${e.indicator ?? ''}`;
  if (ctx.seen.has(key)) return;
  ctx.seen.add(key);
  ctx.signals.push({
    source: ENGINE_SOURCE,
    sourceId: RULE_ENGINE_SOURCE_ID,
    reliability: reliabilityFor(e.strength),
    observedAt: ctx.now,
    assertion: 'observation',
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
  const ctx: Ctx = { signals: [], now, seen: new Set() };
  const nowDate = options.now ?? new Date();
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
      push(ctx, { id: s.id, type: s.id.startsWith('url.official') ? 'domain' : 'url', strength: s.strength, label: s.label, detail: s.detail, indicator, brandId: s.brandId, assertion: s.brandId && s.id !== 'url.official_domain' ? 'inference' : 'observation' });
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
            brandId: b.id,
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
  let confirmedByAuthority = false;
  const providerSourceId = (o: ProviderObservation) => o.sourceId ?? `src.provider.${o.provider.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
  for (const o of obs) {
    const fresh = !o.expiresAt || new Date(o.expiresAt) > nowDate;
    if (o.verdict === 'malicious' || o.verdict === 'suspicious') {
      const assertion = o.assertion ?? (o.isDemo ? 'allegation' : 'verified');
      if (o.verdict === 'malicious' && !o.isDemo && fresh && assertion === 'verified') confirmedByAuthority = true;
      push(ctx, {
        id: `provider.${o.verdict}`,
        type: 'provider',
        strength: o.verdict === 'malicious' && fresh ? 'strong' : 'meaningful',
        label: `${o.provider} lists this ${o.indicatorType} as ${o.verdict}${o.isDemo ? ' (demo data)' : ''}`,
        detail: (o.detail ?? `Reported by ${o.provider}.`) + (fresh ? '' : ' This listing has expired, so it is treated as stale.'),
        indicator: defang(o.indicator),
        source: o.provider,
        sourceId: providerSourceId(o),
        reliability: o.isDemo ? 'low' : 'high',
        observedAt: o.retrievedAt,
        expiresAt: o.expiresAt ?? null,
        assertion,
        category: 'other',
      });
    } else if (o.verdict === 'clean') {
      push(ctx, {
        id: 'provider.clean',
        type: 'provider',
        strength: 'context',
        label: `${o.provider} has no record of this ${o.indicatorType}`,
        detail: 'Absence from a list does not mean something is safe — new scam sites appear constantly.',
        indicator: defang(o.indicator),
        source: o.provider,
        sourceId: providerSourceId(o),
        reliability: 'medium',
        observedAt: o.retrievedAt,
        expiresAt: o.expiresAt ?? null,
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

  // ---------- Pattern intelligence (weak signals only) ----------
  const patterns: PatternMatch[] = [];
  if (inputType === 'text' || inputType === 'email') {
    for (const m of matchPatternLibrary(content)) {
      patterns.push(m);
      push(ctx, { id: `pattern.${m.patternId}`, type: 'text', strength: 'weak', label: `Resembles a known scam type: ${m.name}`, detail: m.explanation, source: `VERITY pattern library v${PATTERN_LIBRARY_VERSION}`, sourceId: PATTERN_SOURCE_ID, assertion: 'inference' });
    }
  }
  for (const m of options.historyMatches ?? []) patterns.push(m);

  // ---------- Verdict ----------
  const meaningfulInput = content.replace(/\s+/g, ' ').trim();
  const unparseable = (inputType === 'url' && analyses.every((a) => !!a.parseError)) || (inputType === 'phone' && phones.length === 0);
  const insufficientInput = unparseable || (meaningfulInput.length < 25 && analyses.length === 0 && phones.length === 0 && emails.length === 0);
  if (insufficientInput) limitations.push('There was very little to analyse. Paste the full message for a more useful check.');
  limitations.push('Rule-based checks can miss brand-new scams and occasionally flag genuine messages. Use this as one input, not the final word.');

  const signals = ctx.signals;
  const verdict = mapVerdict(signals, { confirmedByAuthority, insufficientInput });
  const order = { strong: 0, meaningful: 1, weak: 2, context: 3 } as const;
  signals.sort((a, b) => order[a.strength] - order[b.strength]);
  const categories = new Set(fired.map((r) => r.category));

  // Evidence, sources and findings (every finding references evidence and source IDs).
  const evidence: EvidenceRecord[] = [];
  const sourcesById = new Map<string, SourceRecord>();
  sourcesById.set(RULE_ENGINE_SOURCE_ID, { sourceId: RULE_ENGINE_SOURCE_ID, name: ENGINE_SOURCE, kind: 'rule_engine', reliability: 'medium', version: RULESET_VERSION, authoritative: false });
  if (patterns.some((p) => p.source === 'pattern_library')) sourcesById.set(PATTERN_SOURCE_ID, { sourceId: PATTERN_SOURCE_ID, name: 'VERITY pattern library (illustrative templates)', kind: 'pattern_library', reliability: 'low', version: PATTERN_LIBRARY_VERSION, authoritative: false });
  for (const o of obs) {
    const id = providerSourceId(o);
    if (!sourcesById.has(id)) sourcesById.set(id, { sourceId: id, name: o.provider, kind: o.isDemo ? 'demo_fixture' : 'reputation_provider', reliability: o.isDemo ? 'low' : 'high', version: 'external', authoritative: !o.isDemo });
  }
  const findings: Finding[] = signals.map((sig, i) => {
    const evidenceId = `ev-${i + 1}`;
    evidence.push({
      evidenceId,
      type: sig.type,
      value: sig.indicator ?? (sig.type === 'text' ? 'Message wording' : sig.label),
      extractor: sig.type === 'provider' ? 'reputation-adapter' : sig.type === 'text' ? 'text-rules' : `${sig.type}-extractor`,
      observedAt: sig.observedAt,
    });
    return {
      findingId: `fd-${i + 1}`,
      signalId: sig.id,
      category: sig.category && sig.category !== 'other' ? sig.category : categoryFor(sig.id),
      title: sig.label,
      description: sig.detail,
      strength: sig.strength,
      evidenceIds: [evidenceId],
      sourceIds: [sig.sourceId],
      confidence: sig.reliability === 'high' ? 'high' : sig.reliability === 'medium' ? 'medium' : 'low',
      reliability: sig.reliability,
      freshness: freshnessOf(sig.observedAt, sig.expiresAt, nowDate),
      observedAt: sig.observedAt,
      expiresAt: sig.expiresAt ?? null,
      ruleVersion: sig.sourceId === PATTERN_SOURCE_ID ? `patterns@${PATTERN_LIBRARY_VERSION}` : sig.type === 'provider' ? 'external' : `rules@${RULESET_VERSION}`,
      assertion: sig.assertion ?? 'observation',
      relatedBrand: sig.brandId ?? null,
    };
  });

  // Contradictions and uncertainty.
  const contradictions: string[] = [];
  const riskFindings = findings.filter((f) => f.strength === 'strong' || f.strength === 'meaningful');
  if (findings.some((f) => f.signalId === 'url.official_domain') && riskFindings.length) {
    contradictions.push('A link matches an official domain, but other content shows warning signs. Genuine sites can be abused, and messages can mix real and fake links.');
  }
  if (findings.some((f) => f.signalId === 'provider.clean') && riskFindings.length) {
    contradictions.push('A reputation service has no record of the link, while VERITY\'s rules found warning signs. New scam sites are often not yet listed.');
  }
  if (findings.some((f) => f.freshness === 'stale')) {
    limitations.push('Some evidence is stale (older than its validity window) and was given less weight.');
  }
  const status: AssessmentStatus = verdict === 'unable_to_assess' ? 'unable_to_assess' : unavailable.length || options.enrichmentPending ? 'provisional' : 'completed';
  if (status === 'provisional') limitations.push('This is a provisional result: some enrichment was unavailable or is still pending.');

  const categoriesFound = new Set(riskFindings.map((f) => f.category));
  let confidence: Confidence =
    verdict === 'confirmed_threat' || (verdict === 'high_risk' && categoriesFound.size >= 2) ? 'high' : verdict === 'high_risk' || riskFindings.length >= 2 ? 'medium' : 'low';
  if (verdict === 'no_known_threat') confidence = findings.some((f) => f.signalId === 'provider.clean') && findings.some((f) => f.signalId === 'url.official_domain') ? 'medium' : 'low';
  if ((contradictions.length || status === 'provisional') && confidence !== 'low') confidence = confidence === 'high' ? 'medium' : 'low';

  const severity: ImpactSeverity =
    verdict === 'no_known_threat' || verdict === 'unable_to_assess'
      ? 'low'
      : findings.some((f) => ['text.safe_account', 'text.otp_request', 'text.remote_access_install', 'text.secrecy', 'combo.family_money'].includes(f.signalId))
        ? 'critical'
        : categoriesFound.has('credential_harvesting') || categoriesFound.has('malware') || verdict === 'confirmed_threat'
          ? 'high'
          : categoriesFound.size
            ? 'moderate'
            : 'low';
  const sourceReliability: Reliability = [...sourcesById.values()].some((x) => x.authoritative && obs.some((o) => !o.isDemo && o.verdict !== 'unavailable')) ? 'high' : 'medium';
  const freshness: Freshness = findings.some((f) => f.freshness === 'stale') ? 'stale' : findings.some((f) => f.freshness === 'ageing') ? 'ageing' : 'current';

  return {
    assessmentId: options.assessmentId ?? newId(),
    status,
    verdict,
    riskScore: riskIndex(signals),
    riskScoreLabel: 'heuristic_index_not_probability',
    confidence,
    severity,
    sourceReliability,
    freshness,
    summary: buildSummary(verdict, findings),
    findings,
    evidence,
    sources: [...sourcesById.values()],
    contradictions,
    patterns,
    claimedBrands: brandsInText.map((b) => b.id),
    limitations,
    checked,
    notChecked,
    recommendedActions: recommendActions(verdict, inputType, categories, findings),
    indicators: {
      urls: analyses.map((a) => defang(a.normalised ?? a.input)),
      domains: [...new Set(analyses.map((a) => a.registrableDomain).filter((d): d is string => !!d))],
      emails: emails.map(defang),
      phones: phones.map((p) => p.normalised),
      paymentHandles: payments.map((p) => p.display),
    },
    engineVersions: { policy: POLICY_VERSION, rules: RULESET_VERSION, model: 'none' },
    assessedAt: now,
    explanationSource: 'deterministic',
  };
}

function buildSummary(verdict: Verdict, findings: Finding[]): string {
  const top = findings.filter((e) => e.strength !== 'context').slice(0, 2).map((e) => e.title.toLowerCase());
  switch (verdict) {
    case 'confirmed_threat':
      return `An authoritative source lists this as malicious${top.length ? ` (${top.join('; ')})` : ''}. Do not click, reply or pay.`;
    case 'high_risk':
      return `This shows high-risk warning signs${top.length ? `: ${top.join('; ')}` : ''}. Do not click, reply or pay.`;
    case 'suspicious':
      return `We found warning signs${top.length ? ` (${top.join('; ')})` : ''}. They are not conclusive, so verify independently before acting.`;
    case 'unable_to_assess':
      return 'There was not enough usable information to reach a view. Paste the full message or exact link, or verify using contact details you already trust.';
    default:
      return 'No known threat found. That is not proof of safety — still be careful with unexpected requests for money, codes or personal details.';
  }
}

export function recommendActions(
  verdict: Verdict,
  inputType: InputType,
  categories: Set<string>,
  evidence: Pick<Finding, 'strength' | 'signalId'>[],
): RecommendedAction[] {
  const actions: RecommendedAction[] = [];
  const risky = verdict === 'confirmed_threat' || verdict === 'high_risk' || verdict === 'suspicious';
  const hasLink = evidence.some((e) => /^(url\.|text\.brand_link|provider\.)/.test(e.signalId));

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
  if (risky || verdict === 'unable_to_assess') {
    if (inputType === 'email' || evidence.some((e) => e.signalId.startsWith('email.'))) {
      const r = resource('ncscReportEmail');
      actions.push({ priority: 2, title: 'Report the email to the NCSC', description: `Forward it to ${r.email}. It's free and helps take scam sites down.`, officialUrl: r.url });
    } else if (inputType === 'text') {
      const r = resource('ncscReportText');
      actions.push({ priority: 2, title: 'If it was a text, forward it to 7726', description: 'Forward the text (do not call) to 7726. It is free on most UK networks and helps your provider block the sender.', officialUrl: r.url });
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
  if (verdict === 'unable_to_assess') {
    actions.push({ priority: 1, title: 'Verify independently before acting', description: 'Contact the sender through an official website, app or a number you already trust. If in doubt, ask someone you trust.' });
    const r = resource('citizensAdviceScams');
    actions.push({ priority: 3, title: 'Get a second opinion', description: 'Citizens Advice has a free scam checker and adviser line.', officialUrl: r.url });
  }
  if (verdict === 'no_known_threat') {
    actions.push({ priority: 2, title: 'Still take care', description: 'Be wary of any later request for money, codes, passwords or remote access, even if this message looks fine.' });
    actions.push({ priority: 3, title: 'Not sure? Check again with more detail', description: 'Paste the full message including sender details, or the exact link, for a more thorough check.', internalHref: '/check' });
  }
  // de-duplicate by title, keep order, sort by priority
  const seen = new Set<string>();
  return actions.filter((a) => (seen.has(a.title) ? false : (seen.add(a.title), true))).sort((a, b) => a.priority - b.priority);
}
