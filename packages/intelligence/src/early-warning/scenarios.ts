import { BRANDS } from '@verity/core';
import { activeMoments } from './calendar';
import { LURES, type Channel, type PaymentMethod } from './ontology';
import type { TrendSignal } from './trends';

/**
 * Scenario generator. Combines ontology entities (brand × channel × lure ×
 * payment method × season/event) into ranked "likely next scenarios".
 *
 * These are SCENARIOS to prepare people for, labelled as such everywhere.
 * They are not predictions that a scam will happen and never feed a verdict.
 * Every scenario lists the evidence that drove its rank.
 */
export interface ScenarioEvidence { kind: 'season' | 'trend' | 'ct_lookalike' | 'advisory' | 'feed_volume' | 'base_rate'; detail: string; weight: number; ref?: string }

export interface Scenario {
  id: string;
  title: string;
  lure: string;
  brandId: string | null;
  channel: Channel;
  payment: PaymentMethod;
  score: number; // deterministic priority index, NOT a probability
  scoreLabel: 'priority_index_not_probability';
  label: 'scenario_not_prediction';
  evidence: ScenarioEvidence[];
  advice: string;
  jevScore?: number | null;
  rankSource?: 'jev' | 'deterministic';
}

export interface ScenarioInputs {
  now: Date;
  trends?: TrendSignal[];
  /** Count of recent CT lookalike observations per brandId. */
  ctLookalikesByBrand?: Record<string, number>;
  /** Count of recent feed observations per brandId. */
  feedByBrand?: Record<string, number>;
  /** Recent advisories (title + link + tags). */
  advisories?: { title: string; link: string; tags: { brands: string[]; lures: string[]; channels: string[] } }[];
  limit?: number;
}

const CHANNEL_WORD: Record<Channel, string> = { sms: 'texts', email: 'emails', phone: 'phone calls', social: 'social media posts', messaging: 'WhatsApp messages', web: 'fake websites', post: 'letters' };
const PAYMENT_WORD: Record<PaymentMethod, string> = { card: 'card details', bank_transfer: 'a bank transfer', gift_card: 'gift cards', crypto: 'crypto', account_takeover: 'your login details' };
const ADVICE: Record<string, string> = {
  parcel_fee: 'Couriers do not text links to pay small redelivery fees. Track parcels only in the courier\u2019s own app or website.',
  tax_refund: 'HMRC never texts or emails about refunds with a link. Sign in via GOV.UK yourself.',
  account_suspended: 'Do not use links in the message. Open the app or type the address yourself to check your account.',
  safe_account: 'Your bank will never ask you to move money to a "safe account". Hang up and call 159.',
  energy_rebate: 'Energy support is applied automatically or via your supplier\u2019s own site. Ignore rebate links.',
  vehicle_tax: 'Check vehicle tax and fines only on GOV.UK or the issuing council\u2019s website.',
  subscription_renewal: 'Check subscriptions in the official app, not via message links.',
  shopping_deal: 'Check reviews and company details; pay by card or a protected method, never bank transfer to a stranger.',
  investment: 'Check the firm on the FCA register and Warning List before investing anything.',
  family_impersonation: 'Call the person on the number you already have before sending money.',
  health_service: 'The NHS will never ask for bank details to book a test or prescription.',
  student_finance: 'Student Finance England will not ask for login details by email or text.',
  cost_of_living: 'Government payments are made automatically; you never need to apply via a text link.',
};

function brandsForLure(lure: (typeof LURES)[number], evidenceBrands: Set<string>): (string | null)[] {
  if (!lure.sectors.length && !lure.brands?.length) return [null];
  const candidates = lure.brands?.length ? lure.brands : BRANDS.filter((b) => lure.sectors.includes(b.sector)).map((b) => b.id);
  const withEvidence = candidates.filter((b) => evidenceBrands.has(b));
  const rest = candidates.filter((b) => !evidenceBrands.has(b)).slice(0, 2);
  return [...withEvidence, ...rest];
}

export function generateScenarios(i: ScenarioInputs): Scenario[] {
  const moments = activeMoments(i.now);
  const trends = i.trends ?? [];
  const ct = i.ctLookalikesByBrand ?? {};
  const feed = i.feedByBrand ?? {};
  const adv = i.advisories ?? [];
  const evidenceBrands = new Set<string>([...Object.keys(ct), ...Object.keys(feed), ...trends.filter((t) => t.dimension === 'brand').map((t) => t.value), ...adv.flatMap((a) => a.tags.brands), ...moments.flatMap((m) => m.moment.brands)]);
  const out: Scenario[] = [];
  for (const lure of LURES) {
    for (const brandId of brandsForLure(lure, evidenceBrands)) {
      for (const channel of lure.channels) {
        const payment = lure.payments[0]!;
        const ev: ScenarioEvidence[] = [{ kind: 'base_rate', detail: `Common UK lure type: ${lure.label}`, weight: lure.base }];
        let boost = 0;
        for (const m of moments) {
          if (m.moment.lures.includes(lure.id) && (!brandId || !m.moment.brands.length || m.moment.brands.includes(brandId) || m.moment.brands.some((b) => BRANDS.find((x) => x.id === b)?.sector === BRANDS.find((x) => x.id === brandId)?.sector))) {
            const w = 0.6 * m.factor;
            boost += w;
            ev.push({ kind: 'season', detail: `${m.moment.label}${m.factor < 1 ? ' (approaching)' : ' (now)'}`, weight: w, ref: m.moment.source });
          }
        }
        for (const t of trends) {
          const matches = (t.dimension === 'lure' && t.value === lure.id) || (t.dimension === 'brand' && t.value === brandId) || (t.dimension === 'channel' && t.value === channel);
          if (matches) {
            const w = Math.min(0.8, 0.15 * t.z);
            boost += w;
            ev.push({ kind: 'trend', detail: `Surge in ${t.dimension} "${t.value}": ${t.current} in ${t.windowHours}h vs baseline ${t.baselineMean}`, weight: w });
          }
        }
        if (brandId && ct[brandId]) {
          const w = Math.min(0.6, 0.15 * Math.log2(1 + ct[brandId]!));
          boost += w;
          ev.push({ kind: 'ct_lookalike', detail: `${ct[brandId]} newly certified lookalike domain(s) for this brand in CT logs (unverified)`, weight: w });
        }
        if (brandId && feed[brandId]) {
          const w = Math.min(0.5, 0.1 * Math.log2(1 + feed[brandId]!));
          boost += w;
          ev.push({ kind: 'feed_volume', detail: `${feed[brandId]} recent phishing feed listing(s) attributed to this brand`, weight: w });
        }
        const advMatches = adv.filter((a) => a.tags.lures.includes(lure.id) && (!brandId || a.tags.brands.length === 0 || a.tags.brands.includes(brandId))).slice(0, 3);
        for (const a of advMatches) {
          boost += 0.15;
          ev.push({ kind: 'advisory', detail: `Official advisory: ${a.title}`, weight: 0.15, ref: a.link });
        }
        const channelWeight = channel === lure.channels[0] ? 1 : 0.85;
        const score = Math.round(lure.base * channelWeight * (1 + boost) * 1000) / 1000;
        const brandName = brandId ? BRANDS.find((b) => b.id === brandId)?.name ?? brandId : null;
        out.push({
          id: `scn:${lure.id}:${brandId ?? 'any'}:${channel}`,
          title: `${brandName ? `${brandName} ` : ''}${lure.label.toLowerCase()} ${CHANNEL_WORD[channel]} asking for ${PAYMENT_WORD[payment]}`.replace(/^./, (c) => c.toUpperCase()),
          lure: lure.id, brandId, channel, payment, score, scoreLabel: 'priority_index_not_probability', label: 'scenario_not_prediction', evidence: ev.sort((a, b) => b.weight - a.weight), advice: ADVICE[lure.id] ?? 'Verify independently before acting.',
        });
      }
    }
  }
  // Diversity: at most 2 scenarios per lure in the final list.
  const perLure = new Map<string, number>();
  const ranked = out.sort((a, b) => b.score - a.score || a.id.localeCompare(b.id)).filter((s) => {
    const n = perLure.get(s.lure) ?? 0;
    if (n >= 2) return false;
    perLure.set(s.lure, n + 1);
    return true;
  });
  return ranked.slice(0, i.limit ?? 20).map((s) => ({ ...s, rankSource: 'deterministic' as const, jevScore: null }));
}
