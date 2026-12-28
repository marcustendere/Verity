import { BRANDS, type Brand } from '@verity/core';

/**
 * Scam ontology used for tagging feed items, trend detection and scenario
 * generation. These are VERITY's own categories, kept deliberately small and
 * explainable. Keyword lists are for tagging only, never for verdicts.
 */
export type Channel = 'sms' | 'email' | 'phone' | 'social' | 'messaging' | 'web' | 'post';
export type PaymentMethod = 'card' | 'bank_transfer' | 'gift_card' | 'crypto' | 'account_takeover';

export interface Lure {
  id: string;
  label: string;
  keywords: RegExp;
  sectors: Brand['sector'][];
  /** Explicit brands this lure impersonates; when set it overrides the sector list. */
  brands?: string[];
  channels: Channel[];
  payments: PaymentMethod[];
  /** Base plausibility 0..1 from VERITY's pattern library prevalence (editorial, reviewed quarterly). */
  base: number;
}

export const LURES: Lure[] = [
  { id: 'parcel_fee', label: 'Parcel redelivery or customs fee', keywords: /\b(parcel|delivery|redeliver|customs fee|postage|courier|missed delivery)\b/i, sectors: ['delivery'], channels: ['sms', 'email'], payments: ['card'], base: 0.9 },
  { id: 'tax_refund', label: 'Tax refund or penalty', keywords: /\b(tax (refund|rebate|return|penalty)|self assessment|hmrc)\b/i, sectors: ['government'], brands: ['hmrc'], channels: ['sms', 'email', 'phone'], payments: ['card', 'bank_transfer'], base: 0.8 },
  { id: 'account_suspended', label: 'Account locked or suspended', keywords: /\b(account (locked|suspended|on hold|restricted)|unusual (activity|sign-?in)|verify your (account|identity))\b/i, sectors: ['bank', 'retail', 'tech', 'telecoms'], channels: ['sms', 'email'], payments: ['account_takeover', 'card'], base: 0.85 },
  { id: 'safe_account', label: 'Bank impersonation / "safe account"', keywords: /\b(safe account|fraud team|bank impersonation|courier fraud|move your money)\b/i, sectors: ['bank'], channels: ['phone', 'sms'], payments: ['bank_transfer'], base: 0.75 },
  { id: 'energy_rebate', label: 'Energy bill rebate or grant', keywords: /\b(energy (rebate|grant|bill|support)|ofgem|price cap|winter fuel|warm home)\b/i, sectors: ['utility', 'government'], brands: ['ofgem', 'octopus', 'britishgas', 'govuk'], channels: ['email', 'sms'], payments: ['card'], base: 0.6 },
  { id: 'vehicle_tax', label: 'Vehicle tax, fines or licence', keywords: /\b(vehicle tax|driving licence|dvla|parking (fine|charge)|penalty charge|congestion charge|ulez)\b/i, sectors: ['government'], brands: ['dvla', 'govuk'], channels: ['sms', 'email'], payments: ['card'], base: 0.65 },
  { id: 'subscription_renewal', label: 'Subscription renewal or payment failed', keywords: /\b(subscription|payment (failed|declined)|renew(al)?|membership (expired|expiring)|tv licen[cs]e)\b/i, sectors: ['tech', 'retail', 'telecoms', 'government'], brands: ['netflix', 'amazon', 'apple', 'tvlicensing', 'microsoft', 'ee', 'o2', 'vodafone', 'bt'], channels: ['email', 'sms'], payments: ['card'], base: 0.7 },
  { id: 'shopping_deal', label: 'Fake shop or too-good-to-be-true deal', keywords: /\b(black friday|cyber monday|fake (shop|website)|counterfeit|deal|discount|sale)\b/i, sectors: ['retail'], channels: ['social', 'web', 'email'], payments: ['card', 'bank_transfer'], base: 0.6 },
  { id: 'investment', label: 'Investment or crypto opportunity', keywords: /\b(invest(ment)?|crypto|bitcoin|trading platform|returns|clone firm|unauthori[sz]ed firm)\b/i, sectors: ['bank'], channels: ['social', 'messaging', 'phone'], payments: ['bank_transfer', 'crypto'], base: 0.6 },
  { id: 'family_impersonation', label: '"Hi Mum/Dad" family impersonation', keywords: /\b(hi mum|hi dad|new number|family member|friend in need)\b/i, sectors: [], channels: ['messaging', 'sms'], payments: ['bank_transfer'], base: 0.55 },
  { id: 'health_service', label: 'NHS or health service impersonation', keywords: /\b(nhs|prescription|covid|vaccine|gp appointment)\b/i, sectors: ['health'], brands: ['nhs'], channels: ['sms', 'email'], payments: ['card'], base: 0.5 },
  { id: 'student_finance', label: 'Student finance or loan', keywords: /\b(student (loan|finance)|slc|maintenance loan)\b/i, sectors: ['government'], brands: ['govuk'], channels: ['email', 'sms'], payments: ['card', 'account_takeover'], base: 0.45 },
  { id: 'cost_of_living', label: 'Government payment or benefit', keywords: /\b(cost of living|benefit|universal credit|dwp|government (payment|grant))\b/i, sectors: ['government'], brands: ['govuk'], channels: ['sms', 'email'], payments: ['card', 'account_takeover'], base: 0.55 },
];

export const CHANNEL_KEYWORDS: Record<Channel, RegExp> = {
  sms: /\b(text message|sms|smishing)\b/i,
  email: /\b(e-?mail|phishing email)\b/i,
  phone: /\b(phone call|cold call|vishing|calls?)\b/i,
  social: /\b(social media|facebook|instagram|tiktok|marketplace)\b/i,
  messaging: /\b(whatsapp|telegram|messaging app)\b/i,
  web: /\b(website|fake site|online)\b/i,
  post: /\b(letter|post)\b/i,
};

export function detectBrands(text: string): string[] {
  const t = ` ${text.toLowerCase()} `;
  return BRANDS.filter((b) => b.keywords.some((k) => t.includes(k.length <= 3 ? ` ${k} ` : k))).map((b) => b.id);
}
export function detectLures(text: string): string[] {
  return LURES.filter((l) => l.keywords.test(text)).map((l) => l.id);
}
export function detectChannels(text: string): Channel[] {
  return (Object.keys(CHANNEL_KEYWORDS) as Channel[]).filter((c) => CHANNEL_KEYWORDS[c].test(text));
}
export function tagText(text: string) {
  return { brands: detectBrands(text), lures: detectLures(text), channels: detectChannels(text) };
}
export const lureById = (id: string) => LURES.find((l) => l.id === id);
