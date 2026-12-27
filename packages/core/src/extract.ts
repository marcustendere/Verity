/** Indicator extraction for emails, phone numbers and payment handles. */

export function extractEmails(text: string): string[] {
  const re = /[a-z0-9._%+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,24}/gi;
  return unique([...text.matchAll(re)].map((m) => m[0].toLowerCase()));
}

export interface PhoneIndicator {
  raw: string;
  /** Digits only, UK national format where applicable (e.g. 07700900123). */
  normalised: string;
  kind: 'uk_mobile' | 'uk_geographic' | 'uk_premium' | 'uk_personal' | 'uk_non_geographic' | 'uk_freephone' | 'uk_short' | 'international' | 'unknown';
}

export function classifyPhone(raw: string): PhoneIndicator {
  let digits = raw.replace(/[^\d+]/g, '');
  if (digits.startsWith('+44')) digits = '0' + digits.slice(3).replace(/^0/, '');
  else if (digits.startsWith('0044')) digits = '0' + digits.slice(4).replace(/^0/, '');
  if (digits.startsWith('+') || digits.startsWith('00')) {
    return { raw, normalised: digits, kind: 'international' };
  }
  let kind: PhoneIndicator['kind'] = 'unknown';
  if (/^(159|7726|101|999|111|105)$/.test(digits)) kind = 'uk_short';
  else if (/^07[1-57-9]\d{8}$/.test(digits)) kind = 'uk_mobile';
  else if (/^070\d{8}$/.test(digits)) kind = 'uk_personal';
  else if (/^09\d{8,9}$/.test(digits)) kind = 'uk_premium';
  else if (/^08(00|08)\d{6,7}$/.test(digits)) kind = 'uk_freephone';
  else if (/^0(84|87|3)\d{8}$/.test(digits)) kind = 'uk_non_geographic';
  else if (/^0[12]\d{8,9}$/.test(digits)) kind = 'uk_geographic';
  return { raw, normalised: digits, kind };
}

export function extractPhones(text: string): PhoneIndicator[] {
  const re = /(?<![\w/.-])(?:\+\d{1,3}[\s-]?(?:\(0\)[\s-]?)?\d[\d\s-]{6,14}\d|0\d[\d\s-]{8,12}\d)(?![\w/-])/g;
  const out: PhoneIndicator[] = [];
  const seen = new Set<string>();
  for (const m of text.matchAll(re)) {
    const p = classifyPhone(m[0]);
    const digitCount = p.normalised.replace(/\D/g, '').length;
    if (digitCount < 10 || digitCount > 15) continue;
    // Avoid matching sort-code/account-number pairs or dates.
    if (/^\d{2}-\d{2}-\d{2}/.test(m[0].trim())) continue;
    if (!seen.has(p.normalised)) {
      seen.add(p.normalised);
      out.push(p);
    }
  }
  return out;
}

export interface PaymentHandle {
  kind: 'uk_bank_details' | 'iban' | 'bitcoin_address' | 'ethereum_address' | 'gift_card_code';
  display: string;
}

export function extractPaymentHandles(text: string): PaymentHandle[] {
  const out: PaymentHandle[] = [];
  const sortCode = /\b\d{2}[-\s]\d{2}[-\s]\d{2}\b/;
  const acct = /\b\d{8}\b/;
  if (sortCode.test(text) && acct.test(text) && /(sort ?code|account|acc(ount)? ?(no|number)|pay(ee)?|transfer)/i.test(text)) {
    out.push({ kind: 'uk_bank_details', display: 'UK sort code and account number' });
  }
  if (/\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}(?:\s?[A-Z0-9]{1,3})?\b/.test(text)) {
    out.push({ kind: 'iban', display: 'International bank account number (IBAN)' });
  }
  if (/\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/.test(text)) {
    out.push({ kind: 'bitcoin_address', display: 'Bitcoin wallet address' });
  }
  if (/\b0x[a-fA-F0-9]{40}\b/.test(text)) {
    out.push({ kind: 'ethereum_address', display: 'Ethereum-style wallet address' });
  }
  return out;
}

export const FREEMAIL_DOMAINS = new Set([
  'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'hotmail.co.uk', 'live.com', 'live.co.uk',
  'yahoo.com', 'yahoo.co.uk', 'icloud.com', 'me.com', 'aol.com', 'proton.me', 'protonmail.com', 'gmx.com',
  'gmx.co.uk', 'mail.com', 'zoho.com', 'yandex.com',
]);

function unique<T>(xs: T[]): T[] {
  return [...new Set(xs)];
}
