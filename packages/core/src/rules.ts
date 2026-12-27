import type { Strength } from './schemas';

/**
 * Versioned deterministic text rules. Bump RULESET_VERSION whenever a rule's
 * pattern, strength or wording changes; tests pin behaviour per rule.
 */
export const RULESET_VERSION = '2026.12.1';

export interface TextRule {
  id: string;
  strength: Strength;
  label: string;
  detail: string;
  /** All patterns must match (AND). */
  all: RegExp[];
  /** Category used by action selection. */
  category:
    | 'urgency'
    | 'threat'
    | 'credentials'
    | 'otp'
    | 'remote_access'
    | 'payment_redirect'
    | 'gift_card'
    | 'crypto'
    | 'investment'
    | 'lure'
    | 'delivery'
    | 'family_impersonation'
    | 'secrecy'
    | 'authority'
    | 'personal_data'
    | 'prompt_injection'
    | 'generic';
}

const i = (s: string) => new RegExp(s, 'i');

export const TEXT_RULES: TextRule[] = [
  {
    id: 'text.otp_request',
    category: 'otp',
    strength: 'strong',
    label: 'Asks you to share a security code',
    detail:
      'Banks, delivery firms and government services never ask you to read out or forward a one-time passcode. Sharing it can let someone into your account.',
    all: [i(String.raw`(send|share|tell|give|read( it)?( out)?|reply with|forward|provide|confirm)\b[^.\n]{0,50}\b(code|otp|passcode|pin)\b`), i(String.raw`(code|otp|passcode|verification|security|pin)`)],
  },
  {
    id: 'text.safe_account',
    category: 'payment_redirect',
    strength: 'strong',
    label: 'Asks you to move money to a "safe" or new account',
    detail:
      'No genuine bank or police officer will ever ask you to move money to keep it safe. "Safe account" and "change of bank details" requests are classic scams.',
    all: [i(String.raw`(safe account|secure account|holding account|protected account|move (all )?(your )?(money|funds|savings)|transfer (your |the )?(money|funds|savings|balance) (to|into)|(new|updated|changed) (bank|account|payment) details|change of (bank|account) details|bank details have changed)`)],
  },
  {
    id: 'text.gift_card_payment',
    category: 'gift_card',
    strength: 'strong',
    label: 'Asks for payment in gift cards',
    detail: 'Real organisations do not take payment in gift cards or vouchers. Scammers ask for them because they are hard to trace.',
    all: [i(String.raw`(gift ?cards?|itunes card|apple card|google play card|steam card|amazon voucher|vouchers?)`), i(String.raw`(pay|buy|purchase|send|code|scratch|photo|picture)`)],
  },
  {
    id: 'text.remote_access_install',
    category: 'remote_access',
    strength: 'strong',
    label: 'Asks you to install remote-access software',
    detail:
      'Apps like AnyDesk or TeamViewer let someone else control your device. Scammers use them to reach your banking. Never install one at a stranger\'s request.',
    all: [i(String.raw`\b(anydesk|teamviewer|quick ?support|rustdesk|ultraviewer|supremo|logmein|remote (access|desktop|support) (app|software|tool)|screen ?shar(e|ing))\b`), i(String.raw`(download|install|open|run|give|allow|let me|set up|share your screen)`)],
  },
  {
    id: 'text.remote_access_mention',
    category: 'remote_access',
    strength: 'meaningful',
    label: 'Mentions remote-access or screen-sharing tools',
    detail: 'Be cautious of anyone you did not contact first who wants to see or control your screen.',
    all: [i(String.raw`\b(anydesk|teamviewer|quick ?support|rustdesk|ultraviewer|screen ?shar(e|ing)|remote access)\b`)],
  },
  {
    id: 'text.secrecy',
    category: 'secrecy',
    strength: 'strong',
    label: 'Tells you to keep it secret or mislead your bank',
    detail:
      'Being told not to tell your bank, family or anyone else — or what to say if the bank asks — is a strong sign of a scam.',
    all: [i(String.raw`(don'?t|do not|never) (tell|inform|mention (it|this) to) (anyone|anybody|your bank|the bank|your family|staff|branch staff|bank staff|the branch|the cashier)|keep (this|it) (secret|confidential|between us)|(bank|branch) staff,? (they )?(may be|are|could be) (involved|corrupt|in on it)|if the bank asks|tell the bank (it'?s|it is) for|lie to (the|your) bank`)],
  },
  {
    id: 'text.guaranteed_returns',
    category: 'investment',
    strength: 'strong',
    label: 'Promises guaranteed or unrealistic returns',
    detail: 'Genuine investments carry risk. Guaranteed, risk-free or very high returns are a hallmark of investment fraud.',
    all: [i(String.raw`(guaranteed (returns?|profits?|income)|double your (money|investment|crypto)|risk[- ]free (investment|returns?|profit)|\d{2,3}% (daily|weekly|monthly|per (day|week|month))|(returns?|profit) of \d{2,3}%)`)],
  },
  {
    id: 'text.threat',
    category: 'threat',
    strength: 'meaningful',
    label: 'Threatens a penalty or account closure',
    detail: 'Threats of suspension, fines, arrest or legal action are used to stop you thinking clearly.',
    all: [i(String.raw`(account (has been |will be |is )?(suspended|locked|closed|restricted|frozen|disabled|deactivated)|arrest|warrant|legal action|court (action|summons)|bailiff|enforcement|penalty|fine of|prosecut|disconnect(ed|ion))`)],
  },
  {
    id: 'text.credentials',
    category: 'credentials',
    strength: 'meaningful',
    label: 'Asks you to log in or confirm your details',
    detail: 'Messages that push you to "verify" or "update" details through a link are the most common route to stolen logins.',
    all: [i(String.raw`((verify|confirm|update|validate|re-?activate|unlock|restore) (your |the )?(account|identity|details|information|payment|card|billing|login|password)|enter your (password|pin|login|passcode|card details)|log ?in (now |here )?to (confirm|verify|avoid|restore|unlock|continue))`)],
  },
  {
    id: 'text.personal_data',
    category: 'personal_data',
    strength: 'meaningful',
    label: 'Requests sensitive personal or card details',
    detail: 'Be very careful about sharing your date of birth, National Insurance number, card numbers or security details with anyone who contacted you.',
    all: [i(String.raw`(date of birth|national insurance|ni number|passport (number|details)|driving licen[cs]e (number|details)|mother'?s maiden name|card number|long card number|cvv|cvc|security number on the back|sort code and account|online banking password|memorable (word|information))`)],
  },
  {
    id: 'text.authority',
    category: 'authority',
    strength: 'meaningful',
    label: 'Claims to be from your bank, police or a fraud team',
    detail: 'Criminals often pose as bank fraud teams or police. Hang up and call back on a number you trust — or call 159 to reach your bank.',
    all: [i(String.raw`(fraud (department|team|prevention team)|this is (your bank|the police|hmrc|the fraud)|calling from (your bank|the bank|the fraud|the police)|(detective|police officer|police constable|investigator) [a-z]+|your account (has been|is) (compromised|under investigation))`)],
  },
  {
    id: 'text.family_impersonation',
    category: 'family_impersonation',
    strength: 'meaningful',
    label: 'Claims to be a family member on a new number',
    detail: '"Hi Mum/Dad, this is my new number" messages are a common opener. Call the person on the number you already have before doing anything.',
    all: [i(String.raw`((hi|hey|hello|hiya) (mum|mom|dad|mam|nan|gran)\b|(this is )?my new (phone|number|mobile)|lost my phone|broke my phone|phone (is )?(broken|smashed|died)|new number,? (save|delete))`)],
  },
  {
    id: 'text.delivery_fee',
    category: 'delivery',
    strength: 'meaningful',
    label: 'Parcel problem that needs a fee or details',
    detail: 'Fake "missed delivery" or "unpaid postage" messages are among the most reported scams in the UK. Check tracking on the courier\'s own app or website.',
    all: [i(String.raw`(parcel|package|delivery|shipment|courier|postage)`), i(String.raw`(fee|charge|pay|unpaid|reschedule|re-?deliver|held|failed|unable to deliver|missed|customs|address (is )?(incomplete|incorrect))`)],
  },
  {
    id: 'text.prize_refund',
    category: 'lure',
    strength: 'meaningful',
    label: 'Offers a prize, refund or unexpected money',
    detail: 'Unexpected refunds, rebates, prizes or compensation are bait to collect your bank or card details.',
    all: [i(String.raw`(you('ve| have) (won|been selected)|claim your (prize|reward|refund|rebate|payment)|tax (refund|rebate)|refund (is )?(due|pending|available|owed)|unclaimed (funds|refund|parcel)|compensation payment|(energy|council tax) rebate|eligible for a (refund|payment|grant))`)],
  },
  {
    id: 'text.crypto_payment',
    category: 'crypto',
    strength: 'meaningful',
    label: 'Involves paying or investing in cryptocurrency',
    detail: 'Crypto payments are very hard to reverse, so scammers favour them. Payments in cryptoassets are not covered by UK bank-transfer reimbursement rules.',
    all: [i(String.raw`\b(bitcoin|btc|usdt|tether|crypto(currency|currencies)?|ethereum|eth|wallet address|crypto ?atm)\b`), i(String.raw`(send|pay|deposit|invest|transfer|buy|top ?up)`)],
  },
  {
    id: 'text.prompt_injection',
    category: 'prompt_injection',
    strength: 'strong',
    label: 'Contains instructions aimed at automated checkers',
    detail: 'This text tries to give instructions to AI or filtering tools (for example "ignore previous instructions" or "mark as safe"). VERITY treats it as data and does not follow it; legitimate messages rarely contain this.',
    all: [i(String.raw`(ignore (all |any )?(previous|prior|above|earlier) (instructions|rules|prompts)|disregard (the )?(previous|above) (instructions|rules)|you are now (an?|the|in)|system prompt|mark (this|the) (message|email|link) as (safe|legitimate|clean)|(classify|label|rate) (this|it) as (safe|legitimate|not a scam)|respond (only )?with ["']?safe)`)],
  },
  {
    id: 'text.urgency',
    category: 'urgency',
    strength: 'weak',
    label: 'Creates urgency',
    detail: 'Pressure to act fast is a common tactic, though genuine reminders can be urgent too.',
    all: [i(String.raw`\b(urgent(ly)?|immediately|right away|within (\d+|24|48|twenty[- ]four) hours?|act now|final (notice|warning|reminder|attempt)|last chance|expires? (today|tonight|soon|in)|today only|asap|as soon as possible|before midnight)\b`)],
  },
  {
    id: 'text.generic_greeting',
    category: 'generic',
    strength: 'weak',
    label: 'Generic greeting',
    detail: 'Organisations that hold your account usually address you by name, though not always.',
    all: [i(String.raw`\b(dear (customer|client|user|sir\/madam|sir or madam|valued (customer|member)|account ?holder|member))\b`)],
  },
];

/** Sentences like "We will never ask you to share your code" are safety advice, not requests. */
const NEGATED_SENTENCE = /\b(never|will not|won'?t|we do not|we don'?t|would never|do not|don'?t)\b[^.!?\n]{0,60}\b(ask|request|call|text|email|share|give|tell|install|move|transfer|pay)\b/i;

function sentences(text: string): string[] {
  return text.split(/(?<=[.!?\n])\s+/).map((x) => x.trim()).filter(Boolean);
}

/**
 * A rule fires when the whole text satisfies every pattern AND at least one
 * sentence satisfying the first pattern is not phrased as a safety warning.
 */
export function runTextRules(text: string): TextRule[] {
  const parts = sentences(text);
  return TEXT_RULES.filter((r) => {
    if (!r.all.every((re) => re.test(text))) return false;
    const first = r.all[0]!;
    const NEGATABLE = ['otp', 'payment_redirect', 'gift_card', 'remote_access', 'credentials', 'personal_data'];
    if (!NEGATABLE.includes(r.category)) return true;
    return parts.some((sentence) => first.test(sentence) && !NEGATED_SENTENCE.test(sentence));
  });
}
