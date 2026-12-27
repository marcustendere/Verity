import { resource, RESOURCES_VERIFIED_ON, type ResourceId } from './resources';

/**
 * Payment Rescue: UK-specific recovery routes per payment type.
 * Facts are taken from the linked official pages (verified on RESOURCES_VERIFIED_ON).
 * VERITY never promises recovery and never contacts anyone on the user's behalf.
 */
export interface RescueStep {
  title: string;
  detail: string;
  resourceId?: ResourceId;
}
export interface RescueGuide {
  slug: string;
  title: string;
  summary: string;
  timeCritical: string;
  steps: RescueStep[];
  keyFacts: string[];
  doNot: string[];
  sources: ResourceId[];
  verifiedOn: string;
}

export const RESCUE_GUIDES: RescueGuide[] = [
  {
    slug: 'bank-transfer',
    title: 'Bank transfer & APP fraud',
    summary: 'You were tricked into sending money by bank transfer (an "authorised push payment").',
    timeCritical: 'Call your bank immediately — speed improves the chance of stopping or tracing the money.',
    steps: [
      { title: 'Call your bank now', detail: 'Call 159 or the number on the back of your card. Say you have been the victim of a scam and give the payment details.', resourceId: 'stopScams159' },
      { title: 'Ask for an APP reimbursement claim', detail: 'Ask the bank to log a reimbursement claim under the Payment Systems Regulator rules and note the date you reported it.', resourceId: 'psrAppReimbursement' },
      { title: 'Report the crime', detail: 'Report to Report Fraud (England, Wales, Northern Ireland) or Police Scotland on 101, or let your bank report on your behalf. Keep the reference number.', resourceId: 'reportFraud' },
      { title: 'Respond to your bank promptly', detail: 'Reply to genuine requests for information quickly — but check any request really comes from your bank by calling them back.' },
      { title: 'Escalate if needed', detail: 'If you disagree with the outcome, you can take your complaint to the Financial Ombudsman Service for free.', resourceId: 'financialOmbudsman' },
    ],
    keyFacts: [
      'Covers UK-to-UK transfers over Faster Payments or CHAPS made on or after 7 October 2024.',
      'Report as soon as possible and within 13 months of the payment.',
      'The maximum claim under the scheme is £85,000; firms may choose to pay more.',
      'Firms may apply an optional excess of up to £100 (not for vulnerable customers).',
      'Most claims should be decided within 5 business days; firms can "stop the clock" but must decide within 35 business days.',
      'Exceptions include gross negligence (a high bar, not applied to vulnerable customers) or being complicit in the fraud.',
      'Card, cash and cheque payments have different protections.',
    ],
    doNot: ['Do not pay anyone who offers to recover your money for a fee.', 'Do not use phone numbers or links from the scam messages.'],
    sources: ['psrAppReimbursement', 'stopScams159', 'reportFraud', 'financialOmbudsman'],
    verifiedOn: RESOURCES_VERIFIED_ON,
  },
  {
    slug: 'card',
    title: 'Card payment',
    summary: 'You paid by debit or credit card for something that was fake, or card details were stolen.',
    timeCritical: 'Tell your card provider straight away so they can block the card and dispute payments.',
    steps: [
      { title: 'Contact your card provider', detail: 'Use the number on the back of your card or call 159 if your bank supports it. Ask them to cancel the card.', resourceId: 'stopScams159' },
      { title: 'Ask for a chargeback', detail: 'For goods or services that never arrived or were not as described, ask for a chargeback. Claims usually need to be made within 120 days.', resourceId: 'moneyHelperCard' },
      { title: 'Section 75 for credit cards', detail: 'If you paid any part of an item costing more than £100 and up to £30,000 by credit card, the card company can be jointly responsible with the seller.', resourceId: 'moneyHelperCard' },
      { title: 'Unauthorised payments', detail: 'If you did not make or approve the payment, say it was unauthorised — your provider must investigate under separate rules.' },
      { title: 'Report the crime', detail: 'Report to Report Fraud or Police Scotland (101).', resourceId: 'reportFraud' },
    ],
    keyFacts: [
      'Chargeback is a card-scheme process, not a legal right, but most UK providers use it.',
      'Section 75 does not generally apply when you pay through a third-party wallet such as a logged-in PayPal account.',
    ],
    doNot: ['Do not share the new card number or security code with anyone who calls you.'],
    sources: ['moneyHelperCard', 'stopScams159', 'reportFraud'],
    verifiedOn: RESOURCES_VERIFIED_ON,
  },
  {
    slug: 'crypto',
    title: 'Cryptocurrency',
    summary: 'You sent crypto to a scammer, or were drawn into a fake crypto investment.',
    timeCritical: 'Contact the exchange or wallet provider immediately — some can freeze funds still on their platform.',
    steps: [
      { title: 'Contact the platform', detail: 'Report the transaction through the exchange\'s official help centre. Record wallet addresses, transaction IDs (hashes), dates and amounts.' },
      { title: 'Tell your bank if you paid by transfer or card', detail: 'If money left your bank account to buy the crypto, tell your bank too.', resourceId: 'stopScams159' },
      { title: 'Report it', detail: 'Report to Report Fraud (England, Wales, Northern Ireland) or Police Scotland on 101. You can also report an investment scam firm to the FCA on 0800 111 6768.', resourceId: 'reportFraud' },
      { title: 'Check the firm', detail: 'See whether the platform is on the FCA Warning List of unauthorised firms.', resourceId: 'fcaWarningList' },
    ],
    keyFacts: [
      'Transfers made in cryptoassets are not UK bank transfers, so the APP reimbursement rules do not cover them.',
      'Recovery is often difficult. Be realistic and avoid anyone promising to get it back.',
    ],
    doNot: ['Do not pay "recovery" companies or "blockchain investigators" who contact you.', 'Do not send more money to "unlock" a withdrawal.'],
    sources: ['fcaCrypto', 'fcaWarningList', 'fcaRecoveryRoom', 'reportFraud'],
    verifiedOn: RESOURCES_VERIFIED_ON,
  },
  {
    slug: 'account-takeover',
    title: 'Account takeover',
    summary: 'Someone has got into your email, bank, social media or shopping account.',
    timeCritical: 'Secure your email first — it is the key to resetting everything else.',
    steps: [
      { title: 'Use official account recovery', detail: 'Go to the provider\'s own help pages (type the address yourself) and follow its recovery steps.', resourceId: 'ncscHackedAccount' },
      { title: 'Check email forwarding rules', detail: 'Remove forwarding rules or filters you did not set up.', resourceId: 'ncscHackedAccount' },
      { title: 'Change passwords and log out everywhere', detail: 'Change the password for the account and any account sharing it, then sign out all other devices.', resourceId: 'ncscHackedAccount' },
      { title: 'Turn on 2-step verification', detail: 'Add 2-step verification or a passkey to important accounts.', resourceId: 'ncscHackedAccount' },
      { title: 'If it is a bank account', detail: 'Call your bank on 159 or the number on your card immediately.', resourceId: 'stopScams159' },
      { title: 'Report money lost', detail: 'If you lost money, tell your bank and report to Report Fraud or Police Scotland (101).', resourceId: 'reportFraud' },
    ],
    keyFacts: ['Warn your contacts so they ignore messages from your account asking for money or codes.'],
    doNot: ['Do not reuse the old password anywhere.'],
    sources: ['ncscHackedAccount', 'stopScams159', 'reportFraud'],
    verifiedOn: RESOURCES_VERIFIED_ON,
  },
  {
    slug: 'identity',
    title: 'Identity details shared',
    summary: 'You shared your date of birth, address, National Insurance number or ID documents.',
    timeCritical: 'There is usually time to act calmly, but start today.',
    steps: [
      { title: 'Check your credit reports', detail: 'Look for searches or accounts you do not recognise. Statutory credit reports are free.' },
      { title: 'Consider Protective Registration', detail: 'Cifas Protective Registration flags your details so lenders make extra checks (£30 for two years as of December 2026).', resourceId: 'cifasProtectiveRegistration' },
      { title: 'Tell your bank if banking details were shared', detail: 'Call 159 or the number on your card.', resourceId: 'stopScams159' },
      { title: 'Report it', detail: 'If your identity has been used, report to Report Fraud or Police Scotland (101).', resourceId: 'reportFraud' },
    ],
    keyFacts: ['Protective Registration does not affect your credit score and is not insurance against losses.'],
    doNot: ['Do not pay for "identity repair" services that cold-call you.'],
    sources: ['cifasProtectiveRegistration', 'reportFraud'],
    verifiedOn: RESOURCES_VERIFIED_ON,
  },
];

export function rescueGuide(slug: string): RescueGuide | undefined {
  return RESCUE_GUIDES.find((g) => g.slug === slug);
}

export function rescueSources(guide: RescueGuide) {
  return guide.sources.map((id) => resource(id));
}
