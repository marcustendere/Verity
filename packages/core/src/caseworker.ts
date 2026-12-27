import { z } from 'zod';
import { resource } from './resources';

/**
 * Guided Scam Caseworker: a deterministic state machine that asks only the
 * questions relevant to the user's situation and produces a prioritised,
 * tailored action plan. No AI is involved in deciding the steps.
 */

export const ScenarioSchema = z.enum(['suspicious_message', 'think_scammed', 'sent_money', 'account_hacked']);
export type Scenario = z.infer<typeof ScenarioSchema>;

export const SCENARIO_LABELS: Record<Scenario, { title: string; description: string }> = {
  suspicious_message: { title: 'I received something suspicious', description: 'A text, email, call or message I am unsure about.' },
  think_scammed: { title: 'I think I have been scammed', description: 'I responded, shared details or something feels wrong.' },
  sent_money: { title: 'I sent money to someone', description: 'I paid by bank transfer, card, crypto or another way.' },
  account_hacked: { title: 'An account has been taken over', description: 'I am locked out or see activity I do not recognise.' },
};

export interface QuestionOption {
  value: string;
  label: string;
}
export interface Question {
  id: string;
  prompt: string;
  help?: string;
  kind: 'single' | 'multi';
  options: QuestionOption[];
}

export type Answers = Record<string, string | string[]>;

export interface CaseworkerState {
  sessionId: string;
  scenario: Scenario;
  answers: Answers;
  incidentId?: string | null;
  initialCheckId?: string | null;
  createdAt: string;
  updatedAt: string;
}

const YES_NO_UNSURE: QuestionOption[] = [
  { value: 'yes', label: 'Yes' },
  { value: 'no', label: 'No' },
  { value: 'unsure', label: "I'm not sure" },
];
const YES_NO: QuestionOption[] = [
  { value: 'yes', label: 'Yes' },
  { value: 'no', label: 'No' },
];

const yes = (v: unknown) => v === 'yes' || v === 'unsure';

interface QuestionDef extends Question {
  when?: (a: Answers, s: Scenario) => boolean;
}

export const QUESTIONS: QuestionDef[] = [
  {
    id: 'account_access',
    prompt: 'Can you still sign in to the affected account?',
    kind: 'single',
    options: [
      { value: 'locked_out', label: "No, I'm locked out" },
      { value: 'has_access', label: 'Yes, but I see things I did not do' },
      { value: 'unsure', label: "I'm not sure" },
    ],
    when: (_a, s) => s === 'account_hacked',
  },
  {
    id: 'account_kind',
    prompt: 'What kind of account is it?',
    kind: 'multi',
    options: [
      { value: 'email', label: 'Email' },
      { value: 'bank', label: 'Bank or payment app' },
      { value: 'social', label: 'Social media or messaging' },
      { value: 'shopping', label: 'Shopping or other' },
    ],
    when: (_a, s) => s === 'account_hacked',
  },
  {
    id: 'clicked',
    prompt: 'Did you click or tap a link, or scan a QR code, in the message?',
    kind: 'single',
    options: YES_NO_UNSURE,
    when: (_a, s) => s !== 'account_hacked',
  },
  {
    id: 'entered_details',
    prompt: 'Did you type anything into the page that opened?',
    help: 'Choose everything that applies.',
    kind: 'multi',
    options: [
      { value: 'password', label: 'A password' },
      { value: 'card', label: 'Card details' },
      { value: 'bank_login', label: 'Online banking login' },
      { value: 'identity', label: 'Name, address or date of birth' },
      { value: 'none', label: 'Nothing' },
    ],
    when: (a) => yes(a.clicked),
  },
  {
    id: 'replied',
    prompt: 'Did you reply, call back or speak to them?',
    kind: 'single',
    options: YES_NO,
    when: (_a, s) => s !== 'account_hacked',
  },
  {
    id: 'downloaded',
    prompt: 'Did you open an attachment or install an app or file they sent?',
    kind: 'single',
    options: YES_NO_UNSURE,
  },
  {
    id: 'remote_access',
    prompt: 'Did anyone ask you to install an app that lets them see or control your screen (for example AnyDesk or TeamViewer)?',
    kind: 'single',
    options: YES_NO_UNSURE,
  },
  {
    id: 'shared_otp',
    prompt: 'Did you share a security code that was sent to your phone or email?',
    help: 'Sometimes called a one-time passcode, OTP or verification code.',
    kind: 'single',
    options: YES_NO_UNSURE,
  },
  {
    id: 'disclosed_identity',
    prompt: 'Did you share any of these?',
    kind: 'multi',
    options: [
      { value: 'dob', label: 'Date of birth' },
      { value: 'address', label: 'Home address' },
      { value: 'ni_number', label: 'National Insurance number' },
      { value: 'id_document', label: 'Passport or driving licence' },
      { value: 'none', label: 'None of these' },
    ],
  },
  {
    id: 'sent_money',
    prompt: 'Did you send any money or make a payment?',
    kind: 'single',
    options: YES_NO,
    when: (_a, s) => s !== 'sent_money',
  },
  {
    id: 'payment_method',
    prompt: 'How did you pay?',
    help: 'Choose everything that applies.',
    kind: 'multi',
    options: [
      { value: 'bank_transfer', label: 'Bank transfer (including mobile banking)' },
      { value: 'debit_card', label: 'Debit card' },
      { value: 'credit_card', label: 'Credit card' },
      { value: 'crypto', label: 'Cryptocurrency' },
      { value: 'gift_card', label: 'Gift cards or vouchers' },
      { value: 'cash', label: 'Cash or a courier collected it' },
      { value: 'other', label: 'Something else (e.g. PayPal, money transfer)' },
    ],
    when: (a, s) => s === 'sent_money' || a.sent_money === 'yes',
  },
  {
    id: 'payment_when',
    prompt: 'When was the most recent payment?',
    kind: 'single',
    options: [
      { value: 'today', label: 'Today or in the last 24 hours' },
      { value: 'this_month', label: 'In the last few weeks' },
      { value: 'within_13_months', label: 'Within the last 13 months' },
      { value: 'older', label: 'More than 13 months ago' },
    ],
    when: (a, s) => s === 'sent_money' || a.sent_money === 'yes',
  },
  {
    id: 'region',
    prompt: 'Where do you live?',
    help: 'This decides which police reporting service applies.',
    kind: 'single',
    options: [
      { value: 'ewni', label: 'England, Wales or Northern Ireland' },
      { value: 'scotland', label: 'Scotland' },
    ],
  },
];

export function applicableQuestions(state: Pick<CaseworkerState, 'answers' | 'scenario'>): QuestionDef[] {
  return QUESTIONS.filter((q) => !q.when || q.when(state.answers, state.scenario));
}

export function nextQuestion(state: Pick<CaseworkerState, 'answers' | 'scenario'>): Question | null {
  const q = applicableQuestions(state).find((x) => !(x.id in state.answers));
  if (!q) return null;
  const { when: _when, ...rest } = q;
  return rest;
}

export function progress(state: Pick<CaseworkerState, 'answers' | 'scenario'>): { answered: number; total: number } {
  const qs = applicableQuestions(state);
  return { answered: qs.filter((q) => q.id in state.answers).length, total: qs.length };
}

export class CaseworkerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CaseworkerError';
  }
}

export function startSession(input: { sessionId: string; scenario: Scenario; incidentId?: string | null; initialCheckId?: string | null; now?: Date }): CaseworkerState {
  const t = (input.now ?? new Date()).toISOString();
  return {
    sessionId: input.sessionId,
    scenario: input.scenario,
    answers: {},
    incidentId: input.incidentId ?? null,
    initialCheckId: input.initialCheckId ?? null,
    createdAt: t,
    updatedAt: t,
  };
}

export const CaseworkerAnswerSchema = z.object({
  questionId: z.string().min(1).max(40),
  value: z.union([z.string().max(40), z.array(z.string().max(40)).max(10)]),
});

/** Applies an answer to the CURRENT question only. Throws CaseworkerError on invalid input. */
export function answerQuestion(state: CaseworkerState, answer: z.infer<typeof CaseworkerAnswerSchema>, now?: Date): CaseworkerState {
  const q = nextQuestion(state);
  if (!q) throw new CaseworkerError('This session is already complete.');
  if (q.id !== answer.questionId) throw new CaseworkerError('That answer is for a different question. Please refresh and try again.');
  const allowed = new Set(q.options.map((o) => o.value));
  let value: string | string[];
  if (q.kind === 'single') {
    if (typeof answer.value !== 'string' || !allowed.has(answer.value)) throw new CaseworkerError('Please choose one of the options.');
    value = answer.value;
  } else {
    const arr = Array.isArray(answer.value) ? answer.value : [answer.value];
    if (arr.length === 0 || arr.some((v) => !allowed.has(v))) throw new CaseworkerError('Please choose at least one option.');
    value = arr.includes('none') ? ['none'] : [...new Set(arr)];
  }
  return { ...state, answers: { ...state.answers, [q.id]: value }, updatedAt: (now ?? new Date()).toISOString() };
}

// ---------------- Action plan ----------------

export type StepPriority = 'now' | 'today' | 'this_week';
export interface PlanStep {
  id: string;
  priority: StepPriority;
  title: string;
  detail: string;
  officialUrl?: string;
  phone?: string;
  internalHref?: string;
}
export type Exposure = 'money_lost' | 'account_or_credentials' | 'device' | 'identity' | 'contact_only' | 'none_found';
export interface ActionPlan {
  exposure: Exposure[];
  headline: string;
  steps: PlanStep[];
  reassurance: string;
  generatedAt: string;
}

const PRIORITY_ORDER: Record<StepPriority, number> = { now: 0, today: 1, this_week: 2 };

export function buildActionPlan(state: Pick<CaseworkerState, 'answers' | 'scenario'>, now?: Date): ActionPlan {
  const a = state.answers;
  const steps: PlanStep[] = [];
  const add = (s: PlanStep) => {
    if (!steps.some((x) => x.id === s.id)) steps.push(s);
  };
  const methods = (Array.isArray(a.payment_method) ? a.payment_method : []) as string[];
  const paid = state.scenario === 'sent_money' || a.sent_money === 'yes';
  const entered = (Array.isArray(a.entered_details) ? a.entered_details : []) as string[];
  const disclosed = (Array.isArray(a.disclosed_identity) ? a.disclosed_identity : []) as string[];
  const accountKinds = (Array.isArray(a.account_kind) ? a.account_kind : []) as string[];
  const scotland = a.region === 'scotland';
  const exposure = new Set<Exposure>();

  const bank = resource('stopScams159');
  const callBank = (id: string, why: string): PlanStep => ({
    id,
    priority: 'now',
    title: 'Call your bank now',
    detail: `${why} Call 159 or the number on the back of your card — never a number from the message. Ask them to stop or freeze payments and to note the fraud on your account.`,
    phone: bank.phone,
    officialUrl: bank.url,
  });

  // ----- Money -----
  if (paid) {
    exposure.add('money_lost');
    if (methods.includes('bank_transfer') || methods.length === 0) {
      add(callBank('bank_call', 'Speed matters: banks can sometimes stop or recover a transfer if told quickly.'));
      const psr = resource('psrAppReimbursement');
      const late = a.payment_when === 'older';
      add({
        id: 'app_reimbursement',
        priority: 'today',
        title: 'Ask about APP fraud reimbursement',
        detail:
          'If you were tricked into making a UK bank transfer (Faster Payments or CHAPS) on or after 7 October 2024, your bank must consider reimbursing you. Report it as soon as possible and within 13 months of the payment. Claims up to £85,000 are covered; firms may apply an excess of up to £100 (not for vulnerable customers), and most decisions should come within 5 business days (up to 35 if more information is needed). Reimbursement is not guaranteed — for example if a firm finds gross negligence or complicity.' +
          (late ? ' Your payment may be outside the 13-month window, but still report it: your bank may consider it under other rules.' : ''),
        officialUrl: psr.url,
      });
      const fos = resource('financialOmbudsman');
      add({ id: 'ombudsman', priority: 'this_week', title: 'If the bank says no, you can complain', detail: 'If you are unhappy with the bank\'s decision, ask for its final response and then contact the Financial Ombudsman Service, which is free.', officialUrl: fos.url });
    }
    if (methods.includes('debit_card') || methods.includes('credit_card')) {
      const mh = resource('moneyHelperCard');
      add({ ...callBank('card_call', 'Tell your card provider immediately so they can cancel the card and dispute the payment.'), id: 'card_call', title: 'Contact your card provider now' });
      add({
        id: 'chargeback',
        priority: 'today',
        title: methods.includes('credit_card') ? 'Ask for a chargeback or Section 75 claim' : 'Ask for a chargeback',
        detail:
          'Chargeback lets your card provider try to reverse a card payment; claims usually need to be made within 120 days. ' +
          (methods.includes('credit_card') ? 'For credit card purchases over £100 and up to £30,000, Section 75 of the Consumer Credit Act can also make the card provider jointly responsible. ' : '') +
          'If someone used your card without your permission, say so — different protections apply.',
        officialUrl: mh.url,
      });
    }
    if (methods.includes('crypto')) {
      const fca = resource('fcaCrypto');
      add({ id: 'crypto_platform', priority: 'now', title: 'Contact the crypto platform you used', detail: 'Report the transaction to the exchange or wallet provider straight away and ask if funds can be frozen. Note wallet addresses and transaction IDs. Crypto transfers are hard to reverse and are not covered by the UK bank-transfer reimbursement rules; if you paid the platform by bank transfer or card, tell your bank too.', officialUrl: fca.url });
    }
    if (methods.includes('gift_card')) {
      add({ id: 'gift_card', priority: 'now', title: 'Contact the gift card company immediately', detail: 'Call the company that issued the cards (the number on the card or its official website). Have the card numbers and receipts ready — unspent balances can sometimes be frozen.' });
    }
    if (methods.includes('cash')) {
      add({ id: 'cash_courier', priority: 'now', title: 'Report a courier scam to the police', detail: 'If someone is due to collect money or you feel in danger, call 999. Otherwise report it to the police as soon as possible.' });
    }
    if (methods.includes('other')) {
      add({ id: 'other_payment', priority: 'now', title: 'Contact the payment service you used', detail: 'Use the help section of the official app or website (for example PayPal or a money transfer service) to report fraud and ask about buyer protection or recalls.' });
    }
    const recovery = resource('fcaRecoveryRoom');
    add({ id: 'recovery_scams', priority: 'this_week', title: 'Watch out for "recovery" offers', detail: 'Scammers often contact victims again offering to get money back for a fee. Genuine help from banks, police and the Ombudsman is free.', officialUrl: recovery.url });
  }

  // ----- OTP / credentials -----
  if (yes(a.shared_otp)) {
    exposure.add('account_or_credentials');
    add(callBank('otp_bank', 'A shared security code can let someone approve payments or sign in as you.'));
  }
  if (entered.includes('bank_login')) {
    exposure.add('account_or_credentials');
    add(callBank('bank_login', 'Your online banking login may have been captured.'));
  }
  if (entered.includes('card')) {
    exposure.add('account_or_credentials');
    add({ ...callBank('card_details', 'Card details entered on a fake page can be used straight away.'), id: 'card_details', title: 'Cancel your card' });
  }
  if (entered.includes('password') || state.scenario === 'account_hacked') {
    exposure.add('account_or_credentials');
    const ncsc = resource('ncscHackedAccount');
    add({ id: 'change_passwords', priority: 'now', title: 'Change your passwords', detail: 'Change the password for the affected account and any other account that uses the same password. Start with your email, because it can reset everything else.', officialUrl: ncsc.url });
    add({ id: 'enable_2sv', priority: 'today', title: 'Turn on 2-step verification', detail: 'Add 2-step verification (or a passkey) to email, banking and social accounts so a stolen password is not enough.', officialUrl: ncsc.url });
  }
  if (state.scenario === 'account_hacked') {
    const ncsc = resource('ncscHackedAccount');
    add({ id: 'recover_account', priority: 'now', title: a.account_access === 'locked_out' ? "Use the provider's official account recovery" : 'Secure the account and sign out other devices', detail: a.account_access === 'locked_out' ? "Go to the provider's own help pages (type the address yourself) and follow its recovery process." : 'Change the password, then use the security settings to log out every other device and app.', officialUrl: ncsc.url });
    if (accountKinds.includes('email') || accountKinds.length === 0) {
      add({ id: 'email_rules', priority: 'today', title: 'Check email forwarding rules', detail: 'Criminals often add hidden forwarding rules so they keep receiving your mail. Remove any you did not create.', officialUrl: ncsc.url });
    }
    if (accountKinds.includes('bank')) add(callBank('bank_takeover', 'Someone may have access to your banking.'));
    add({ id: 'tell_contacts', priority: 'today', title: 'Warn your contacts', detail: 'Let friends and family know your account was hacked so they ignore messages asking for money or codes.' });
  }

  // ----- Device -----
  if (yes(a.remote_access)) {
    exposure.add('device');
    const ncsc = resource('ncscHackedDevice');
    add({ id: 'disconnect', priority: 'now', title: 'Disconnect the device and remove the app', detail: 'Turn off Wi-Fi and mobile data, uninstall the remote-access app, then run a full antivirus scan. Contact your bank from a different device.', officialUrl: ncsc.url });
    add(callBank('remote_bank', 'Someone with remote access may have seen your banking.'));
  }
  if (yes(a.downloaded)) {
    exposure.add('device');
    const ncsc = resource('ncscHackedDevice');
    add({ id: 'scan_device', priority: 'today', title: 'Scan and update your device', detail: 'Run a full antivirus scan, remove anything you do not recognise and install the latest updates.', officialUrl: ncsc.url });
  }

  // ----- Identity -----
  const idItems = disclosed.filter((d) => d !== 'none');
  if (idItems.length || entered.includes('identity')) {
    exposure.add('identity');
    const cifas = resource('cifasProtectiveRegistration');
    const serious = idItems.includes('ni_number') || idItems.includes('id_document');
    add({ id: 'credit_reports', priority: serious ? 'today' : 'this_week', title: 'Check your credit reports', detail: 'Look for applications or accounts you do not recognise. Statutory credit reports are free from the main UK credit reference agencies.' });
    if (serious) {
      add({ id: 'cifas', priority: 'today', title: 'Consider Cifas Protective Registration', detail: 'A paid service (£30 for two years as of December 2026) that flags your details so lenders make extra checks before opening accounts in your name.', officialUrl: cifas.url });
      if (idItems.includes('id_document')) add({ id: 'id_document', priority: 'today', title: 'Report a compromised passport or licence', detail: 'Contact the organisation that issued the document using its official GOV.UK page and ask what to do if your document details were shared.' });
    }
  }

  // ----- Contact only -----
  if (yes(a.clicked) && (entered.length === 0 || entered.includes('none'))) {
    exposure.add('contact_only');
    const ncsc = resource('ncscReportWebsite');
    add({ id: 'clicked_only', priority: 'today', title: 'Close the page and report the link', detail: 'If you did not enter anything, the risk is usually low. Close the page, do not return to it, and report the link to the NCSC.', officialUrl: ncsc.url });
  }
  if (a.replied === 'yes') {
    exposure.add('contact_only');
    add({ id: 'stop_contact', priority: 'today', title: 'Stop replying and block the sender', detail: 'Replying tells scammers your number or email is active, so expect more attempts. Do not engage further.' });
  }

  // ----- Reporting (always) -----
  const harmed = exposure.has('money_lost') || exposure.has('account_or_credentials') || exposure.has('identity') || exposure.has('device');
  if (harmed) {
    const rep = scotland ? resource('policeScotland') : resource('reportFraud');
    add({ id: 'report_police', priority: exposure.has('money_lost') ? 'today' : 'this_week', title: scotland ? 'Report it to Police Scotland (101)' : 'Report it to Report Fraud', detail: scotland ? 'If you live in Scotland, report fraud and cyber crime to Police Scotland by calling 101. Keep your reference number for your bank.' : 'Report it online or by phone (0300 123 2040). Keep your crime reference number — your bank may ask for it.', officialUrl: rep.url, phone: rep.phone });
  }
  const txt = resource('ncscReportText');
  const eml = resource('ncscReportEmail');
  add({ id: 'report_message', priority: 'this_week', title: 'Report the message', detail: `Forward scam texts to 7726 and scam emails to ${eml.email}. Both are free.`, officialUrl: txt.url });
  add({ id: 'save_evidence', priority: 'today', title: 'Keep a record', detail: 'Save screenshots, payment references, phone numbers and dates in a VERITY incident. Do not delete the original messages.', internalHref: '/incidents/new' });
  if (harmed) {
    const vs = resource('victimSupport');
    add({ id: 'support', priority: 'this_week', title: 'You do not have to deal with this alone', detail: 'Scams happen to careful, intelligent people. Victim Support offers free, confidential help.', officialUrl: vs.url });
  }

  if (exposure.size === 0) exposure.add('none_found');
  steps.sort((x, y) => PRIORITY_ORDER[x.priority] - PRIORITY_ORDER[y.priority]);

  const headline = exposure.has('money_lost')
    ? 'Act quickly: contact your bank or payment provider first.'
    : exposure.has('account_or_credentials')
      ? 'Secure your accounts now, starting with your bank and email.'
      : exposure.has('device')
        ? 'Disconnect and clean up your device, then secure your accounts.'
        : exposure.has('identity')
          ? 'Protect your identity and keep an eye on your credit file.'
          : exposure.has('contact_only')
            ? 'The risk looks limited. A few quick steps will close it off.'
            : 'Good news: from your answers, nothing appears to have been exposed.';

  return {
    exposure: [...exposure],
    headline,
    steps,
    reassurance: 'VERITY never contacts your bank, moves money or changes accounts for you. These steps are guidance; follow your bank\'s instructions where they differ.',
    generatedAt: (now ?? new Date()).toISOString(),
  };
}

export function isComplete(state: Pick<CaseworkerState, 'answers' | 'scenario'>): boolean {
  return nextQuestion(state) === null;
}
