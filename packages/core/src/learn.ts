import { RESOURCES_VERIFIED_ON, type ResourceId } from './resources';

export interface LearnArticle {
  slug: string;
  title: string;
  minutes: number;
  summary: string;
  example: string;
  signs: string[];
  checklist: string[];
  sources: ResourceId[];
  reviewedOn: string;
}

/**
 * Plain-English learning content. Examples are ILLUSTRATIVE and written by
 * VERITY — they are not real messages. Facts cite official sources.
 */
export const LEARN_ARTICLES: LearnArticle[] = [
  {
    slug: 'parcel-delivery-texts',
    title: 'Parcel delivery texts',
    minutes: 3,
    summary: 'Fake "missed delivery" or "unpaid postage" texts try to collect a small fee — and your card details.',
    example: 'Illustrative example: "Your parcel is on hold due to unpaid postage of £1.45. Pay within 24 hours: royalmail-redelivery-fee.com"',
    signs: ['A small fee to "release" a parcel', 'A link that is not the courier\'s real website', 'A deadline of hours, not days'],
    checklist: ['Check tracking in the courier\'s official app or by typing its address', 'Never enter card details from a text link', 'Forward the text to 7726'],
    sources: ['ncscReportText'],
    reviewedOn: RESOURCES_VERIFIED_ON,
  },
  {
    slug: 'bank-impersonation',
    title: 'Calls from "your bank\'s fraud team"',
    minutes: 4,
    summary: 'Criminals pose as your bank or the police and persuade you to move money to a "safe account".',
    example: 'Illustrative example: "This is the fraud department. Your account is compromised. Move your savings to a new safe account we have set up, and don\'t tell branch staff — they may be involved."',
    signs: ['Being asked to move money to keep it safe', 'Being told not to trust bank staff', 'Being asked for a code sent to your phone'],
    checklist: ['Hang up and call 159 — it connects you to your bank safely', 'Your bank will never ask you to move money to a safe account', 'Never share one-time passcodes'],
    sources: ['stopScams159', 'psrAppReimbursement'],
    reviewedOn: RESOURCES_VERIFIED_ON,
  },
  {
    slug: 'hi-mum-messages',
    title: '"Hi Mum, new number" messages',
    minutes: 2,
    summary: 'A message from an unknown number claims to be your child or relative and soon asks for money.',
    example: 'Illustrative example: "Hi Mum it\'s me, I dropped my phone, this is my new number. Can you help me pay a bill today? I\'ll pay you back tomorrow x"',
    signs: ['Unknown number claiming to be family', 'Excuses for not being able to call', 'Urgent request to pay someone else\'s account'],
    checklist: ['Call them on the number you already have', 'Ask a question only they would know', 'Never pay into an account you do not recognise'],
    sources: ['reportFraud'],
    reviewedOn: RESOURCES_VERIFIED_ON,
  },
  {
    slug: 'hmrc-and-government',
    title: 'HMRC, DVLA and other government scams',
    minutes: 3,
    summary: 'Messages about tax refunds, fines or vehicle tax try to take you to fake GOV.UK pages.',
    example: 'Illustrative example: "HMRC: You are eligible for a tax refund of £326.40. Claim now at hmrc-refund-claim.com"',
    signs: ['Refunds you did not expect', 'Threats of fines or arrest', 'Links that are not on gov.uk'],
    checklist: ['Go to GOV.UK yourself rather than using links', 'Report scam emails to report@phishing.gov.uk', 'Forward scam texts to 7726'],
    sources: ['ncscReportEmail', 'ncscReportText'],
    reviewedOn: RESOURCES_VERIFIED_ON,
  },
  {
    slug: 'investment-and-crypto',
    title: 'Investment and crypto scams',
    minutes: 4,
    summary: 'Slick adverts, social media "mentors" or friends-of-friends promise high, guaranteed returns.',
    example: 'Illustrative example: "Join our VIP trading group — guaranteed 20% weekly returns. Send USDT to start and withdraw any time."',
    signs: ['Guaranteed or very high returns', 'Pressure to invest quickly or keep it secret', 'Requests to pay in crypto or to unlock withdrawals'],
    checklist: ['Check the FCA Firm Checker and Warning List', 'Use contact details from the FCA register, not the advert', 'Be wary of anyone offering to recover losses for a fee'],
    sources: ['fcaProtectYourself', 'fcaFirmChecker', 'fcaWarningList', 'fcaCrypto'],
    reviewedOn: RESOURCES_VERIFIED_ON,
  },
  {
    slug: 'remote-access',
    title: 'Remote access and "tech support"',
    minutes: 3,
    summary: 'Callers claim your computer, broadband or bank account has a problem and ask you to install an app.',
    example: 'Illustrative example: "We\'ve detected a virus on your router. Please download AnyDesk so our engineer can fix it and process your refund."',
    signs: ['Unexpected calls about computer problems', 'Requests to install AnyDesk, TeamViewer or similar', 'Being asked to log in to your bank while they watch'],
    checklist: ['Hang up — genuine companies do not cold-call like this', 'If you installed an app, disconnect and uninstall it', 'Contact your bank from another device'],
    sources: ['fcaScreenSharing', 'ncscHackedDevice'],
    reviewedOn: RESOURCES_VERIFIED_ON,
  },
  {
    slug: 'qr-codes',
    title: 'QR code scams ("quishing")',
    minutes: 2,
    summary: 'Fake QR codes on parking meters, posters or emails lead to payment or login pages.',
    example: 'Illustrative example: a sticker over a car park\'s real QR code that opens a look-alike payment site.',
    signs: ['Stickers placed over existing codes', 'QR codes in emails asking you to log in', 'A payment page that is not the operator\'s official site'],
    checklist: ['Check the web address your camera shows before opening', 'Use the operator\'s official app where possible', 'Screenshot suspicious QR codes and send them to report@phishing.gov.uk'],
    sources: ['ncscQrBlog', 'ncscReportText'],
    reviewedOn: RESOURCES_VERIFIED_ON,
  },
  {
    slug: 'after-a-scam',
    title: 'What to do after a scam',
    minutes: 3,
    summary: 'A calm checklist for the first hour, day and week after losing money or details.',
    example: 'Use the VERITY Caseworker for a plan tailored to exactly what happened.',
    signs: ['You paid, shared details or installed something', 'You noticed transactions you did not make'],
    checklist: ['Call your bank on 159 or the number on your card', 'Report to Report Fraud or Police Scotland (101)', 'Change passwords and enable 2-step verification', 'Keep a record of everything', 'Ignore anyone offering to recover money for a fee'],
    sources: ['stopScams159', 'reportFraud', 'ncscSharedInfo', 'victimSupport'],
    reviewedOn: RESOURCES_VERIFIED_ON,
  },
];

export function learnArticle(slug: string): LearnArticle | undefined {
  return LEARN_ARTICLES.find((a) => a.slug === slug);
}
