import type { Advisory } from './schemas';
import { RESOURCES_VERIFIED_ON } from './resources';

/**
 * Scam Radar seed content.
 *
 * OFFICIAL entries summarise real, public guidance pages; each links to its
 * source and states the date VERITY retrieved it. They are guidance, not live
 * incident telemetry.
 *
 * DEMO entries are fabricated for development and are ALWAYS flagged
 * isDemo=true with sourceQuality 'demo'. The UI labels them prominently and
 * they are excluded when VERITY_DEMO_MODE is off.
 */
const retrieved = `${RESOURCES_VERIFIED_ON}T12:00:00.000Z`;

export const OFFICIAL_ADVISORIES: Advisory[] = [
  {
    id: 'off-app-reimbursement',
    title: 'Bank transfer scam victims: reimbursement rules apply',
    body: 'Since 7 October 2024, people tricked into sending money by UK bank transfer can claim reimbursement from their bank, up to £85,000, if reported within 13 months. Contact your bank first.',
    region: 'GB',
    channel: 'any',
    affectedBrand: null,
    indicators: ['Requests to move money to a "safe account"', 'Pressure to pay quickly by bank transfer'],
    sourceName: 'Payment Systems Regulator',
    sourceUrl: 'https://www.psr.org.uk/information-for-consumers/our-new-app-fraud-reimbursement-protections/',
    sourceQuality: 'official',
    publishedAt: '2024-10-07T00:00:00.000Z',
    retrievedAt: retrieved,
    expiresAt: null,
    status: 'active',
    isDemo: false,
  },
  {
    id: 'off-fca-impersonation',
    title: 'Fraudsters impersonating the FCA',
    body: 'The FCA warns that scammers pretend to be from the FCA. It will never ask you to transfer money to it or for your bank PINs or passwords. Check firms only via the official Firm Checker.',
    region: 'GB',
    channel: 'any',
    affectedBrand: 'FCA',
    indicators: ['Calls or emails claiming to be the FCA asking for payment', 'Requests for PINs or passwords'],
    sourceName: 'Financial Conduct Authority',
    sourceUrl: 'https://www.fca.org.uk/scamsmart',
    sourceQuality: 'official',
    publishedAt: '2026-12-11T00:00:00.000Z',
    retrievedAt: retrieved,
    expiresAt: null,
    status: 'active',
    isDemo: false,
  },
  {
    id: 'off-7726',
    title: 'Scam texts: forward them to 7726',
    body: 'Most UK phone providers let you forward suspicious texts free to 7726 so the sender can be investigated and blocked. Screenshots of scam texts or QR codes can be emailed to report@phishing.gov.uk.',
    region: 'GB',
    channel: 'sms',
    affectedBrand: null,
    indicators: ['Unexpected texts with links', 'QR codes in messages'],
    sourceName: 'National Cyber Security Centre',
    sourceUrl: 'https://www.ncsc.gov.uk/collection/phishing-scams/report-scam-text-message',
    sourceQuality: 'official',
    publishedAt: null,
    retrievedAt: retrieved,
    expiresAt: null,
    status: 'active',
    isDemo: false,
  },
  {
    id: 'off-screen-sharing',
    title: 'Screen-sharing and remote-access scams',
    body: 'The FCA warns against giving access to your device by downloading software or an app from a source you do not trust — scammers may take control of your device and access your bank account.',
    region: 'GB',
    channel: 'phone',
    affectedBrand: null,
    indicators: ['Requests to install AnyDesk, TeamViewer or similar', 'Callers offering to fix a computer or process a refund'],
    sourceName: 'Financial Conduct Authority',
    sourceUrl: 'https://www.fca.org.uk/consumers/screen-sharing-scams',
    sourceQuality: 'official',
    publishedAt: null,
    retrievedAt: retrieved,
    expiresAt: null,
    status: 'active',
    isDemo: false,
  },
  {
    id: 'off-qr',
    title: 'QR codes: check before you scan',
    body: 'NCSC guidance on the real risks of QR codes, including codes used to send people to fake payment or login pages.',
    region: 'GB',
    channel: 'any',
    affectedBrand: null,
    indicators: ['Stickers over existing QR codes', 'QR codes in emails asking you to sign in'],
    sourceName: 'National Cyber Security Centre',
    sourceUrl: 'https://www.ncsc.gov.uk/blog-post/qr-codes-whats-real-risk',
    sourceQuality: 'official',
    publishedAt: '2024-02-08T00:00:00.000Z',
    retrievedAt: retrieved,
    expiresAt: null,
    status: 'active',
    isDemo: false,
  },
];

export const DEMO_ADVISORIES: Advisory[] = [
  {
    id: 'demo-parcel-fee',
    title: 'DEMO: Courier "unpaid postage" texts',
    body: 'Demonstration advisory showing how VERITY displays an unverified community trend. Not real intelligence.',
    region: 'GB',
    channel: 'sms',
    affectedBrand: 'Royal Mail',
    indicators: ['Small redelivery fee', 'Links on unofficial domains'],
    sourceName: 'VERITY demo dataset',
    sourceUrl: null,
    sourceQuality: 'demo',
    publishedAt: '2026-12-20T09:00:00.000Z',
    retrievedAt: '2026-12-20T09:00:00.000Z',
    expiresAt: '2027-01-31T00:00:00.000Z',
    status: 'under_review',
    isDemo: true,
  },
  {
    id: 'demo-energy-rebate',
    title: 'DEMO: Fake winter energy rebate emails',
    body: 'Demonstration advisory. Illustrates an email channel advisory with an affected brand. Not real intelligence.',
    region: 'GB',
    channel: 'email',
    affectedBrand: 'Ofgem',
    indicators: ['"Claim your rebate" links', 'Requests for card details'],
    sourceName: 'VERITY demo dataset',
    sourceUrl: null,
    sourceQuality: 'demo',
    publishedAt: '2026-12-18T09:00:00.000Z',
    retrievedAt: '2026-12-18T09:00:00.000Z',
    expiresAt: '2027-02-28T00:00:00.000Z',
    status: 'under_review',
    isDemo: true,
  },
];

export function radarAdvisories(opts: { includeDemo: boolean; channel?: string; region?: string; now?: Date }): Advisory[] {
  const now = opts.now ?? new Date();
  const all = [...OFFICIAL_ADVISORIES, ...(opts.includeDemo ? DEMO_ADVISORIES : [])];
  return all
    .map((a) => (a.expiresAt && new Date(a.expiresAt) < now ? { ...a, status: 'expired' as const } : a))
    .filter((a) => !opts.channel || a.channel === opts.channel || a.channel === 'any')
    .filter((a) => !opts.region || a.region === opts.region);
}
