/**
 * Official UK contact routes used by VERITY.
 *
 * Every URL and number below was checked against the official page on the
 * `verifiedOn` date. Do not add a number or link here without fetching the
 * official source first. Re-verify at least quarterly (see docs/SECURITY.md).
 */
export interface OfficialResource {
  id: string;
  name: string;
  owner: string;
  url: string;
  phone?: string;
  email?: string;
  description: string;
  verifiedOn: string;
  /** Page the detail was verified on, if different from url. */
  verifiedAt?: string;
}

export const RESOURCES_VERIFIED_ON = '2026-12-27';

const r = (x: OfficialResource) => x;

export const OFFICIAL_RESOURCES = {
  reportFraud: r({
    id: 'reportFraud',
    name: 'Report Fraud',
    owner: 'City of London Police (national reporting service, formerly Action Fraud)',
    url: 'https://www.reportfraud.police.uk/',
    phone: '0300 123 2040',
    description:
      'Report fraud and cyber crime if you live in England, Wales or Northern Ireland. In Scotland, report to Police Scotland on 101.',
    verifiedOn: RESOURCES_VERIFIED_ON,
    verifiedAt: 'https://www.ncsc.gov.uk/collection/phishing-scams/report-scam-email',
  }),
  policeScotland: r({
    id: 'policeScotland',
    name: 'Police Scotland',
    owner: 'Police Scotland',
    url: 'https://www.scotland.police.uk/',
    phone: '101',
    description: 'If you live in Scotland, report fraud and cyber crime to Police Scotland by calling 101.',
    verifiedOn: RESOURCES_VERIFIED_ON,
    verifiedAt: 'https://www.ncsc.gov.uk/collection/phishing-scams/what-to-do',
  }),
  stopScams159: r({
    id: 'stopScams159',
    name: '159 — the bank safety line',
    owner: 'Stop Scams UK',
    url: 'https://stopscamsuk.org.uk/159',
    phone: '159',
    description:
      'Call 159 to be connected safely to your bank if you get an unexpected call about a financial matter. Covers customers of most UK retail bank current accounts.',
    verifiedOn: RESOURCES_VERIFIED_ON,
  }),
  ncscReportEmail: r({
    id: 'ncscReportEmail',
    name: 'Report a scam email (NCSC)',
    owner: 'National Cyber Security Centre',
    url: 'https://www.ncsc.gov.uk/collection/phishing-scams/report-scam-email',
    email: 'report@phishing.gov.uk',
    description: 'Forward suspicious emails to report@phishing.gov.uk. It is free.',
    verifiedOn: RESOURCES_VERIFIED_ON,
  }),
  ncscReportText: r({
    id: 'ncscReportText',
    name: 'Report a scam text (7726)',
    owner: 'National Cyber Security Centre / UK mobile networks',
    url: 'https://www.ncsc.gov.uk/collection/phishing-scams/report-scam-text-message',
    phone: '7726',
    description:
      'Forward suspicious texts to 7726 (free on most UK networks). If 7726 does not work, contact your phone provider.',
    verifiedOn: RESOURCES_VERIFIED_ON,
  }),
  ncscReportWebsite: r({
    id: 'ncscReportWebsite',
    name: 'Report a suspicious website (NCSC)',
    owner: 'National Cyber Security Centre',
    url: 'https://www.ncsc.gov.uk/section/about-this-website/report-scam-website',
    description: 'Report a suspicious link or website. Do not click it — copy and paste it carefully.',
    verifiedOn: RESOURCES_VERIFIED_ON,
  }),
  ncscReportCall: r({
    id: 'ncscReportCall',
    name: 'Report a scam phone call (NCSC guidance)',
    owner: 'National Cyber Security Centre',
    url: 'https://www.ncsc.gov.uk/collection/phishing-scams/report-scam-call',
    description: 'How to report a suspicious phone call.',
    verifiedOn: RESOURCES_VERIFIED_ON,
    verifiedAt: 'https://www.ncsc.gov.uk/collection/phishing-scams/report-scam-email',
  }),
  ncscSharedInfo: r({
    id: 'ncscSharedInfo',
    name: "If you've shared sensitive information (NCSC)",
    owner: 'National Cyber Security Centre',
    url: 'https://www.ncsc.gov.uk/collection/phishing-scams/what-to-do',
    description: 'What to do if you were tricked into sharing passwords or bank details.',
    verifiedOn: RESOURCES_VERIFIED_ON,
  }),
  ncscHackedAccount: r({
    id: 'ncscHackedAccount',
    name: 'Recovering a hacked account (NCSC)',
    owner: 'National Cyber Security Centre',
    url: 'https://www.ncsc.gov.uk/guidance/recovering-a-hacked-account',
    description: 'Step-by-step guide to regaining control of an online account.',
    verifiedOn: RESOURCES_VERIFIED_ON,
  }),
  ncscHackedDevice: r({
    id: 'ncscHackedDevice',
    name: 'Hacked device: action to take (NCSC)',
    owner: 'National Cyber Security Centre',
    url: 'https://www.ncsc.gov.uk/guidance/hacked-device-action-to-take',
    description: 'What to do if you installed software or followed instructions from a scammer.',
    verifiedOn: RESOURCES_VERIFIED_ON,
    verifiedAt: 'https://www.ncsc.gov.uk/collection/phishing-scams/what-to-do',
  }),
  psrAppReimbursement: r({
    id: 'psrAppReimbursement',
    name: 'APP fraud reimbursement protections (PSR)',
    owner: 'Payment Systems Regulator',
    url: 'https://www.psr.org.uk/information-for-consumers/our-new-app-fraud-reimbursement-protections/',
    description:
      'Rules for reimbursing victims tricked into sending money by UK bank transfer (Faster Payments or CHAPS) on or after 7 October 2024.',
    verifiedOn: RESOURCES_VERIFIED_ON,
  }),
  financialOmbudsman: r({
    id: 'financialOmbudsman',
    name: 'Financial Ombudsman Service',
    owner: 'Financial Ombudsman Service',
    url: 'https://www.financial-ombudsman.org.uk/consumers/complaints-can-help',
    description: 'Free, independent service if you are unhappy with how your bank handled your complaint.',
    verifiedOn: RESOURCES_VERIFIED_ON,
    verifiedAt:
      'https://www.psr.org.uk/information-for-consumers/our-new-app-fraud-reimbursement-protections/',
  }),
  moneyHelperCard: r({
    id: 'moneyHelperCard',
    name: 'Section 75 and chargeback protection (MoneyHelper)',
    owner: 'MoneyHelper (Money and Pensions Service)',
    url: 'https://www.moneyhelper.org.uk/en/everyday-money/credit/how-youre-protected-when-you-pay-by-card',
    description:
      'How chargeback (debit and credit cards) and Section 75 (credit card purchases over £100 up to £30,000) work.',
    verifiedOn: RESOURCES_VERIFIED_ON,
  }),
  fcaProtectYourself: r({
    id: 'fcaProtectYourself',
    name: 'Protect yourself from scams (FCA)',
    owner: 'Financial Conduct Authority',
    url: 'https://www.fca.org.uk/scamsmart',
    phone: '0800 111 6768',
    description:
      'FCA guidance on investment, pension and other financial scams. (This page replaced the former ScamSmart campaign.)',
    verifiedOn: RESOURCES_VERIFIED_ON,
  }),
  fcaFirmChecker: r({
    id: 'fcaFirmChecker',
    name: 'FCA Firm Checker',
    owner: 'Financial Conduct Authority',
    url: 'https://www.fca.org.uk/consumers/fca-firm-checker',
    description: 'Check whether a financial firm or individual is authorised.',
    verifiedOn: RESOURCES_VERIFIED_ON,
    verifiedAt: 'https://www.fca.org.uk/scamsmart',
  }),
  fcaWarningList: r({
    id: 'fcaWarningList',
    name: 'FCA Warning List',
    owner: 'Financial Conduct Authority',
    url: 'https://www.fca.org.uk/consumers/warning-list-unauthorised-firms',
    description: 'Firms the FCA has warned are operating without permission or running scams.',
    verifiedOn: RESOURCES_VERIFIED_ON,
    verifiedAt: 'https://www.fca.org.uk/scamsmart',
  }),
  fcaCrypto: r({
    id: 'fcaCrypto',
    name: 'Cryptoasset investment scams (FCA)',
    owner: 'Financial Conduct Authority',
    url: 'https://www.fca.org.uk/consumers/crypto-investment-scams',
    description: 'Warning signs of crypto investment scams.',
    verifiedOn: RESOURCES_VERIFIED_ON,
    verifiedAt: 'https://www.fca.org.uk/scamsmart',
  }),
  fcaRecoveryRoom: r({
    id: 'fcaRecoveryRoom',
    name: 'Recovery room scams (FCA)',
    owner: 'Financial Conduct Authority',
    url: 'https://www.fca.org.uk/consumers/recovery-room-scams',
    description: 'Scammers may contact victims offering to recover lost money for a fee.',
    verifiedOn: RESOURCES_VERIFIED_ON,
    verifiedAt: 'https://www.fca.org.uk/scamsmart',
  }),
  fcaScreenSharing: r({
    id: 'fcaScreenSharing',
    name: 'Screen sharing scams (FCA)',
    owner: 'Financial Conduct Authority',
    url: 'https://www.fca.org.uk/consumers/screen-sharing-scams',
    description: 'How scammers use remote access and screen sharing to take over accounts.',
    verifiedOn: RESOURCES_VERIFIED_ON,
    verifiedAt: 'https://www.fca.org.uk/scamsmart',
  }),
  cifasProtectiveRegistration: r({
    id: 'cifasProtectiveRegistration',
    name: 'Cifas Protective Registration',
    owner: 'Cifas',
    url: 'https://www.cifas.org.uk/services/identity-protection/protective-registration',
    description:
      'A paid warning flag (£30 for two years as of December 2026) that prompts extra identity checks when someone applies for products in your name.',
    verifiedOn: RESOURCES_VERIFIED_ON,
  }),
  victimSupport: r({
    id: 'victimSupport',
    name: 'Victim Support',
    owner: 'Victim Support (charity)',
    url: 'https://www.victimsupport.org.uk/',
    description: 'Free, confidential support for people affected by crime in England and Wales.',
    verifiedOn: RESOURCES_VERIFIED_ON,
    verifiedAt: 'https://www.actionfraud.police.uk/',
  }),
  citizensAdviceScams: r({
    id: 'citizensAdviceScams',
    name: 'Check if something might be a scam (Citizens Advice)',
    owner: 'Citizens Advice',
    url: 'https://www.citizensadvice.org.uk/consumer/scams/check-if-something-might-be-a-scam/',
    description: 'Independent help checking whether something is a scam.',
    verifiedOn: RESOURCES_VERIFIED_ON,
    verifiedAt: 'https://www.actionfraud.police.uk/',
  }),
  ncscQrBlog: r({
    id: 'ncscQrBlog',
    name: "QR codes — what's the real risk? (NCSC blog)",
    owner: 'National Cyber Security Centre',
    url: 'https://www.ncsc.gov.uk/blog-post/qr-codes-whats-real-risk',
    description: 'NCSC blog post on the real risks of scanning QR codes.',
    verifiedOn: RESOURCES_VERIFIED_ON,
    verifiedAt: 'https://www.ncsc.gov.uk/collection/phishing-scams/report-scam-email',
  }),
} as const;

export type ResourceId = keyof typeof OFFICIAL_RESOURCES;

export function resource(id: ResourceId): OfficialResource {
  return OFFICIAL_RESOURCES[id];
}

export function allResources(): OfficialResource[] {
  return Object.values(OFFICIAL_RESOURCES);
}
