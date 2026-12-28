import type { FeedSourceInfo } from './types';

/**
 * Source registry. Every entry was checked against the provider's own terms
 * page on 2026-12-28 (see docs/INTELLIGENCE_SOURCES.md for quotes and URLs).
 * Changing usePolicy requires re-reading the terms and updating the doc.
 */
const REVIEWED = '2026-12-28';

export const FEED_SOURCES = {
  phishstats: {
    id: 'src.feed.phishstats', name: 'PhishStats', kind: 'indicator_feed',
    homepage: 'https://phishstats.info/', termsUrl: 'https://phishstats.info/terms',
    licence: 'PhishStats Terms of Service (Jun 2026): limited licence for lawful security research and threat intelligence; anonymous API 50 req/day/IP',
    attribution: 'Phishing data: PhishStats (phishstats.info)', redistribution: 'forbidden',
    usePolicy: 'enabled', requiredEnv: [], minIntervalMinutes: 120, ttlHours: 72, reliability: 'medium', termsReviewedOn: REVIEWED,
  },
  phishtank: {
    id: 'src.feed.phishtank', name: 'PhishTank (Cisco Talos)', kind: 'indicator_feed',
    homepage: 'https://phishtank.org/', termsUrl: 'https://phishtank.org/developer_info.php',
    licence: 'Cisco PhishTank terms; automated downloads require a registered application key',
    attribution: 'Phishing data: PhishTank (phishtank.org), operated by Cisco Talos', redistribution: 'unclear',
    usePolicy: 'needs_key', requiredEnv: ['PHISHTANK_APP_KEY'], minIntervalMinutes: 60, ttlHours: 48, reliability: 'high', termsReviewedOn: REVIEWED,
  },
  urlhaus: {
    id: 'src.feed.urlhaus', name: 'abuse.ch URLhaus', kind: 'indicator_feed',
    homepage: 'https://urlhaus.abuse.ch/', termsUrl: 'https://abuse.ch/terms-of-use/',
    licence: 'abuse.ch Terms of Use (21 Oct 2026): free Auth-Key required; not-for-profit fair use; commercial use may need a Spamhaus subscription; no AI training',
    attribution: 'Malware URLs: abuse.ch URLhaus', redistribution: 'unclear',
    usePolicy: 'needs_key', requiredEnv: ['ABUSECH_AUTH_KEY'], minIntervalMinutes: 15, ttlHours: 72, reliability: 'high', termsReviewedOn: REVIEWED,
  },
  threatfox: {
    id: 'src.feed.threatfox', name: 'abuse.ch ThreatFox', kind: 'indicator_feed',
    homepage: 'https://threatfox.abuse.ch/', termsUrl: 'https://abuse.ch/terms-of-use/',
    licence: 'abuse.ch Terms of Use (21 Oct 2026): free Auth-Key required; not-for-profit fair use; commercial use may need a Spamhaus subscription; no AI training',
    attribution: 'IOCs: abuse.ch ThreatFox', redistribution: 'unclear',
    usePolicy: 'needs_key', requiredEnv: ['ABUSECH_AUTH_KEY'], minIntervalMinutes: 15, ttlHours: 72, reliability: 'high', termsReviewedOn: REVIEWED,
  },
  fcaWarnings: {
    id: 'src.feed.fca-warnings', name: 'FCA Warning List (warnings RSS)', kind: 'indicator_feed',
    homepage: 'https://www.fca.org.uk/consumers/warning-list-unauthorised-firms', termsUrl: 'https://www.fca.org.uk/legal',
    licence: 'FCA website copyright terms: no storage in any retrieval system (3.3) or automated monitoring (4.8) without prior written permission',
    attribution: '© The Financial Conduct Authority', redistribution: 'forbidden',
    usePolicy: 'needs_agreement', requiredEnv: [], permissionEnv: 'FCA_REUSE_PERMISSION', minIntervalMinutes: 60, ttlHours: 24 * 30, reliability: 'high', termsReviewedOn: REVIEWED,
  },
  govuk: {
    id: 'src.feed.govuk-news', name: 'GOV.UK news and communications (scam/fraud)', kind: 'advisory_feed',
    homepage: 'https://www.gov.uk/search/news-and-communications', termsUrl: 'https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/',
    licence: 'Open Government Licence v3.0', attribution: 'Contains public sector information licensed under the Open Government Licence v3.0',
    redistribution: 'allowed_with_attribution', usePolicy: 'enabled', requiredEnv: [], minIntervalMinutes: 60, ttlHours: 24 * 30, reliability: 'high', termsReviewedOn: REVIEWED,
  },
  ncsc: {
    id: 'src.feed.ncsc', name: 'NCSC news', kind: 'advisory_feed',
    homepage: 'https://www.ncsc.gov.uk/', termsUrl: 'https://www.ncsc.gov.uk/section/about-this-website/terms-and-conditions',
    licence: 'Crown copyright, Open Government Licence v3.0 (text content)', attribution: 'Contains public sector information licensed under the Open Government Licence v3.0 (NCSC)',
    redistribution: 'allowed_with_attribution', usePolicy: 'enabled', requiredEnv: [], minIntervalMinutes: 60, ttlHours: 24 * 30, reliability: 'high', termsReviewedOn: REVIEWED,
  },
  ctLog: {
    id: 'src.ct.letsencrypt-sycamore', name: 'Certificate Transparency (Let\u2019s Encrypt Sycamore log)', kind: 'ct_log',
    homepage: 'https://letsencrypt.org/docs/ct-logs/', termsUrl: 'https://c2sp.org/static-ct-api',
    licence: 'Public Certificate Transparency log (RFC 6962 / static-ct-api); logs exist to be monitored by anyone', attribution: 'Certificate Transparency logs',
    redistribution: 'allowed', usePolicy: 'enabled', requiredEnv: [], minIntervalMinutes: 15, ttlHours: 24 * 14, reliability: 'low', termsReviewedOn: REVIEWED,
  },
  companiesHouse: {
    id: 'src.registry.companies-house', name: 'Companies House API', kind: 'registry_lookup',
    homepage: 'https://developer.company-information.service.gov.uk/', termsUrl: 'https://developer.company-information.service.gov.uk/developer-guidelines',
    licence: 'Companies House public data; free API key required', attribution: 'Contains Companies House data',
    redistribution: 'allowed_with_attribution', usePolicy: 'needs_key', requiredEnv: ['COMPANIES_HOUSE_API_KEY'], minIntervalMinutes: 0, ttlHours: 24, reliability: 'high', termsReviewedOn: REVIEWED,
  },
} satisfies Record<string, FeedSourceInfo>;

/** Sources reviewed and deliberately NOT wired, with the reason (shown in docs and ops). */
export const SOURCES_NOT_WIRED = [
  { name: 'OpenPhish Community Feed', url: 'https://openphish.com/terms.html', reason: 'Terms restrict use to personal/academic research and forbid detection, customer protection and product development without written consent.' },
  { name: 'Which? scam alerts', url: 'https://www.which.co.uk/help/general-terms-aYhBS9Y7TTtE', reason: 'Which? terms limit content to personal use and forbid commercial use; no licence for reuse in a product.' },
  { name: 'Action Fraud / Report Fraud alerts', url: 'https://www.reportfraud.police.uk/', reason: 'Legacy Action Fraud RSS returned HTTP 522 and Report Fraud publishes no machine-readable alert feed (pages are bot-protected). Linked as an official resource only.' },
  { name: 'PhishStats CSV feed (phish_score.csv)', url: 'https://phishstats.info/phish_score.csv', reason: 'Retired (HTTP 410); replaced by the API adapter.' },
  { name: 'abuse.ch legacy exports', url: 'https://urlhaus.abuse.ch/downloads/csv_recent/', reason: 'HTTP 410 since 21 Oct 2026; Auth-Key exports used instead (needs key).' },
  { name: 'CertStream public server', url: 'wss://certstream.calidog.io/', reason: 'Accepted connections but delivered no messages in testing; CT logs are read directly instead.' },
  { name: 'Bitdefender Scamio database', url: 'https://www.bitdefender.com/en-us/consumer/scamio', reason: 'Proprietary and private; no public feed. VERITY does not claim parity.' },
] as const;
