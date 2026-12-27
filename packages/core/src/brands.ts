/**
 * Frequently impersonated UK brands and their well-known official domains.
 *
 * Used for lookalike detection only. A domain NOT on this list is not
 * evidence of fraud by itself, and a domain ON this list is not a guarantee
 * of safety (accounts and pages on legitimate domains can be abused).
 * Maintainers: review this list quarterly and add domains only from the
 * organisation's own website.
 */
export interface Brand {
  id: string;
  name: string;
  /** Words that, when present in text, indicate the brand is being referenced. */
  keywords: string[];
  /** Registrable domains (eTLD+1) the brand is known to use. */
  officialDomains: string[];
  /** Distinctive tokens that should not appear in unrelated domains. */
  domainTokens: string[];
  sector: 'government' | 'bank' | 'delivery' | 'retail' | 'telecoms' | 'tech' | 'utility' | 'health';
}

export const BRANDS: Brand[] = [
  { id: 'hmrc', name: 'HMRC', keywords: ['hmrc', 'hm revenue', 'tax refund', 'tax rebate'], officialDomains: ['gov.uk'], domainTokens: ['hmrc'], sector: 'government' },
  { id: 'dvla', name: 'DVLA', keywords: ['dvla', 'vehicle tax', 'driving licence'], officialDomains: ['gov.uk'], domainTokens: ['dvla'], sector: 'government' },
  { id: 'govuk', name: 'GOV.UK', keywords: ['gov.uk', 'government gateway', 'cost of living payment', 'winter fuel payment'], officialDomains: ['gov.uk'], domainTokens: ['govuk', 'gov-uk', 'gateway-gov'], sector: 'government' },
  { id: 'nhs', name: 'NHS', keywords: ['nhs'], officialDomains: ['nhs.uk'], domainTokens: ['nhs'], sector: 'health' },
  { id: 'tvlicensing', name: 'TV Licensing', keywords: ['tv licence', 'tv licensing'], officialDomains: ['tvlicensing.co.uk'], domainTokens: ['tvlicens'], sector: 'government' },
  { id: 'royalmail', name: 'Royal Mail', keywords: ['royal mail', 'royalmail'], officialDomains: ['royalmail.com', 'royalmailgroup.com'], domainTokens: ['royalmail', 'royal-mail'], sector: 'delivery' },
  { id: 'evri', name: 'Evri', keywords: ['evri', 'hermes'], officialDomains: ['evri.com'], domainTokens: ['evri', 'myhermes'], sector: 'delivery' },
  { id: 'dpd', name: 'DPD', keywords: ['dpd'], officialDomains: ['dpd.co.uk', 'dpd.com'], domainTokens: ['dpd'], sector: 'delivery' },
  { id: 'dhl', name: 'DHL', keywords: ['dhl'], officialDomains: ['dhl.com', 'dhl.co.uk'], domainTokens: ['dhl'], sector: 'delivery' },
  { id: 'yodel', name: 'Yodel', keywords: ['yodel'], officialDomains: ['yodel.co.uk'], domainTokens: ['yodel'], sector: 'delivery' },
  { id: 'ups', name: 'UPS', keywords: ['ups parcel', 'ups delivery'], officialDomains: ['ups.com'], domainTokens: [], sector: 'delivery' },
  { id: 'barclays', name: 'Barclays', keywords: ['barclays'], officialDomains: ['barclays.co.uk', 'barclays.com'], domainTokens: ['barclays'], sector: 'bank' },
  { id: 'hsbc', name: 'HSBC', keywords: ['hsbc'], officialDomains: ['hsbc.co.uk', 'hsbc.com'], domainTokens: ['hsbc'], sector: 'bank' },
  { id: 'lloyds', name: 'Lloyds Bank', keywords: ['lloyds'], officialDomains: ['lloydsbank.com', 'lloydsbank.co.uk', 'lloydsbankinggroup.com'], domainTokens: ['lloyds'], sector: 'bank' },
  { id: 'halifax', name: 'Halifax', keywords: ['halifax'], officialDomains: ['halifax.co.uk'], domainTokens: ['halifax'], sector: 'bank' },
  { id: 'natwest', name: 'NatWest', keywords: ['natwest'], officialDomains: ['natwest.com'], domainTokens: ['natwest'], sector: 'bank' },
  { id: 'santander', name: 'Santander', keywords: ['santander'], officialDomains: ['santander.co.uk'], domainTokens: ['santander'], sector: 'bank' },
  { id: 'nationwide', name: 'Nationwide', keywords: ['nationwide'], officialDomains: ['nationwide.co.uk'], domainTokens: ['nationwide'], sector: 'bank' },
  { id: 'monzo', name: 'Monzo', keywords: ['monzo'], officialDomains: ['monzo.com', 'monzo.me'], domainTokens: ['monzo'], sector: 'bank' },
  { id: 'starling', name: 'Starling Bank', keywords: ['starling bank'], officialDomains: ['starlingbank.com'], domainTokens: ['starlingbank'], sector: 'bank' },
  { id: 'revolut', name: 'Revolut', keywords: ['revolut'], officialDomains: ['revolut.com'], domainTokens: ['revolut'], sector: 'bank' },
  { id: 'tsb', name: 'TSB', keywords: ['tsb'], officialDomains: ['tsb.co.uk'], domainTokens: [], sector: 'bank' },
  { id: 'paypal', name: 'PayPal', keywords: ['paypal'], officialDomains: ['paypal.com', 'paypal.me'], domainTokens: ['paypal'], sector: 'retail' },
  { id: 'amazon', name: 'Amazon', keywords: ['amazon', 'prime membership'], officialDomains: ['amazon.co.uk', 'amazon.com', 'amazon.de'], domainTokens: ['amazon'], sector: 'retail' },
  { id: 'apple', name: 'Apple', keywords: ['apple id', 'icloud', 'apple pay'], officialDomains: ['apple.com', 'icloud.com'], domainTokens: ['appleid', 'apple-id', 'icloud'], sector: 'tech' },
  { id: 'microsoft', name: 'Microsoft', keywords: ['microsoft', 'outlook', 'office 365', 'windows defender'], officialDomains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'], domainTokens: ['microsoft', 'office365'], sector: 'tech' },
  { id: 'netflix', name: 'Netflix', keywords: ['netflix'], officialDomains: ['netflix.com'], domainTokens: ['netflix'], sector: 'tech' },
  { id: 'ee', name: 'EE', keywords: ['ee bill', 'ee account'], officialDomains: ['ee.co.uk'], domainTokens: [], sector: 'telecoms' },
  { id: 'o2', name: 'O2', keywords: ['o2 bill', 'o2 account'], officialDomains: ['o2.co.uk'], domainTokens: [], sector: 'telecoms' },
  { id: 'vodafone', name: 'Vodafone', keywords: ['vodafone'], officialDomains: ['vodafone.co.uk', 'vodafone.com'], domainTokens: ['vodafone'], sector: 'telecoms' },
  { id: 'bt', name: 'BT', keywords: ['bt broadband', 'bt account'], officialDomains: ['bt.com'], domainTokens: [], sector: 'telecoms' },
  { id: 'octopus', name: 'Octopus Energy', keywords: ['octopus energy'], officialDomains: ['octopus.energy'], domainTokens: ['octopusenergy'], sector: 'utility' },
  { id: 'britishgas', name: 'British Gas', keywords: ['british gas'], officialDomains: ['britishgas.co.uk'], domainTokens: ['britishgas'], sector: 'utility' },
  { id: 'ofgem', name: 'Ofgem', keywords: ['ofgem', 'energy rebate'], officialDomains: ['ofgem.gov.uk'], domainTokens: ['ofgem'], sector: 'government' },
];

export function brandById(id: string): Brand | undefined {
  return BRANDS.find((b) => b.id === id);
}
