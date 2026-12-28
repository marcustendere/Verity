import { feedFetch } from '../http';
import { FEED_SOURCES } from '../sources';

export interface CompanySummary { companyNumber: string; title: string; status: string; incorporatedOn: string | null; ageDays: number | null; address: string | null }

/**
 * Companies House REST API (free key, HTTP Basic with the key as username).
 * Registry lookups for enrichment only: a company's age and status are context,
 * never evidence of fraud on their own. Server-side only; not used in the scan
 * request path (enrichment runs asynchronously).
 */
export class CompaniesHouseClient {
  readonly info = FEED_SOURCES.companiesHouse;
  constructor(private readonly apiKey: string, private readonly fetchImpl?: typeof fetch, private readonly now: () => Date = () => new Date()) {
    if (!apiKey) throw new Error('COMPANIES_HOUSE_API_KEY is required');
  }
  private auth() {
    return { authorization: `Basic ${Buffer.from(`${this.apiKey}:`).toString('base64')}`, accept: 'application/json' };
  }
  async search(q: string, limit = 5): Promise<CompanySummary[]> {
    const res = await feedFetch({ url: `https://api.company-information.service.gov.uk/search/companies?q=${encodeURIComponent(q.slice(0, 160))}&items_per_page=${Math.min(20, limit)}`, allowedHosts: ['api.company-information.service.gov.uk'], headers: this.auth(), fetchImpl: this.fetchImpl, timeoutMs: 5000, retries: 1 });
    const data = JSON.parse(res.body) as { items?: { company_number: string; title: string; company_status?: string; date_of_creation?: string; address_snippet?: string }[] };
    return (data.items ?? []).map((i) => this.summary(i.company_number, i.title, i.company_status, i.date_of_creation, i.address_snippet));
  }
  async company(number: string): Promise<CompanySummary | null> {
    if (!/^[A-Z0-9]{8}$/i.test(number)) return null;
    try {
      const res = await feedFetch({ url: `https://api.company-information.service.gov.uk/company/${number.toUpperCase()}`, allowedHosts: ['api.company-information.service.gov.uk'], headers: this.auth(), fetchImpl: this.fetchImpl, timeoutMs: 5000, retries: 1 });
      const c = JSON.parse(res.body) as { company_number: string; company_name: string; company_status?: string; date_of_creation?: string; registered_office_address?: { postal_code?: string; locality?: string } };
      return this.summary(c.company_number, c.company_name, c.company_status, c.date_of_creation, [c.registered_office_address?.locality, c.registered_office_address?.postal_code].filter(Boolean).join(', ') || undefined);
    } catch (e) {
      if ((e as { status?: number }).status === 404) return null;
      throw e;
    }
  }
  private summary(n: string, title: string, status?: string, created?: string, address?: string): CompanySummary {
    const inc = created && !Number.isNaN(Date.parse(created)) ? created : null;
    return { companyNumber: n, title, status: status ?? 'unknown', incorporatedOn: inc, ageDays: inc ? Math.floor((this.now().getTime() - Date.parse(inc)) / 86_400_000) : null, address: address ?? null };
  }
}
