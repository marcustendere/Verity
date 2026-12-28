/**
 * UK scam calendar: recurring moments scammers exploit. Dates are rules
 * (computed per year) so the calendar never goes stale. Sources for each
 * moment are public (GOV.UK deadlines, Ofgem price-cap dates, retail calendar).
 */
export interface SeasonalMoment { id: string; label: string; start: Date; end: Date; lures: string[]; brands: string[]; source: string }

const d = (y: number, m: number, day: number) => new Date(Date.UTC(y, m - 1, day));
const addDays = (x: Date, n: number) => new Date(x.getTime() + n * 86_400_000);

/** US Thanksgiving + 1 = Black Friday (4th Thursday of November + 1 day). */
export function blackFriday(year: number): Date {
  const nov1 = d(year, 11, 1);
  const firstThu = 1 + ((4 - nov1.getUTCDay() + 7) % 7);
  return d(year, 11, firstThu + 21 + 1);
}

export function momentsForYear(y: number): SeasonalMoment[] {
  const bf = blackFriday(y);
  const capChanges = [d(y, 1, 1), d(y, 4, 1), d(y, 7, 1), d(y, 10, 1)];
  return [
    { id: `sa-deadline-${y}`, label: 'Self Assessment deadline (31 January)', start: d(y, 1, 1), end: d(y, 1, 31), lures: ['tax_refund'], brands: ['hmrc'], source: 'https://www.gov.uk/self-assessment-tax-returns/deadlines' },
    { id: `tax-year-end-${y}`, label: 'End of tax year (5 April)', start: d(y, 3, 20), end: d(y, 4, 30), lures: ['tax_refund'], brands: ['hmrc'], source: 'https://www.gov.uk/self-assessment-tax-returns/deadlines' },
    ...capChanges.map((c, i) => ({ id: `price-cap-${y}-${i + 1}`, label: `Energy price cap change (${c.toISOString().slice(0, 10)})`, start: addDays(c, -14), end: addDays(c, 14), lures: ['energy_rebate'], brands: ['ofgem', 'octopus', 'britishgas'], source: 'https://www.ofgem.gov.uk/energy-price-cap' })),
    { id: `black-friday-${y}`, label: 'Black Friday and Cyber Monday', start: addDays(bf, -14), end: addDays(bf, 10), lures: ['shopping_deal', 'parcel_fee'], brands: ['amazon', 'paypal', 'royalmail', 'evri', 'dpd'], source: 'retail calendar (Friday after US Thanksgiving)' },
    { id: `christmas-delivery-${y}`, label: 'Christmas delivery peak', start: d(y, 12, 1), end: d(y + 1, 1, 10), lures: ['parcel_fee'], brands: ['royalmail', 'evri', 'dpd', 'dhl', 'yodel'], source: 'Royal Mail last posting dates (published annually)' },
    { id: `boxing-day-sales-${y}`, label: 'Boxing Day and January sales', start: d(y, 12, 26), end: d(y + 1, 1, 15), lures: ['shopping_deal'], brands: ['amazon', 'paypal'], source: 'retail calendar' },
    { id: `student-finance-sep-${y}`, label: 'Student finance payments (start of autumn term)', start: d(y, 9, 1), end: d(y, 10, 15), lures: ['student_finance'], brands: ['govuk'], source: 'https://www.gov.uk/student-finance' },
    { id: `student-finance-jan-${y}`, label: 'Student finance payments (January)', start: d(y, 1, 2), end: d(y, 1, 31), lures: ['student_finance'], brands: ['govuk'], source: 'https://www.gov.uk/student-finance' },
    { id: `winter-support-${y}`, label: 'Winter fuel and cost-of-living support season', start: d(y, 11, 1), end: d(y + 1, 1, 31), lures: ['cost_of_living', 'energy_rebate'], brands: ['govuk', 'ofgem'], source: 'https://www.gov.uk/winter-fuel-payment' },
  ];
}

export function activeMoments(now: Date, leadDays = 21): { moment: SeasonalMoment; factor: number }[] {
  const y = now.getUTCFullYear();
  const all = [...momentsForYear(y - 1), ...momentsForYear(y), ...momentsForYear(y + 1)];
  const out: { moment: SeasonalMoment; factor: number }[] = [];
  for (const m of all) {
    if (now >= m.start && now <= m.end) out.push({ moment: m, factor: 1 });
    else if (now < m.start) {
      const days = (m.start.getTime() - now.getTime()) / 86_400_000;
      if (days <= leadDays) out.push({ moment: m, factor: Math.round((1 - days / leadDays) * 100) / 100 });
    }
  }
  return out;
}
