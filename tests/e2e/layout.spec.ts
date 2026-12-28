import { expect, test, type Page } from '@playwright/test';

/**
 * Regression: at 390px the Home dashboard grew to 1072px because nowrap
 * previews could not shrink inside grid/flex rows. No page may overflow
 * horizontally on a 390px-wide screen.
 */
const PAGES = ['/', '/check', '/checks', '/incidents', '/incidents/new', '/caseworker', '/radar', '/learn', '/rescue', '/family', '/vault', '/settings', '/more', '/inspect', '/about'];

async function overflow(page: Page) {
  return page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth }));
}

test('no horizontal overflow at 390px on any page', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/');
  await expect(page).toHaveURL(/\/welcome/);
  await page.getByRole('button', { name: 'Get started' }).click();
  await page.getByLabel(/First name/).fill('Sam');
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByRole('button', { name: 'Finish setup' }).click();

  // A saved check with a long unbroken preview is what used to blow out the dashboard.
  await page.goto('/check');
  await page.locator('#scan-input').fill(`Royal Mail: your parcel is on hold, pay the fee now at https://royalmail-redelivery-fee.com/pay/${'x'.repeat(180)}`);
  await page.getByRole('button', { name: 'Check', exact: true }).click();
  await expect(page.getByRole('heading', { name: /High-risk indicators/ })).toBeVisible();
  await page.getByRole('button', { name: 'Save as an incident' }).click();
  await expect(page).toHaveURL(/\/incidents\/[0-9a-f-]+$/);
  const incidentUrl = new URL(page.url()).pathname;

  for (const path of [...PAGES, incidentUrl]) {
    await page.goto(path);
    await page.waitForLoadState('networkidle');
    const { scroll, client } = await overflow(page);
    expect(scroll, `${path} is ${scroll}px wide on a ${client}px screen`).toBeLessThanOrEqual(client + 1);
  }
});
