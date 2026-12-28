import { expect, test, type Page } from '@playwright/test';

async function onboard(page: Page, name = 'Sam') {
  await page.goto('/');
  await expect(page).toHaveURL(/\/welcome/);
  await page.getByRole('button', { name: 'Get started' }).click();
  await page.getByLabel(/First name/).fill(name);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByRole('button', { name: 'Finish setup' }).click();
  await expect(page.getByRole('heading', { name: `Hello, ${name}.` })).toBeVisible();
}

test('onboarding → scan → caseworker → incident → evidence → export → delete', async ({ page }) => {
  await onboard(page);

  // Universal Scan
  await page.getByRole('link', { name: 'Check something suspicious' }).first().click();
  await page.locator('#scan-input').fill('Royal Mail: Your parcel is on hold due to an unpaid fee of £1.45. Pay within 24 hours: https://royalmail-redelivery-fee.com/pay');
  await page.getByRole('button', { name: 'Check', exact: true }).click();
  await expect(page.getByRole('heading', { name: /High-risk indicators/ })).toBeVisible();
  await expect(page.getByText('Uses "Royal Mail" in an unofficial address').first()).toBeVisible();
  await expect(page.getByText(/not.*a probability of fraud/)).toBeAttached();

  // Case Docket card: reference, band, evidence, checked/not checked, actions and Markdown export
  const docket = page.getByTestId('case-docket');
  await expect(docket).toBeVisible();
  await expect(docket.getByText(/^VD-\d{8}-[2-9A-HJ-NP-Z]{6}$/)).toBeVisible();
  await expect(docket.getByRole('heading', { name: 'Key evidence' })).toBeVisible();
  await expect(docket.getByRole('heading', { name: "What we didn't check" })).toBeVisible();
  await expect(docket.getByRole('link', { name: 'Start Caseworker' })).toBeVisible();
  await expect(docket).not.toContainText('%');
  const [docketDl] = await Promise.all([page.waitForEvent('download'), docket.getByRole('button', { name: 'Download Markdown' }).click()]);
  expect(docketDl.suggestedFilename()).toMatch(/^VD-\d{8}-[2-9A-HJ-NP-Z]{6}\.md$/);
  const fs = await import('node:fs/promises');
  const md = await fs.readFile((await docketDl.path())!, 'utf8');
  expect(md).toContain('# VERITY Case Docket');
  expect(md).toContain('High-risk indicators');

  // Save as incident
  await page.getByRole('button', { name: 'Save as an incident' }).click();
  await expect(page).toHaveURL(/\/incidents\/[0-9a-f-]+$/);
  await expect(page.getByText('Check linked (high risk)')).toBeVisible();

  // Attach evidence (a real PNG signature)
  const png = Buffer.from('89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d49444154789c6360000002000154a24f5d0000000049454e44ae426082', 'hex');
  await page.getByLabel('Add a screenshot, PDF or text file').setInputFiles({ name: 'screenshot.png', mimeType: 'image/png', buffer: png });
  await expect(page.getByText('screenshot.png added to the Evidence Vault.')).toBeVisible();

  // Unsafe upload is rejected
  await page.getByLabel('Add a screenshot, PDF or text file').setInputFiles({ name: 'evil.png', mimeType: 'image/png', buffer: Buffer.from('MZ\x90\x00not really a png') });
  await expect(page.getByText(/file type is not allowed/)).toBeVisible();

  // Timeline note
  await page.getByLabel('Add to the timeline').fill('Called my bank on 159, reference ABC123');
  await page.getByRole('button', { name: 'Add', exact: true }).click();
  await expect(page.getByText('Called my bank on 159, reference ABC123')).toBeVisible();

  // Export
  const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('link', { name: 'Export summary' }).click()]);
  expect(download.suggestedFilename()).toMatch(/^verity-.*\.md$/);

  // Caseworker attached to the incident
  await page.getByRole('link', { name: 'Get a recovery plan' }).click();
  await page.getByRole('button', { name: /I sent money to someone/ }).click();
  const answers: Record<string, string> = {
    'Did you click or tap a link': 'No',
    'Did you reply, call back': 'No',
    'Did you open an attachment': 'No',
    'Did anyone ask you to install': 'No',
    'Did you share a security code': 'No',
    'Did you share any of these?': 'None of these',
    'How did you pay?': 'Bank transfer (including mobile banking)',
    'When was the most recent payment?': 'Today or in the last 24 hours',
    'Where do you live?': 'England, Wales or Northern Ireland',
  };
  for (let i = 0; i < 10; i++) {
    if (await page.getByRole('heading', { name: /Act quickly/ }).isVisible()) break;
    const legend = (await page.locator('legend h2').innerText()).trim();
    const key = Object.keys(answers).find((k) => legend.startsWith(k));
    expect(key, `unexpected question: ${legend}`).toBeTruthy();
    await page.getByLabel(answers[key!]!, { exact: true }).check();
    await page.getByRole('button', { name: 'Next' }).click();
    await page.waitForTimeout(150);
  }
  await expect(page.getByRole('heading', { name: /Act quickly/ })).toBeVisible();
  await expect(page.getByText('Ask about APP fraud reimbursement')).toBeVisible();
  await page.getByRole('button', { name: 'Save plan to this incident' }).click();
  await page.getByRole('button', { name: 'Open incident' }).click();
  await expect(page.getByText(/Caseworker plan:/).first()).toBeVisible();
  // Saving the plan must produce exactly one timeline entry (regression: it used to appear twice).
  await expect(page.getByText(/Caseworker plan:/)).toHaveCount(1);

  // Delete the incident
  await page.getByRole('button', { name: 'Delete incident' }).click();
  await page.getByRole('button', { name: 'Yes, delete everything' }).click();
  await expect(page).toHaveURL(/\/incidents$/);
  await expect(page.getByText('No open incidents')).toBeVisible();
});

test('account export and deletion', async ({ page }) => {
  await onboard(page, 'Alex');
  await page.goto('/settings');
  const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('link', { name: /Export all my data/ }).click()]);
  expect(download.suggestedFilename()).toBe('verity-my-data.json');
  await page.getByLabel(/Delete my account and data/).fill('DELETE');
  await page.getByRole('button', { name: 'Delete everything' }).click();
  await expect(page.getByText('Your VERITY data has been deleted.')).toBeVisible();
});

test('family invitation needs explicit consent and only shares chosen summaries', async ({ browser }) => {
  const owner = await (await browser.newContext()).newPage();
  await onboard(owner, 'Olu');
  await owner.goto('/family');
  await owner.getByRole('button', { name: 'Create group' }).click();
  await owner.getByLabel('Who is it for?').fill('Mum');
  await owner.getByRole('button', { name: 'Create invitation link' }).click();
  const link = (await owner.locator('p.indicator').innerText()).trim();
  expect(link).toContain('/family/join#');

  const member = await (await browser.newContext()).newPage();
  await onboard(member, 'Grace');
  await member.goto(new URL(link).pathname + new URL(link).hash);
  await expect(member.getByText(/never the content/)).toBeVisible();
  await expect(member.getByRole('button', { name: 'Join and share' })).toBeDisabled();
  await member.getByLabel(/I understand and agree/).check();
  await member.getByRole('button', { name: 'Join and share' }).click();
  await expect(member.getByText("You've joined.")).toBeVisible();

  // Member runs a high-risk check (saved).
  await member.goto('/check');
  await member.locator('#scan-input').fill('This is the fraud department. Move your savings to a safe account today and do not tell branch staff.');
  await member.getByRole('button', { name: 'Check', exact: true }).click();
  await expect(member.getByRole('heading', { name: /High-risk indicators/ })).toBeVisible();

  await owner.goto('/family');
  await expect(owner.getByText(/1 high-risk check\(s\) in 30 days/)).toBeVisible();
  await expect(owner.getByText(/safe account/)).toHaveCount(0);

  // Member revokes; owner loses visibility.
  await member.goto('/family');
  await member.getByRole('button', { name: 'Stop sharing' }).click();
  await member.getByRole('button', { name: 'Stop sharing now' }).click();
  await owner.reload();
  await expect(owner.getByText('No one has joined yet')).toBeVisible();
});

test('cross-user access is denied at the API', async ({ browser, request }) => {
  const a = await (await browser.newContext()).newPage();
  await onboard(a, 'Ann');
  const created = await a.evaluate(async () => {
    const r = await fetch('/api/incidents', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ title: 'Private incident', incidentType: 'other' }) });
    return (await r.json()).incident.id as string;
  });
  const b = await (await browser.newContext()).newPage();
  await onboard(b, 'Ben');
  const status = await b.evaluate(async (id) => (await fetch(`/api/incidents/${id}`)).status, created);
  expect(status).toBe(404);
  const del = await b.evaluate(async (id) => (await fetch(`/api/incidents/${id}`, { method: 'DELETE' })).status, created);
  expect(del).toBe(404);
  // Unauthenticated (no cookie) callers cannot read protected resources.
  expect((await request.get(`/api/incidents/${created}`)).status()).toBe(401);
  // Forged demo session cookie is rejected.
  const forged = await request.get(`/api/incidents/${created}`, { headers: { cookie: 'verity_demo_session=eyJ1aWQiOiJ4In0.forged' } });
  expect(forged.status()).toBe(401);
});

test('offline scan falls back to on-device checking @mobile', async ({ page, context }) => {
  await onboard(page, 'Mo');
  await page.goto('/check');
  await expect(page.getByRole('navigation', { name: 'Main' }).last()).toBeVisible();
  await context.setOffline(true);
  await page.locator('#scan-input').fill('Your PayPal account is limited. Log in to restore access: https://paypa1.com/restore');
  await page.getByRole('button', { name: 'Check', exact: true }).click();
  await expect(page.getByText(/checked on this device \(offline\)/)).toBeVisible();
  await expect(page.getByRole('heading', { name: /High-risk indicators/ })).toBeVisible();
  await context.setOffline(false);
});

test('Website Inspector analyses without visiting', async ({ page }) => {
  await onboard(page, 'Ivy');
  await page.goto('/inspect');
  await page.getByLabel('Web address').fill('https://login.paypal.com.secure-check.top/verify?redirect=https://evil.example/');
  await page.getByRole('button', { name: 'Inspect' }).click();
  await expect(page.getByText('secure-check.top', { exact: true })).toBeVisible();
  await expect(page.getByText('not enabled', { exact: true })).toBeVisible();
});
