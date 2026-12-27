-- Development seed data. Safe to run repeatedly.
-- Official advisories summarise public guidance pages (see source_url).
-- Rows with is_demo = true are FABRICATED demo data, labelled as such, for local development only.
-- Generated from packages/core/src/radar.ts — keep in sync (tests/integration/seed.test.ts checks this).
insert into public.threat_advisories (id, title, body, region, channel, affected_brand, indicators, source_name, source_url, source_quality, published_at, retrieved_at, expires_at, status, is_demo) values
  ('off-app-reimbursement', 'Bank transfer scam victims: reimbursement rules apply', 'Since 7 October 2024, people tricked into sending money by UK bank transfer can claim reimbursement from their bank, up to £85,000, if reported within 13 months. Contact your bank first.', 'GB', 'any', null, array['Requests to move money to a "safe account"', 'Pressure to pay quickly by bank transfer']::text[], 'Payment Systems Regulator', 'https://www.psr.org.uk/information-for-consumers/our-new-app-fraud-reimbursement-protections/', 'official', '2024-10-07T00:00:00.000Z', '2026-12-27T12:00:00.000Z', null, 'active', false),
  ('off-fca-impersonation', 'Fraudsters impersonating the FCA', 'The FCA warns that scammers pretend to be from the FCA. It will never ask you to transfer money to it or for your bank PINs or passwords. Check firms only via the official Firm Checker.', 'GB', 'any', 'FCA', array['Calls or emails claiming to be the FCA asking for payment', 'Requests for PINs or passwords']::text[], 'Financial Conduct Authority', 'https://www.fca.org.uk/scamsmart', 'official', '2026-12-11T00:00:00.000Z', '2026-12-27T12:00:00.000Z', null, 'active', false),
  ('off-7726', 'Scam texts: forward them to 7726', 'Most UK phone providers let you forward suspicious texts free to 7726 so the sender can be investigated and blocked. Screenshots of scam texts or QR codes can be emailed to report@phishing.gov.uk.', 'GB', 'sms', null, array['Unexpected texts with links', 'QR codes in messages']::text[], 'National Cyber Security Centre', 'https://www.ncsc.gov.uk/collection/phishing-scams/report-scam-text-message', 'official', null, '2026-12-27T12:00:00.000Z', null, 'active', false),
  ('off-screen-sharing', 'Screen-sharing and remote-access scams', 'The FCA warns against giving access to your device by downloading software or an app from a source you do not trust — scammers may take control of your device and access your bank account.', 'GB', 'phone', null, array['Requests to install AnyDesk, TeamViewer or similar', 'Callers offering to fix a computer or process a refund']::text[], 'Financial Conduct Authority', 'https://www.fca.org.uk/consumers/screen-sharing-scams', 'official', null, '2026-12-27T12:00:00.000Z', null, 'active', false),
  ('off-qr', 'QR codes: check before you scan', 'NCSC guidance on the real risks of QR codes, including codes used to send people to fake payment or login pages.', 'GB', 'any', null, array['Stickers over existing QR codes', 'QR codes in emails asking you to sign in']::text[], 'National Cyber Security Centre', 'https://www.ncsc.gov.uk/blog-post/qr-codes-whats-real-risk', 'official', '2024-02-08T00:00:00.000Z', '2026-12-27T12:00:00.000Z', null, 'active', false),
  ('demo-parcel-fee', 'DEMO: Courier "unpaid postage" texts', 'Demonstration advisory showing how VERITY displays an unverified community trend. Not real intelligence.', 'GB', 'sms', 'Royal Mail', array['Small redelivery fee', 'Links on unofficial domains']::text[], 'VERITY demo dataset', null, 'demo', '2026-12-20T09:00:00.000Z', '2026-12-20T09:00:00.000Z', '2027-01-31T00:00:00.000Z', 'under_review', true),
  ('demo-energy-rebate', 'DEMO: Fake winter energy rebate emails', 'Demonstration advisory. Illustrates an email channel advisory with an affected brand. Not real intelligence.', 'GB', 'email', 'Ofgem', array['"Claim your rebate" links', 'Requests for card details']::text[], 'VERITY demo dataset', null, 'demo', '2026-12-18T09:00:00.000Z', '2026-12-18T09:00:00.000Z', '2027-02-28T00:00:00.000Z', 'under_review', true)
on conflict (id) do update set title = excluded.title, body = excluded.body, status = excluded.status, retrieved_at = excluded.retrieved_at;

-- Illustrative pattern library metadata (templates live in packages/core/src/pattern.ts).
insert into public.patterns (id, name, category, version, is_illustrative) values
  ('pat.parcel_fee', 'Parcel redelivery fee', 'payment_pressure', '2026.12.1', true),
  ('pat.tax_refund', 'Tax refund lure', 'credential_harvesting', '2026.12.1', true),
  ('pat.safe_account', 'Bank "safe account" call', 'payment_pressure', '2026.12.1', true),
  ('pat.new_number', 'Family member "new number"', 'impersonation', '2026.12.1', true),
  ('pat.otp_share', 'Security code request', 'credential_harvesting', '2026.12.1', true),
  ('pat.account_suspended', 'Account suspension warning', 'credential_harvesting', '2026.12.1', true),
  ('pat.investment', 'Guaranteed-return investment', 'payment_pressure', '2026.12.1', true),
  ('pat.remote_support', 'Remote "tech support"', 'malware', '2026.12.1', true),
  ('pat.gift_card_boss', 'Gift card request from a "boss"', 'payment_pressure', '2026.12.1', true),
  ('pat.prize', 'Prize or winnings', 'payment_pressure', '2026.12.1', true)
on conflict (id) do update set name = excluded.name, category = excluded.category, version = excluded.version;
