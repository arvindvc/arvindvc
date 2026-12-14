/* End-to-end: load the unpacked extension into Chromium and exercise it on a
 * fake chat page served at https://chatgpt.com (intercepted, no network). */
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const { chromium } = require('playwright');

const EXT = path.resolve(__dirname, '..');
const FIXTURE = fs.readFileSync(path.join(__dirname, 'fixture.html'), 'utf8');
const SAMPLE = 'Client Jane Doe, SSN 123-45-6789, routing 021000021 account 4455667788. Wages 84,500.';

let ctx, page, sw;

test.before(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pii-shield-'));
  ctx = await chromium.launchPersistentContext(dir, {
    headless: true,
    channel: 'chromium', // full Chromium headless mode; the headless shell can't load extensions
    args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`],
  });
  sw = ctx.serviceWorkers()[0] || await ctx.waitForEvent('serviceworker');
  // Configure a client list as the options page would.
  await sw.evaluate(() => chrome.storage.local.set({
    settings: { enabled: true, rehydrate: true, blockOnEnter: true, clientNames: ['Jane Doe'], detectors: {} },
  }));
  await ctx.route('https://chatgpt.com/**', (r) => r.fulfill({ contentType: 'text/html', body: FIXTURE }));
  page = ctx.pages()[0] || await ctx.newPage();
  await page.goto('https://chatgpt.com/c/test');
  await page.waitForTimeout(300); // settings load
});

test.after(async () => { await ctx?.close(); });

const paste = (selector, text) => page.evaluate(([sel, t]) => {
  const el = document.querySelector(sel);
  el.focus();
  const dt = new DataTransfer();
  dt.setData('text/plain', t);
  el.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }));
}, [selector, text]);

test('paste into textarea is redacted', async () => {
  await paste('#ta', SAMPLE);
  const v = await page.$eval('#ta', (el) => el.value);
  assert.equal(v, 'Client [CLIENT_1], SSN [SSN_1], routing [ROUTING_1] account [ACCOUNT_1]. Wages 84,500.');
});

test('paste into rich editor goes through the editor and is redacted', async () => {
  await paste('#pm', 'Spouse SSN 234-56-7890 for Jane Doe');
  const v = await page.$eval('#pm', (el) => el.innerText);
  assert.equal(v, 'Spouse SSN [SSN_2] for [CLIENT_1]'); // same client keeps same token
});

test('clean paste is untouched (falls through to the page)', async () => {
  await page.$eval('#ta', (el) => { el.value = ''; });
  await paste('#ta', 'nothing sensitive here');
  // our handler doesn't insert; synthetic paste has no default action, so stays empty
  assert.equal(await page.$eval('#ta', (el) => el.value), '');
});

test('typed SSN blocks Enter and shows banner; Redact now fixes it', async () => {
  await page.$eval('#ta', (el) => { el.value = ''; });
  await page.click('#ta');
  await page.keyboard.type('my ssn is 345-67-8901');
  await page.keyboard.press('Enter');
  assert.deepEqual(await page.evaluate(() => window.sent), []);
  // banner lives in the extension's shadow root
  const btn = page.getByRole('button', { name: 'Redact now' });
  await btn.click();
  assert.equal(await page.$eval('#ta', (el) => el.value), 'my ssn is [SSN_3]');
  await page.click('#ta');
  await page.keyboard.press('End');
  await page.keyboard.press('Enter');
  assert.deepEqual(await page.evaluate(() => window.sent), ['my ssn is [SSN_3]']);
});

test('AI reply tokens are shown with real values locally', async () => {
  await page.$eval('#reply', (el) => { el.innerHTML = '<p>Dear [CLIENT_1], we noted SSN_2 and [SSN_99].</p>'; });
  await page.waitForFunction(() => document.querySelector('#reply').innerText.includes('Jane Doe'));
  assert.equal(await page.$eval('#reply', (el) => el.innerText), 'Dear Jane Doe, we noted 234-56-7890 and [SSN_99].');
});

test('audit log has counts only, never values', async () => {
  await page.waitForTimeout(300);
  const { audit } = await sw.evaluate(() => chrome.storage.local.get('audit'));
  assert.ok(audit.length >= 3);
  const json = JSON.stringify(audit);
  assert.ok(!/123-45-6789|Jane|021000021|4455667788/.test(json), json);
  assert.deepEqual(audit[0].counts, { CLIENT: 1, SSN: 1, ROUTING: 1, ACCOUNT: 1 });
  assert.ok(audit.some((e) => e.source === 'blocked-send'));
});

test('options and report pages render', async () => {
  const id = sw.url().split('/')[2];
  const p = await ctx.newPage();
  const errors = [];
  p.on('pageerror', (e) => errors.push(e.message));
  await p.goto(`chrome-extension://${id}/options.html`);
  await p.fill('#tryIn', 'Jane Doe 123-45-6789');
  assert.equal(await p.textContent('#tryOut'), '[CLIENT_1] [SSN_1]');
  await p.goto(`chrome-extension://${id}/report.html`);
  await p.waitForSelector('#stats .stat');
  const items = await p.textContent('#stats .stat b');
  assert.ok(Number(items.replace(/,/g, '')) >= 7, items);
  await p.goto(`chrome-extension://${id}/popup.html`);
  await p.waitForFunction(() => document.getElementById('count').textContent !== '0');
  assert.deepEqual(errors, []);
});
