'use strict';

// Optional browser smoke test. Uses Chrome, Playwright and a disposable local data directory.
const { chromium } = require('playwright');
const { createAppServer } = require('../server');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');

async function run() {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bauer-connection-'));
  const { server, store } = createAppServer({ dataDir, seedDefaultOwner: false });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const url = 'http://127.0.0.1:' + server.address().port;
  let browser;
  try {
    browser = await chromium.launch({ channel: 'chrome', headless: true });
    const context = await browser.newContext();
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    let interceptWrite = false, stall = true, checks = 0, writes = 0, scripts = 0, failScripts = false;
    await page.route('**/*', async route => {
      const req = route.request();
      if (!req.url().startsWith(url)) return route.abort();
      const pathname = new URL(req.url()).pathname;
      if (pathname === '/api/admin/status') {
        checks++;
        if (stall) return;
      }
      if (pathname === '/api/scripts') {
        scripts++;
        if (failScripts) return route.fulfill({ status: 504, body: 'gateway timeout' });
      }
      if (interceptWrite && pathname === '/api/user/preferences' && req.method() === 'POST') {
        writes++;
        return route.abort();
      }
      return route.continue();
    });

    await page.goto(url, { waitUntil: 'domcontentloaded' });
    const panel = page.locator('#bauer-connection');
    const retry = page.locator('#connection-retry');
    await panel.waitFor({ state: 'visible' });
    await retry.waitFor({ state: 'visible', timeout: 13000 });
    assert.equal(await page.locator('#auth-dialog').isVisible(), false);
    assert.equal(checks, 1);
    stall = false;
    await retry.click();
    await page.locator('#auth-dialog').waitFor();
    assert.equal(scripts, 0);
    console.log('OK: stalled status, manual retry, no local login fallback');

    const setup = await context.request.post(url + '/api/admin/setup', {
      data: { login: 'local-owner', password: 'only-local-test' }
    });
    assert.equal(setup.status(), 200);
    failScripts = true;
    await page.reload({ waitUntil: 'domcontentloaded' });
    await retry.waitFor({ state: 'visible' });
    failScripts = false;
    await panel.waitFor({ state: 'hidden', timeout: 8000 });
    assert.equal(scripts, 2);
    const picker = page.locator('#script-picker');
    assert.ok(await picker.locator('option').count() > 0);
    await page.locator('#stepper [data-go="1"]').click();
    const state = () => page.evaluate(() => ({
      stage: current, id: document.getElementById('script-picker').value,
      content: JSON.stringify(data.stages), login: currentUser?.id
    }));
    const before = await state();
    assert.equal(before.stage, 1);
    console.log('OK: automatic recovery after 504');

    await context.setOffline(true);
    await retry.waitFor({ state: 'visible' });
    assert.equal(await panel.evaluate(el => el.classList.contains('compact')), true);
    assert.deepEqual(await state(), before);
    await context.setOffline(false);
    await panel.waitFor({ state: 'hidden' });
    assert.deepEqual(await state(), before);
    interceptWrite = true;
    const rejected = await page.evaluate(async () => {
      try { await api('/api/user/preferences', { method: 'POST', body: '{}' }); return false; }
      catch (err) { return err.connectionLost; }
    });
    assert.equal(rejected, true);
    await panel.waitFor({ state: 'hidden' });
    assert.equal(writes, 1);
    assert.deepEqual(await state(), before);
    assert.equal(scripts, 2);
    console.log('OK: no lost stage, script or replay of a failed save');
    store.revokeUserSessions(store.getOwner().id);
    await page.evaluate(() => window.dispatchEvent(new Event('offline')));
    await page.evaluate(() => window.dispatchEvent(new Event('online')));
    await page.locator('#auth-dialog').waitFor({ timeout: 5000 });
    assert.equal(await page.locator('.workspace').isVisible(), false);
    assert.deepEqual(errors, []);
    console.log('OK: revoked session locked');
  } finally {
    await browser?.close();
    await new Promise(resolve => server.close(resolve));
    await store.flush();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
}
run().catch(err => { console.error(err.message.slice(0, 350), err.stack.split('\n').slice(-2)); process.exitCode = 1; });
