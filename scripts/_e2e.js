const puppeteer = require('/workspace/beaconhunter/node_modules/puppeteer-core');
const fs = require('fs');

(async () => {
  const browser = await puppeteer.launch({
    executablePath: '/usr/bin/google-chrome',
    args: ['--no-sandbox', '--disable-gpu', '--window-size=1440,1000'],
    defaultViewport: { width: 1440, height: 1000 },
  });
  const page = await browser.newPage();
  page.on('pageerror', (e) => console.log('PAGEERROR', e.message));
  page.on('console', (m) => { if (m.type() === 'error') console.log('CONSOLE', m.text()); });

  await page.goto('http://127.0.0.1:8032/#/capture/mta-2026-11-16-netsupport/beacons/0', { waitUntil: 'networkidle2' });
  await page.waitForSelector('#table-wrap tbody tr', { timeout: 20000 });
  console.log('rows', await page.$$eval('#table-wrap tbody tr', (r) => r.length));
  await page.screenshot({ path: '/tmp/console-1.png' });

  // analyst action: false positive with reason
  await page.keyboard.press('f');
  await page.waitForSelector('#fp-reason', { timeout: 5000 });
  await page.type('#fp-reason', 'windows telemetry, 45s poll');
  await page.click('#fp-save');
  await new Promise((r) => setTimeout(r, 400));
  console.log('status after fp:', await page.$eval('#table-wrap tbody tr .status', (e) => e.textContent));

  // replay
  await page.keyboard.press('r');
  await new Promise((r) => setTimeout(r, 1500));
  console.log('replay clock:', await page.$eval('#clock', (e) => e.textContent));
  await page.screenshot({ path: '/tmp/console-2.png' });
  await page.keyboard.press('r');

  // search + tab
  await page.click('#search');
  await page.type('#search', 'netsupport');
  await new Promise((r) => setTimeout(r, 300));
  console.log('rows after search:', await page.$$eval('#table-wrap tbody tr', (r) => r.length));
  await page.click('#search', { clickCount: 3 });
  await page.keyboard.press('Backspace');
  await page.click('button[data-tab="sessions"]');
  await new Promise((r) => setTimeout(r, 300));
  console.log('sessions rows:', await page.$$eval('#table-wrap tbody tr', (r) => r.length));

  // live input through Pyodide
  const input = await page.$('#file-input');
  await input.uploadFile('/tmp/cap/out/2026-09-08-XWorm-post-infection-traffic.pcap');
  const t0 = Date.now();
  await page.waitForFunction(
    () => document.querySelector('#your-captures .user-cap') || [...document.querySelectorAll('.toast')].some((t) => t.textContent.startsWith('Analysis failed')),
    { timeout: 180000, polling: 500 });
  console.log('upload handled in', Math.round((Date.now() - t0) / 1000), 's');
  console.log('uploaded rows:', await page.$$eval('#table-wrap tbody tr', (r) => r.length));
  console.log('upload toast:', await page.$$eval('.toast', (t) => t.map((x) => x.textContent).slice(-2)));
  await page.screenshot({ path: '/tmp/console-3.png' });
  console.log('engine pill:', await page.$eval('#engine-pill', (e) => e.textContent));
  await browser.close();
})().catch((e) => { console.error('FAIL', e.message); process.exit(1); });
