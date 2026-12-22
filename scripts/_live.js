const puppeteer = require('/workspace/beaconhunter/node_modules/puppeteer-core');
(async () => {
  const browser = await puppeteer.launch({
    executablePath: '/usr/bin/google-chrome',
    args: ['--no-sandbox', '--disable-gpu'],
    defaultViewport: { width: 1440, height: 1000 },
  });
  const page = await browser.newPage();
  page.on('pageerror', (e) => console.log('PAGEERROR', e.message));
  await page.goto('https://samrudh2006.github.io/beaconhunter/', { waitUntil: 'networkidle2', timeout: 60000 });
  await page.waitForSelector('#table-wrap tbody tr', { timeout: 30000 });
  console.log('corpus rows', await page.$$eval('#table-wrap tbody tr', (r) => r.length));
  await page.screenshot({ path: '/tmp/live-1.png' });

  const input = await page.$('#file-input');
  await input.uploadFile('/tmp/cap/out/2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap');
  const t0 = Date.now();
  await page.waitForFunction(
    () => document.querySelector('#your-captures .user-cap') || [...document.querySelectorAll('.toast')].some((t) => t.textContent.startsWith('Analysis failed')),
    { timeout: 240000, polling: 500 });
  console.log('upload handled in', Math.round((Date.now() - t0) / 1000), 's');
  console.log('toasts', await page.$$eval('.toast', (t) => t.map((x) => x.textContent).slice(-2)));
  console.log('rows', await page.$$eval('#table-wrap tbody tr', (r) => r.length));
  console.log('top', await page.$eval('#table-wrap tbody tr td:nth-child(3)', (e) => e.textContent.trim()));
  await page.screenshot({ path: '/tmp/live-2.png' });
  await browser.close();
})().catch((e) => { console.error('FAIL', e.message); process.exit(1); });
