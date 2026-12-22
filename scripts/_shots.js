const puppeteer = require('/workspace/beaconhunter/node_modules/puppeteer-core');
(async () => {
  const browser = await puppeteer.launch({
    executablePath: '/usr/bin/google-chrome',
    args: ['--no-sandbox', '--disable-gpu'],
    defaultViewport: { width: 1440, height: 1000 },
  });
  const page = await browser.newPage();
  await page.goto('http://127.0.0.1:8033/#/capture/mta-2026-11-16-netsupport/beacons/0', { waitUntil: 'networkidle2' });
  await page.waitForSelector('#table-wrap tbody tr', { timeout: 20000 });
  await new Promise((r) => setTimeout(r, 500));
  await page.screenshot({ path: '/tmp/shot-console.png' });
  // cases drawer after one FP
  await page.keyboard.press('f');
  await page.waitForSelector('#fp-reason');
  await page.type('#fp-reason', 'known Windows telemetry endpoint');
  await page.click('#fp-save');
  await page.keyboard.press('t');
  await new Promise((r) => setTimeout(r, 400));
  await page.screenshot({ path: '/tmp/shot-cases.png' });
  await browser.close();
})().catch((e) => { console.error(e.message); process.exit(1); });
