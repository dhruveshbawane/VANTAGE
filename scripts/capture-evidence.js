// Runs inside a temporary container of the Kibana image (see capture-evidence.py). Opens Kibana pages, saves pictures, the visible text and its position. Read-only.
const puppeteer = require('/usr/share/kibana/node_modules/puppeteer');
const fs = require('fs');
const [mode, pin] = process.argv.slice(2);
const jobs = JSON.parse(fs.readFileSync('/work/jobs.json'));
const pause = ms => new Promise(r => setTimeout(r, ms));

async function capture(browser, password) {
  const page = await browser.newPage();
  await page.setExtraHTTPHeaders({ Authorization: 'Basic ' + Buffer.from('elastic:' + password).toString('base64') });
  await page.evaluateOnNewDocument(() => { localStorage.setItem('discover:sidebarClosed', 'true'); localStorage.setItem('unifiedFieldList.sidebarClosed', 'true'); });
  for (let job; (job = jobs.shift());) {
    const started = Date.now();
    let note = 'ok';
    try {
      await page.setViewport({ width: job.width, height: job.height, deviceScaleFactor: 1.5 });
      await page.goto('about:blank');
      await page.goto('https://kibana:5601' + job.url, { waitUntil: 'domcontentloaded', timeout: 60000 });
      await page.waitForSelector(job.wait, { timeout: 60000 });
      const settle = async () => { let last = '', same = 0;
        for (let i = 0; i < 40 && same < 3; i++) { await pause(600); const now = await page.evaluate(() => document.body.innerText + document.querySelectorAll('.euiLoadingSpinner,.euiSkeletonText,.euiLoadingChart').length); same = now === last ? same + 1 : 0; last = now; } };
      await settle();
      if (await page.$('[data-test-subj="document-flyout-ai-summary-missing-connector-callout"]')) { await page.click('[data-test-subj="securitySolutionFlyoutAISummarySectionHeader"]'); await settle(); }
      if (await page.$('[data-test-subj="securitySolutionFlyoutReasonPreviewButton"]')) { await page.mouse.move(5, 5); }
    } catch (e) { note = 'FAILED ' + String(e.message).slice(0, 200); process.exitCode = 1; }
    await page.screenshot({ path: `/work/${job.name}.png` });
    const info = await page.evaluate(() => {
      const box = b => [b.x, b.y, b.width, b.height].map(Math.round), areas = {}, words = [];
      document.querySelectorAll('[data-test-subj]').forEach(e => { const k = e.getAttribute('data-test-subj'), b = e.getBoundingClientRect(); if (!areas[k] && b.width) areas[k] = box(b); });
      const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      while (walk.nextNode()) { const text = walk.currentNode.textContent.trim(); if (!text) continue; const range = document.createRange(); range.selectNodeContents(walk.currentNode);
        for (const b of range.getClientRects()) if (b.width && b.height) words.push([...box(b), text]); }
      return { areas, words };
    });
    fs.writeFileSync(`/work/${job.name}.json`, JSON.stringify(info));
    console.log(job.name, note, Math.round((Date.now() - started) / 1000) + ' s');
  }
}

// Cuts the wanted area out of a saved original and covers the given boxes. The original file is only read.
async function publish(browser) {
  const page = await browser.newPage();
  for (const job of jobs) {
    const source = 'data:image/png;base64,' + fs.readFileSync(`/work/in/${job.source}`).toString('base64');
    const result = await page.evaluate(async (source, [x, y, w, h], masks) => {
      const image = new Image(); image.src = source; await image.decode();
      const canvas = document.createElement('canvas'); canvas.width = w; canvas.height = h; const c = canvas.getContext('2d');
      c.drawImage(image, x, y, w, h, 0, 0, w, h); c.fillStyle = '#343741';
      for (const m of masks) c.fillRect(m[0] - x, m[1] - y, m[2], m[3]);
      return canvas.toDataURL('image/png').split(',')[1];
    }, source, job.crop, job.masks);
    fs.writeFileSync(`/work/out/${job.name}`, Buffer.from(result, 'base64'));
  }
  console.log(jobs.length + ' pictures written');
}

(async () => {
  const password = mode === 'capture' ? fs.readFileSync(0, 'utf8').trim() : '';
  const browser = await puppeteer.launch({ headless: true, userDataDir: '/tmp/profile',
    executablePath: '/usr/share/kibana/node_modules/@kbn/screenshotting-plugin/chromium/headless_shell-linux_x64/headless_shell',
    args: ['--no-sandbox', '--disable-gpu', ...(pin ? ['--ignore-certificate-errors-spki-list=' + pin] : [])] });
  try { mode === 'capture' ? await Promise.all([capture(browser, password), capture(browser, password)]) : await publish(browser); }
  finally { await browser.close(); }
})().catch(e => { console.error(String(e.message).slice(0, 300)); process.exit(2); });
