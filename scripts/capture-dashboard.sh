#!/usr/bin/env bash
# Save a full-page picture of one Kibana dashboard, using the browser that ships with the Kibana image. Read-only.
# usage: capture-dashboard.sh DASHBOARD_ID OUTPUT.png [FROM] [TO] [HEIGHT]
# The password goes from the Elasticsearch container to the temporary container through a pipe; it is never stored or shown.
set -euo pipefail
id=$1 out=$(realpath -m "$2") from=${3:-now-7d} to=${4:-now} height=${5:-2300}
image=$(docker inspect -f '{{.Config.Image}}' vantage-kibana-1)
network=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}' vantage-kibana-1)
address=$(docker port vantage-kibana-1 5601/tcp | head -1)
pin=$(echo | openssl s_client -connect "${address/0.0.0.0/127.0.0.1}" 2>/dev/null | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)
work=$(mktemp -d); chmod 777 "$work"; trap 'rm -rf "$work"' EXIT
cat > "$work/capture.js" <<'JS'
const puppeteer = require('/usr/share/kibana/node_modules/puppeteer');
const [id, from, to, height, pin] = process.argv.slice(2);
(async () => {
  const password = require('fs').readFileSync(0, 'utf8').trim();
  const browser = await puppeteer.launch({ headless: true, userDataDir: '/tmp/profile',
    executablePath: '/usr/share/kibana/node_modules/@kbn/screenshotting-plugin/chromium/headless_shell-linux_x64/headless_shell',
    args: ['--no-sandbox', '--disable-gpu', '--ignore-certificate-errors-spki-list=' + pin] });
  try {
    const page = await browser.newPage();
    await page.setViewport({ width: 1680, height: Number(height) });
    await page.setExtraHTTPHeaders({ Authorization: 'Basic ' + Buffer.from('elastic:' + password).toString('base64') });
    const g = encodeURIComponent(`(time:(from:'${from}',to:'${to}'))`);
    await page.goto(`https://kibana:5601/app/dashboards#/view/${id}?embed=true&show-time-filter=true&_g=${decodeURIComponent(g)}`, { waitUntil: 'domcontentloaded', timeout: 45000 });
    await page.waitForSelector('[data-shared-item]', { timeout: 45000 });
    const state = () => page.evaluate(() => { const all = [...document.querySelectorAll('[data-shared-item]')];
      return { panels: all.length, done: all.filter(e => e.getAttribute('data-render-complete') === 'true').length,
               errors: document.querySelectorAll('[data-test-subj*="embeddable-lens-failure"],[data-test-subj="embeddableError"],.embPanel__error').length }; });
    let now, same = 0;
    for (let i = 0; i < 40 && same < 3; i++) { await new Promise(r => setTimeout(r, 1000)); now = await state(); same = now.done === now.panels ? same + 1 : 0; }
    await page.screenshot({ path: '/work/page.png' });
    console.log(JSON.stringify(now));
    process.exitCode = now.errors || now.done < now.panels ? 1 : 0;
  } finally { await browser.close(); }
})().catch(e => { console.error(String(e.message).slice(0, 300)); process.exit(2); });
JS
status=0
docker exec vantage-elasticsearch-1 printenv ELASTIC_PASSWORD | timeout 110 docker run --rm -i --memory 1400m --cpus 2 --network "$network" -v "$work:/work" \
  --entrypoint /usr/share/kibana/node/default/bin/node "$image" /work/capture.js "$id" "$from" "$to" "$height" "$pin" || status=$?
[ -f "$work/page.png" ] && install -D -m 644 "$work/page.png" "$out" && echo "saved $out"
exit $status
