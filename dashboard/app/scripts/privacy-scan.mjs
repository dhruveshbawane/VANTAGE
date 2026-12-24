// Scans everything that could be published for identifiers that must not appear.
// Findings show the file, line and rule, never the matched value.
// Optional: VANTAGE_DENYLIST names a private file with original identifiers, one per line. Keep it outside the repository.
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, extname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '../..');
const SKIP = new Set(['node_modules', 'dist']);
const TEXT = new Set(['.html', '.js', '.mjs', '.ts', '.tsx', '.css', '.json', '.md', '.txt', '.svg', '.cmd', '']);
const BINARY = new Set(['.png', '.woff', '.woff2']);

// Documentation ranges (RFC 5737) and loopback are the only addresses allowed.
const okIp = (ip) => /^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d+$/.test(ip) || ip === '127.0.0.1';
const RULES = [
  ['IP address outside documentation ranges', /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])/g, (m) => !okIp(m)],
  ['MAC address', /\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b/gi],
  ['Windows SID', /\bS-1-\d+-\d+(?:-\d+)+/g],
  ['Default Windows hostname', /\b(?:DESKTOP|LAPTOP)-[A-Z0-9]{7}\b|\bWIN-[A-Z0-9]{11}\b/g],
  ['User profile path', /\b[A-Z]:\\+Users\\+\w+|\/home\/\w+/gi],
  ['UUID or agent ID', /\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b/gi],
  ['Private key', /-----BEGIN [A-Z ]*PRIVATE KEY-----/g],
  ['Token or credential', /\beyJ[\w-]{10,}\.[\w-]{10,}|\bAKIA[A-Z0-9]{16}\b|\bgh[pousr]_\w{30,}|\b(?:password|api_?key|secret)["']?\s*[:=]\s*["'][^"']{6,}["']/gi],
];

const listFile = process.env.VANTAGE_DENYLIST;
if (listFile && !existsSync(listFile)) throw new Error('VANTAGE_DENYLIST does not exist.');
const deny = listFile ? readFileSync(listFile, 'utf8').split(/\r?\n/).map((l) => l.trim().toLowerCase()).filter((l) => l && !l.startsWith('#')) : null;

const walk = (dir) => readdirSync(dir).flatMap((n) => {
  if (SKIP.has(n)) return [];
  const p = join(dir, n);
  return statSync(p).isDirectory() ? walk(p) : [p];
});

const files = walk(root);
const findings = [];
let scanned = 0;
for (const f of files) {
  const name = relative(root, f).replaceAll('\\', '/');
  const ext = extname(f).toLowerCase();
  const add = (line, rule) => findings.push(`${name}:${line}  ${rule}`);
  deny?.forEach((d, i) => { if (name.toLowerCase().includes(d)) add(0, `file name contains denylist entry ${i + 1}`); });
  if (BINARY.has(ext)) continue;
  if (!TEXT.has(ext)) { add(0, `unexpected file type ${ext}`); continue; }
  scanned++;
  readFileSync(f, 'utf8').split('\n').forEach((line, n) => {
    if (!name.endsWith('package-lock.json')) for (const [rule, re, test] of RULES) for (const [m] of line.matchAll(re)) if (!test || test(m)) add(n + 1, rule);
    const low = line.toLowerCase();
    deny?.forEach((d, i) => { if (low.includes(d)) add(n + 1, `denylist entry ${i + 1}`); });
  });
}

// Every published image must be registered, so none can slip in unreviewed.
const data = JSON.parse(readFileSync(join(root, 'app/src/dataset/evidence.json'), 'utf8'));
const allowed = new Set(['preview.png', ...data.evidence.flatMap((e) => e.images.map((p) => `screenshots/${p.file}`))]);
const images = files.map((f) => relative(root, f).replaceAll('\\', '/')).filter((f) => f.endsWith('.png'));
for (const i of images) if (!allowed.has(i)) findings.push(`${i}  image is not in the evidence register`);

console.log(`Scanned ${scanned} text files. Known lab names checked: ${deny ? deny.length : 'none, VANTAGE_DENYLIST is not set'}.`);
console.log(`${images.length} images, all must be registered. Text inside images is not scanned and needs review by eye.`);
if (findings.length) { console.error(`\n${findings.length} finding(s):\n${findings.join('\n')}`); process.exit(1); }
console.log('No sensitive identifiers found.');
