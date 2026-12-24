// Copies the build from app/dist to dashboard/, where the repository serves it. Touches only the names listed here.
import { cpSync, existsSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const app = join(dirname(fileURLToPath(import.meta.url)), '..');
const dist = join(app, 'dist'); const target = join(app, '..');
const OWN = ['assets', 'licences', 'favicon.svg', 'index.html', 'theme-init.js'];

const unknown = readdirSync(dist).filter((n) => !OWN.includes(n));
if (unknown.length) throw new Error(`Unexpected build output: ${unknown.join(', ')}`);

// Browsers refuse module scripts from disk. The bundle is one classic script, so it can load with "defer" instead.
const file = join(dist, 'index.html');
const html = readFileSync(file, 'utf8').replace(/<script type="module" crossorigin /g, '<script defer ').replace(/ crossorigin(?=[ >])/g, '');
if (/type="module"|crossorigin/.test(html)) throw new Error('The page still contains a module script.');
writeFileSync(file, html);

for (const name of OWN) {
  rmSync(join(target, name), { recursive: true, force: true });
  if (existsSync(join(dist, name))) cpSync(join(dist, name), join(target, name), { recursive: true });
}
console.log(`Published to ${target}. Open index.html there.`);
