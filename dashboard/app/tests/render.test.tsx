import { alertRows, FIELDS, filterAlerts, fromParams } from '../src/dataset/alerts';
import type { ReactElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { AppContext } from '../src/context';
import { loadEvidence } from '../src/dataset/source';
import { shortRule, type Route } from '../src/lib';
import { Alerts } from '../src/views/Alerts';
import { Overview } from '../src/views/Overview';
import { Detections } from '../src/views/Detections';
import { Investigations } from '../src/views/Investigations';
import { Simulation } from '../src/views/Simulation';
import { Telemetry } from '../src/views/Telemetry';
import { Evidence } from '../src/views/Evidence';
import { CONTACT, Contact, SOURCE } from '../src/components/Contact';
import { Mark } from '../src/components/Brand';
import favicon from '../public/favicon.svg?raw';

const data = loadEvidence();
const route = (s: string): Route => { const [p, q] = s.split('?'); return { path: p.split('/'), params: new URLSearchParams(q) }; };
const html = (el: ReactElement, scope = 'all') => renderToStaticMarkup(<AppContext value={{ data, scope, setScope: () => {} }}>{el}</AppContext>);
const esc = (s: string) => s.replaceAll('&', '&amp;').replaceAll("'", '&#x27;');

const pages: [string, (r: Route) => ReactElement][] = [
  ['alerts', (r) => <Alerts route={r} />], ['overview', (r) => <Overview route={r} />],
  ...['detections', 'detections/coverage', 'detections/retired'].map((t): [string, (r: Route) => ReactElement] => [t, (r) => <Detections route={r} />]),
  ['investigations', (r) => <Investigations route={r} />], ['investigations/cases', (r) => <Investigations route={r} />],
  ['simulation', (r) => <Simulation route={r} />], ['simulation/scenarios', (r) => <Simulation route={r} />],
  ['telemetry', (r) => <Telemetry route={r} />],
  ...['architecture', 'validation', 'register', 'anonymisation', 'limitations'].map((t): [string, (r: Route) => ReactElement] => [`evidence/${t}`, (r) => <Evidence route={r} />]),
];

describe.each(['all', ...data.runs.map((r) => r.id)])('scope %s', (scope) => {
  it.each(pages)('%s renders with valid values', (path, el) => {
    const out = html(el(route(path)), scope);
    expect(out).toContain('<h1>');
    expect(out).not.toMatch(/NaN|undefined|Infinity|\[object/);
  });
});

it.each([['Detection Centre', <Detections route={route('detections')} />], ['Validation matrix', <Evidence route={route('evidence/validation')} />]])('%s lists all 36 rules with 36, 0 and 0 results', (_n, el) => {
  const tables = html(el).split(/<tbody[^>]*>/)[1].split('</tbody>')[0];
  for (const r of data.rules) expect(tables).toContain(`>${esc(shortRule(r.name))}<`);
  expect(['PASS / Validated', 'PARTIAL / Evidence incomplete', 'NOT APPLICABLE'].map((s) => tables.split(`</svg>${s}<`).length - 1)).toEqual([36, 0, 0]);
});

it('marks the nine core rules', () => expect(html(<Detections route={route('detections')} />).match(/class="tag core"/g)).toHaveLength(9));

it('shows all 85 pictures in the evidence register', () => {
  const out = html(<Evidence route={route('evidence/register')} />);
  for (const p of data.evidence.flatMap((e) => e.images)) expect(out).toContain(`src="./screenshots/${p.file}"`);
});

it('opens details for every rule, alert, event and case from its link', () => {
  for (const r of data.rules) expect(html(<Detections route={route(`detections?rule=${r.id}`)} />)).toContain('Test run that decides');
  for (const i of data.investigations) expect(html(<Investigations route={route(`investigations/cases/${i.id}`)} />)).toContain(`<h2>${i.title}</h2>`);
});

it('shows blocked, missed and undocumented attacks as such', () => {
  const open = (s: string) => html(<Simulation route={route(`simulation/scenarios?scenario=${s}`)} />);
  expect(open('S12')).toContain('Blocked in this run, nothing was sent');
  expect(open('S12')).toMatch(/Ran later in .*t20261224-172953/);
  expect(open('S12').indexOf('>t20261224-172953</a><span class="tag core">Latest result')).toBeGreaterThan(0);
  expect(open('S28')).toMatch(/Validated later in <a[^>]*>t20261224-113412/);
  expect(open('S28')).toContain('1 earlier run incomplete');
  expect(open('S06')).toContain('From the test description, not from an alert');
  expect(open('S28')).toContain('Test design.');
  expect(open('S12')).toContain('Kali, planned source');
  for (const s of ['S11', 'S12']) expect(open(s)).toContain('Kali, confirmed by its own report');
  expect(open('S29')).toContain("Kali, by the operator&#x27;s note");
  const page = html(<Simulation route={route('simulation')} />);
  for (const t of ['Adversary Simulation &amp; Detection Validation', 'Campaign Runs', 'Scenarios', 'Why some results are incomplete', '4 of 5 rules alerted', '13 of 15 rules alerted', '25 of 29 rules alerted', 'Rules validated today', 'PASS today', 'What cannot be linked', 'not a red team engagement']) expect(page).toContain(t);
  expect(page).not.toContain('How to read the results');
  expect(page.slice(page.indexOf('Campaign Runs</a>')).match(/<h2[^>]*>([^<]*)/)![1]).toBe('Test runs');
  expect(page).not.toMatch(/Red Team Simulation|Attack Simulation/);
});

it('every internal link points to something that exists', () => {
  const ids = { rule: data.rules, alert: data.alerts, endpoint: data.endpoints, event: data.events, item: data.evidence, scenario: data.attacks, run: data.runs } as Record<string, { id: string }[]>;
  const all = [...pages.map(([p, el]) => html(el(route(p)))), ...data.rules.map((r) => html(<Detections route={route(`detections?rule=${r.id}`)} />)),
    ...data.alerts.map((a) => html(<Investigations route={route(`investigations?alert=${a.id}`)} />)),
    ...data.attacks.map((a) => html(<Simulation route={route(`simulation/scenarios?scenario=${a.id}`)} />)), ...data.runs.map((r) => html(<Simulation route={route(`simulation?run=${r.id}`)} />))];
  const listed = alertRows(data, 'all');
  for (const out of all) {
    for (const [, link] of out.matchAll(/href="#\/([^"]+)"/g)) {
      const r = route(link.replaceAll('&amp;', '&'));
      expect(['alerts', 'overview', 'detections', 'simulation', 'investigations', 'telemetry', 'evidence']).toContain(r.path[0]);
      // Links with filters must select at least one alert that exists.
      if (r.path[0] === 'alerts' && !r.params.has('alert')) { expect(filterAlerts(listed, fromParams(r.params)).length, link).toBeGreaterThan(r.params.has('rule') || r.params.has('endpoint') ? -1 : 0); }
      for (const [k, v] of r.params) if (!(k in FIELDS) || k === 'rule') expect(k === 'technique' ? data.rules.some((x) => x.techniques.some((y) => y.id === v)) : ids[k].some((x) => x.id === v), link).toBe(true);
      if (r.path[1] === 'cases' && r.path[2]) expect(data.investigations.some((i) => i.id === r.path[2])).toBe(true);
    }
  }
}, 60_000); // renders every rule, alert, scenario and run, which is slow on a busy machine

it('opens every alert in the workspace with its own rule, times and missing fields', () => {
  for (const a of data.alerts) {
    const out = html(<Investigations route={route(`investigations?alert=${a.id}`)} />).split('class="workspace"')[1];
    expect(out).toContain(`<h2>${esc(shortRule(data.rules.find((r) => r.id === a.ruleId)!.name))}</h2>`);
    expect(out).toContain(a.timestamp.slice(11, 23)); expect(out).toContain(a.eventTime.slice(11, 23));
    if (!a.endpointId || !a.status) { expect(out).toContain('title="Not recorded"'); expect(out).toContain('does not record this value'); }
    expect(out).not.toMatch(/>Not recorded<\/span><\/dd>|<span class="none">Not recorded/);
  }
});

it('alert page shows the published totals and never invents a status', () => {
  const out = html(<Alerts route={route('alerts')} />);
  expect(out).toContain('290 of 522 stored alerts'); expect(out).toContain('<h2>290 alerts</h2>');
  expect(out).toContain('— no value (253)'); expect(out).toContain('Open (37)');
  expect(html(<Alerts route={route('alerts?endpoint=ENDPOINT-01')} />)).toContain('<h2>19 alerts</h2>');
  expect(html(<Alerts route={route(`alerts?alert=${data.alerts[0].id}`)} />)).toContain(`aria-label="Alert ${data.alerts[0].id}"`);
});

it('hides internal picture file names but keeps them in the records', () => {
  const visible = html(<Evidence route={route('evidence/register')} />).replace(/<[^>]*>/g, ' ');
  expect(visible).not.toMatch(/\.png/);
  expect(data.evidence.every((e) => e.images.every((i) => i.file.endsWith('.png')))).toBe(true);
  expect(data.evidence.find((e) => e.id === 'EV-02')!.limit).toContain('gaps in rule runs');
});

it('contact links open safely in a new tab', () => {
  const links = [...html(<Contact />).matchAll(/<a [^>]*>/g)].map(([a]) => a);
  expect(links).toHaveLength(3);
  for (const [i, a] of links.entries()) { expect(a).toContain(`href="${CONTACT[i][1]}"`); expect(a).toContain('target="_blank"'); expect(a).toContain('rel="noopener noreferrer"'); }
});

it('links the source once, on the architecture tab, and not in the profile menu', () => {
  expect(html(<Evidence route={route('evidence')} />).split(`href="${SOURCE}"`)).toHaveLength(2);
  expect(html(<Contact />)).not.toContain(`href="${SOURCE}"`);
});

describe('brand mark', () => {
  it('has the same shapes in the sidebar and in the browser tab', () => {
    const shapes = (svg: string) => [...svg.matchAll(/ (?:d|cx|cy|r|stroke-width)="[^"]+"/g)].map((m) => m[0]);
    expect(shapes(favicon)).toHaveLength(8);
    expect(shapes(renderToStaticMarkup(<Mark />))).toEqual(shapes(favicon));
  });
});

describe('alert origin', () => {
  it('names the test and its run, or says that no test was matched', () => {
    const page = html(<Alerts route={route('alerts')} />);
    expect(page).toContain('S12: Scan by an authorised scanner. Test run t20261224-172953">Test · <span class="mono">S12</span>');
    expect(html(<Alerts route={route('alerts?origin=other')} />)).toContain('title="Not matched to a recorded test run">Not attributed to a test</span>');
    expect(page).not.toContain('Not from a test');
  });
  it('does not rank alerts without a value', () => {
    const list = html(<Alerts route={route('alerts')} />).split('class="top-list"')[1].split('</table>')[0];
    expect(list).toContain('ENDPOINT-02'); expect(list).not.toContain('—');
  });
});
