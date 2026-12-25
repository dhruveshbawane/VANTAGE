import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { Dataset, Rule } from '../src/dataset/types';
import { findProblems } from '../src/dataset/validate';
import { loadEvidence } from '../src/dataset/source';
import { alertsIn, checks, delay, detection, executionsIn, resultState, validatedLater, latencies, median, resultCounts, ruleSummaries, timeBuckets, totals } from '../src/dataset/selectors';
import { sortRows } from '../src/components/DataTable';

const repo = new URL('../../../', import.meta.url);
const text = (f: string) => readFileSync(new URL(f, repo), 'utf8');
const data = loadEvidence();
const clone = () => structuredClone(data);
const total = (f: (r: Rule) => number) => data.rules.reduce((n, r) => n + f(r), 0);
const scopes = ['all', ...data.runs.map((r) => r.id)];

describe('dataset integrity', () => {
  it('has no broken references or impossible counts', () => expect(findProblems(data)).toEqual([]));
  it.each<[string, (d: Dataset) => void, RegExp]>([
    ['unknown rule', (d) => { d.alerts[0].ruleId = 'nope'; }, /unknown id "nope"/],
    ['more traced than checked alerts', (d) => { d.rules[0].tracedAlerts = 9999; }, /contradict/],
    ['more rows than stored alerts', (d) => { d.rules[0].storedAlerts = d.rules[0].checkedAlerts = d.rules[0].tracedAlerts = 1; }, /more alert rows/],
    ['PASS without a traced alert', (d) => { d.rules[0].tracedAlerts = 0; }, /PASS without/],
    ['PARTIAL without an explanation', (d) => { d.rules[0].result = 'PARTIAL'; d.rules[0].open = null; }, /without an explanation/],
    ['alert before its event', (d) => { d.alerts[0].eventTime = '2030-01-01T00:00:00.000Z'; }, /precedes/],
    ['missing alert row in a run', (d) => { d.runs[0].alerts++; }, /do not match its total/],
    ['attack outcome without its alerts', (d) => { d.executions.find((x) => x.alertIds.length)!.alertIds.pop(); }, /outcome does not match/],
    ['blocked attack with a time', (d) => { d.executions.find((x) => x.status === 'blocked')!.start = '2026-12-24T00:00:00Z'; }, /execution state/],
    ['missed rule without an explanation', (d) => { d.misses.pop(); }, /explanations differ/],
    ['attack on an unknown machine', (d) => { d.executions[0].targets = ['nope']; }, /unknown id "nope"/],
    ['duplicate id', (d) => { d.alerts[1].id = d.alerts[0].id; }, /Duplicate ids in alerts/],
    ['wrong schema', (d) => { d.meta.schemaVersion = 1; }, /schema version/],
  ])('rejects %s', (_n, breakIt, msg) => { const d = clone(); breakIt(d); expect(findProblems(d).join('\n')).toMatch(msg); });
});

describe('rules agree with the repository', () => {
  const matrix = [...text('docs/rule-validation-matrix.md').matchAll(/^\| \[(.+?)\]\(\.\.\/(rules\/.+?)\) \| (\w+) \| (.+?) \| Yes \| ([A-Z ]+) \|/gm)];
  it('shows all 36 rules: 36 PASS, 0 PARTIAL, 0 NOT APPLICABLE', () => {
    expect(data.rules).toHaveLength(36);
    expect(resultCounts(data.rules)).toEqual({ PASS: 36, PARTIAL: 0, 'NOT APPLICABLE': 0 });
    expect(['core', 'web', 'ids'].map((g) => data.rules.filter((r) => r.group === g).length)).toEqual([9, 16, 11]);
  });
  it('keeps the retired rule on record, but never counts it', () => {
    expect(data.retired.map((r) => r.file)).toEqual(['rules/retired/exchange_owa_script_request.json']);
    expect(data.rules.some((r) => r.id === data.retired[0].replacedBy)).toBe(true);
    expect(data.rules.some((r) => r.id === 'exchange_owa_script_request')).toBe(false);
    expect(JSON.parse(text(data.retired[0].file)).name).toBe('VANTAGE Script Text in an Outlook on the Web Request');
  });
  it('has the result, severity and techniques of the validation matrix for every rule', () => {
    expect(matrix).toHaveLength(36);
    for (const [, name, file, severity, attack, result] of matrix) {
      const r = data.rules.find((x) => x.file === file)!;
      expect([r.name, r.severity, r.techniques.map((t) => t.id).sort(), r.result]).toEqual([`VANTAGE ${name}`, severity.toLowerCase(), attack.split(', ').sort(), result]);
    }
  });
  it('has the query and risk score of every rule file', () => {
    for (const r of data.rules) { const f = JSON.parse(text(r.file)); expect([r.query, r.riskScore, r.description]).toEqual([f.query, f.risk_score, f.description]); }
  });
  it('never treats alerts as validation', () => {
    const sweep = data.rules.find((r) => r.id === 'ids_host_sweep')!;
    expect([sweep.checkedAlerts, sweep.tracedAlerts, sweep.result]).toEqual([8, 1, 'PASS']); // seven came from the SIEM's own work, one from the test
    expect(checks({ ...sweep, tracedAlerts: 0, result: 'PARTIAL' })).toMatchObject({ alert: 'yes', traced: 'no' });
    const scanner = data.rules.find((r) => r.id === 'ids_vulnerability_scanner')!;
    expect([scanner.result, scanner.resultRun]).toEqual(['PASS', 't20261224-130132']); // the run with the real Nessus scan
    expect(checks({ ...scanner, result: 'PARTIAL' }).test).toBe('partial');
  });
});

describe('alert figures', () => {
  it('counts 522 scheduled alerts, 125 of high severity, from 36 rules', () => {
    const t = totals(data, 'all');
    expect([t.alerts, t.severity.high, t.alerting]).toEqual([522, 125, 36]);
  });
  it('equals the telemetry snapshot for every rule', () => {
    const s = JSON.parse(text('rules/telemetry-snapshot.json')).rules;
    for (const r of data.rules) expect(r.storedAlerts).toBe(s[r.id].scheduled_alerts);
  });
  it('splits every alert into traced, checked and not covered', () => {
    for (const s of scopes) { const t = totals(data, s); expect(t.traced + t.untraced + t.unchecked).toBe(t.alerts); expect(Object.values(t.severity).reduce((a, b) => a + b)).toBe(t.alerts); expect(Object.values(t.platform).reduce((a, b) => a + b)).toBe(t.alerts); }
    expect(totals(data, 'all')).toMatchObject({ traced: 312, untraced: 173, unchecked: 37 });
  });
  it('uses the recalculated core rule counts: 226 of 279 traced', () => {
    const core = data.rules.filter((r) => r.group === 'core');
    expect([core.reduce((n, r) => n + r.tracedAlerts, 0), core.reduce((n, r) => n + r.storedAlerts, 0)]).toEqual([226, 279]);
  });
  it('keeps every test run separate and equal to its report', () => {
    for (const r of data.runs) {
      const t = totals(data, r.id);
      expect([t.alerts, t.traced]).toEqual([r.alerts, r.traced]);
      expect(text(r.report)).toContain(`Alerts: ${r.alerts} scheduled`);
    }
  });
  it('counts an alert that two reports list only once', () => {
    expect(data.runs.reduce((n, r) => n + r.alerts, 0)).toBe(356);
    expect(alertsIn(data, 'all')).toHaveLength(290);
    expect(new Set(data.alerts.map((a) => [a.timestamp, a.ruleId, a.eventTime, a.endpointId, a.sourceIp, a.destinationIp].join())).size).toBe(280); // ten more were raised in the same millisecond, one for each IDS signature;
  });
  it('measures time to alert only from traced pairs', () => {
    expect(latencies(data, 'all')).toHaveLength(data.alerts.filter((a) => a.traced).length);
    expect(median(latencies(data, 'all'))).toBeCloseTo(173.062, 2);
    expect(Math.min(...data.alerts.map(delay))).toBeGreaterThan(0);
  });
  it('puts every row in a time bucket', () => {
    for (const m of [60, 15]) expect(timeBuckets(data.alerts, (a) => a.timestamp, () => 'n', m).reduce((n, b) => n + (b.values.n ?? 0), 0)).toBe(290);
    expect(ruleSummaries(data, 'all').reduce((n, s) => n + s.total, 0)).toBe(total((r) => r.storedAlerts));
  });
});

describe('adversary simulation', () => {
  const csv = (run: string, file: string) => text(`docs/validation/runs/${data.runs.find((r) => r.id === run)!.folder}/${file}`).trim().split('\n').slice(1);
  it('has every tested scenario and rule of every report, and nothing else', () => {
    for (const r of data.runs) {
      const reported = csv(r.id, 'scenarios.csv').map((l) => l.split(',')).filter((c) => c[3] !== 'no').map((c) => `${c[0]} ${c[2]} ${c[4]} ${c[8]} ${c[9]}`).sort();
      const shown = executionsIn(data, r.id).flatMap((x) => x.outcomes.map((o) => `${x.scenario} ${data.rules.find((q) => q.id === o.ruleId)!.name.replace('VANTAGE ', '')} ${o.eventStored ? 'yes' : 'NO'} ${o.events} ${o.alerts}`)).sort();
      expect(shown, r.id).toEqual(reported);
    }
  });
  it('counts 44 attacks; all 24 scenarios ran', () => {
    const ran = data.executions.filter((x) => x.start);
    expect([ran.length, new Set(ran.map((x) => x.scenario)).size, data.attacks.length, data.runs.length]).toEqual([44, 24, 24, 18]);
    expect(data.executions.filter((x) => x.status === 'blocked').map((x) => x.scenario)).toEqual(['S11', 'S12']);
    expect(ran.filter((x) => x.status === 'noted').map((x) => x.scenario).sort()).toEqual(['S11', 'S12', 'S23', 'S29']);
    expect(detection(ran)).toEqual({ result: 'all', tested: 36, alerted: 36 });
  });
  it('keeps the tests that missed', () => {
    const missed = data.executions.flatMap((x) => x.outcomes.filter((o) => !o.alerts).map((o) => `${x.id} ${o.ruleId}`));
    expect(missed).toHaveLength(7);
    expect(data.misses.map((m) => `${m.runId}/${m.scenario} ${m.ruleId}`).sort()).toEqual([...missed].sort());
    for (const m of data.misses) expect(data.executions.some((x) => x.runId === m.alertedIn && x.outcomes.some((o) => o.ruleId === m.ruleId && o.alerts)), m.ruleId).toBe(true);
    expect(missed).toContain('t20261224-110946/S28 ids_authorised_scan');
  });
  it('keeps every old result, and calls it settled only if a later run alerted and the rule is PASS today', () => {
    const runs = data.runs.map((r) => ({ id: r.id, ...detection(executionsIn(data, r.id)), ...resultState(data, executionsIn(data, r.id)) }));
    expect(runs.filter((r) => r.state !== 'complete').map((r) => `${r.id} ${r.alerted}/${r.tested} ${r.state}`)).toEqual(['c20261224-054432 25/29 historical', 't20261224-070003 13/15 historical', 't20261224-110946 4/5 historical']);
    expect(data.runs.filter((r) => r.fail).map((r) => `${r.id} ${r.fail}`)).toEqual(['c20261224-054432 2', 't20261224-070003 2', 't20261224-110946 1']);
    for (const m of data.misses) {
      const old = data.executions.find((x) => x.runId === m.runId && x.scenario === m.scenario)!;
      expect(validatedLater(data, old.start!, m.ruleId)!.runId, m.ruleId).toBe(m.alertedIn);
      const report = JSON.parse(text(`docs/validation/runs/${data.runs.find((r) => r.id === m.runId)!.folder}/campaign.json`)).rules.find((r: { rule: string }) => r.rule === data.rules.find((q) => q.id === m.ruleId)!.name);
      expect(`${report.result} ${report.cause}`).toContain(m.reported.split(',')[0]);
    }
    expect(data.misses.map((m) => m.reported).sort()).toEqual([...Array(5).fill('FAIL'), ...Array(2).fill('PARTIAL, earlier rule version')]);
  });
  it('shows a miss without a later alert, or of a rule that is not PASS, as an open failure', () => {
    const run = (d: typeof data) => resultState(d, executionsIn(d, 't20261224-110946')).state;
    expect(run({ ...data, executions: data.executions.filter((x) => !['t20261224-113412', 't20261224-172953'].includes(x.runId)) })).toBe('open');
    expect(run({ ...data, rules: data.rules.map((r) => (r.id === 'ids_authorised_scan' ? { ...r, result: 'PARTIAL' as const } : r)) })).toBe('open');
    const blocked = data.executions.filter((x) => !x.start);
    expect(blocked.map((x) => resultState(data, [x])).map((x) => [x.state, x.later])).toEqual([['blocked', ['t20261224-170056']], ['blocked', ['t20261224-172953']]]);
  });
  it('names Kali only with the basis of the link', () => {
    expect(data.executions.filter((x) => x.operatorMachine).map((x) => `${x.scenario} ${x.operatorMachine}`).sort()).toEqual(['S11 planned', 'S11 verified', 'S12 planned', 'S12 verified', 'S29 note']);
    expect(data.machines.find((m) => m.id === 'VANTAGE-KALI-01')!.tests).toEqual(['S11', 'S12', 'S29']);
  });
  it('puts every traced alert inside the recorded time of its attack', () => {
    const at = new Map(data.alerts.map((a) => [a.id, a]));
    for (const x of data.executions) for (const id of x.alertIds) { const t = at.get(id)!.eventTime.slice(0, 19); expect(t >= x.start!.slice(0, 19) && t <= x.end!.slice(0, 19), `${x.id} ${id}`).toBe(true); }
    expect(new Set(data.executions.flatMap((x) => x.alertIds)).size).toBe(data.alerts.filter((a) => a.traced).length);
  });
});

describe('evidence', () => {
  const pictures = data.evidence.flatMap((e) => e.images.map((p) => p.file));
  const hash = (f: string) => createHash('sha256').update(readFileSync(new URL(f, repo))).digest('hex');
  it('contains 43 items with the 85 pictures, unchanged', () => {
    expect([data.evidence.length, pictures.length, new Set(pictures).size]).toEqual([43, 85, 85]);
    expect(readdirSync(new URL('dashboard/screenshots/', repo)).sort()).toEqual([...pictures].sort());
    for (const p of pictures) expect(hash(`dashboard/screenshots/${p}`), p).toBe(hash(`docs/screenshots/${p}`));
  });
  it('shows eight sanitised alert records that belong to their evidence item', () => {
    expect(data.records.length).toBe(8);
    for (const r of data.records) {
      const item = data.evidence.find((e) => e.id === r.evidenceId)!; const alert = data.alerts.find((x) => x.id === r.alertId)!;
      expect([item.ruleId, item.alertId, item.runId, item.scenario, alert.timestamp, alert.traced], r.id).toEqual([r.ruleId, r.alertId, r.runId, r.scenario, r.timestamp, true]);
      expect(r.severity, r.id).toBe(data.rules.find((x) => x.id === r.ruleId)!.severity);
      expect(JSON.stringify(r.fields), r.id).not.toMatch(/[0-9a-f]{8}-[0-9a-f]{4}-|S-1-5-21-|([0-9a-f]{2}[:-]){5}[0-9a-f]{2}|[0-9a-f]{32}/i);
      expect(Object.entries(r.fields).filter(([k]) => ['agent.id', 'host.id', 'host.mac'].includes(k)).every(([, v]) => String(v).startsWith('[REDACTED')), r.id).toBe(true);
      expect(r.fields, r.id).not.toHaveProperty(['user.id']);
      for (const [k, v] of Object.entries(r.fields)) expect(typeof v, `${r.id} ${k}`).toBe(/\.(port|status_code|count)$/.test(k) ? 'number' : 'string');
    }
    expect(data).not.toHaveProperty('withheld');
  });
  it('contains no demonstration events', () => {
    expect(new Set(data.events.map((e) => e.basis))).toEqual(new Set(['captured', 'traced']));
    for (const a of data.alerts.filter((x) => x.traced)) expect(data.events.filter((e) => e.alertId === a.id).reduce((n, e) => n + e.count, 0), a.id).toBe(a.sourceEvents);
  });
  it('names documents that exist', () => { for (const f of [...data.investigations.map((i) => i.document), ...data.runs.map((r) => r.report)]) expect(existsSync(new URL(f, repo)), f).toBe(true); });
});

it('sorts missing values last in both directions', () => {
  const rows = [{ v: 2 }, { v: null }, { v: 10 }] as { v: number | null }[];
  expect(sortRows(rows, (r) => r.v, false).map((r) => r.v)).toEqual([2, 10, null]);
  expect(sortRows(rows, (r) => r.v, true).map((r) => r.v)).toEqual([10, 2, null]);
});
