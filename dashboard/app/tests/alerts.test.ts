import { describe, expect, it } from 'vitest';
import { ABSENT, alertRows, countBy, exclude, FIELDS, filterAlerts, fromParams, isFiltered, keepOnly, NO_FILTERS, present, toggleOnly, toParams, without, type Field } from '../src/dataset/alerts';
import { pageNumbers } from '../src/components/Pages';
import { loadEvidence } from '../src/dataset/source';
import { findProblems } from '../src/dataset/validate';

const data = loadEvidence();
const rows = alertRows(data, 'all');
const fields = Object.keys(FIELDS) as Field[];

describe('alert fields come only from the dataset', () => {
  it('keeps every alert, with the values of the record', () => {
    expect(rows).toHaveLength(data.alerts.length);
    for (const r of rows) {
      expect(r.values.host).toBe(r.alert.endpointId); expect(r.values.source).toBe(r.alert.sourceIp); expect(r.values.destination).toBe(r.alert.destinationIp);
      expect(r.values.severity).toBe(data.rules.find((x) => x.id === r.alert.ruleId)!.severity);
      if (r.values.user) expect(data.events.some((e) => e.alertId === r.alert.id && e.fields['user.name'] === r.values.user)).toBe(true);
    }
  });
  it('knows a status only where a picture shows it', () => {
    expect(countBy(rows, 'status')).toEqual({ known: [{ value: 'open', count: 37 }], absent: 253 });
    const broken = structuredClone(data); broken.alerts.find((a) => !a.evidenceId)!.status = 'closed';
    expect(findProblems(broken).join()).toMatch(/status without a picture/);
  });
  it('uses the report of the selected run for the origin', () => {
    for (const run of data.runs) expect(countBy(alertRows(data, run.id), 'origin').known.find((c) => c.value === 'test')?.count ?? 0).toBe(run.traced);
  });
});

describe('filters', () => {
  it.each(fields)('%s: the counts add up, and each value filters to its own count', (field) => {
    const { known, absent } = countBy(rows, field);
    expect(known.reduce((n, c) => n + c.count, absent)).toBe(rows.length);
    for (const { value, count } of [...known, ...(absent ? [{ value: ABSENT, count: absent }] : [])]) {
      expect(filterAlerts(rows, keepOnly(NO_FILTERS, field, value))).toHaveLength(count);
      expect(filterAlerts(rows, exclude(NO_FILTERS, field, value))).toHaveLength(rows.length - count);
    }
  });
  it('the newest choice wins when a value is both kept and excluded', () => {
    const f = exclude(keepOnly(NO_FILTERS, 'severity', 'high'), 'severity', 'high');
    expect(f.only.severity).toBe(''); expect(f.not).toEqual([['severity', 'high']]);
    expect(keepOnly(f, 'severity', 'high').not).toEqual([]);
    expect(isFiltered(NO_FILTERS)).toBe(false); expect(isFiltered(f)).toBe(true);
  });
  it('time filters split the alerts without loss', () => {
    const hours = new Set(rows.map((r) => r.alert.timestamp.slice(0, 13)));
    expect([...hours].reduce((n, time) => n + filterAlerts(rows, { ...NO_FILTERS, time }).length, 0)).toBe(rows.length);
  });
  it('search needs every word and finds techniques and IDs', () => {
    expect(filterAlerts(rows, { ...NO_FILTERS, text: 'A-290' })).toHaveLength(1);
    expect(filterAlerts(rows, { ...NO_FILTERS, text: 'port scan 203.0.113.254' }).every((r) => /port scan/i.test(r.rule.name))).toBe(true);
    expect(filterAlerts(rows, { ...NO_FILTERS, text: 'T1110' }).length).toBeGreaterThan(0);
    expect(filterAlerts(rows, { ...NO_FILTERS, text: 'nothing like this' })).toHaveLength(0);
  });
});

describe('chart filters', () => {
  it.each(fields)('%s: choosing a value filters, choosing it again clears it', (field) => {
    for (const { value, count } of countBy(rows, field).known) {
      const on = toggleOnly(NO_FILTERS, field, value);
      expect(filterAlerts(rows, on)).toHaveLength(count);
      expect(isFiltered(toggleOnly(on, field, value))).toBe(false);
    }
  });
  it('a chart keeps its other values while one is selected, and agrees with the table', () => {
    const f = toggleOnly(keepOnly(NO_FILTERS, 'host', 'ENDPOINT-02'), 'severity', 'medium');
    const chart = countBy(filterAlerts(rows, without(f, 'severity')), 'severity').known;
    expect(chart.length).toBeGreaterThan(1);
    expect(chart.find((c) => c.value === 'medium')!.count).toBe(filterAlerts(rows, f).length);
  });
  it('the address keeps every filter', () => {
    const f = { ...exclude(exclude(keepOnly(keepOnly(NO_FILTERS, 'severity', 'low'), 'host', 'ENDPOINT-01'), 'user', ABSENT), 'rule', 'x:y'), time: '2026-12-24T12', text: 'a & b' };
    const back = fromParams(new URLSearchParams(toParams(f).toString()));
    expect(toParams(back).toString()).toBe(toParams(f).toString());
    expect(back.not).toEqual(f.not); expect(back.time).toBe(f.time); expect(back.text).toBe(f.text);
    expect(fromParams(new URLSearchParams('time=soon&not=nothing&endpoint=ENDPOINT-01'))).toEqual({ only: { host: 'ENDPOINT-01' }, not: [], time: '', text: '' });
  });
});

it('page numbers always hold the first, the current and the last page once', () => {
  for (let pages = 1; pages < 40; pages++) for (let at = 0; at < pages; at++) {
    const n = pageNumbers(pages, at).filter((x) => x !== null);
    expect(n).toEqual([...new Set(n)].sort((a, b) => a - b)); expect(n).toEqual(expect.arrayContaining([0, at, pages - 1]));
  }
});

describe('ranking of values', () => {
  const user = new Map(data.events.filter((e) => e.fields['user.name']).reverse().map((e) => [e.alertId, e.fields['user.name']]));
  const stored = { host: (a) => a.endpointId, user: (a) => user.get(a.id) ?? null, source: (a) => a.sourceIp, destination: (a) => a.destinationIp } satisfies Partial<Record<Field, (a: (typeof data.alerts)[number]) => string | null>>;
  it.each(Object.keys(stored) as (keyof typeof stored)[])('%s: has every stored value with its count, and no missing one', (field) => {
    const want: Record<string, number> = {};
    for (const a of data.alerts) { const v = stored[field](a); if (v) want[v] = (want[v] ?? 0) + 1; }
    const { known } = countBy(rows, field);
    expect(Object.fromEntries(known.map((c) => [c.value, c.count]))).toEqual(want);
    expect(known.every((c) => present(c.value))).toBe(true);
  });
  it('treats blanks and dashes as missing, and keeps real words', () => {
    for (const v of [null, undefined, '', '  ', '-', '–', ' — ', 'N/A']) expect(present(v)).toBeNull();
    for (const v of ['withheld', 'SYSTEM', 'AD-SERVER-01$', 'detection-test']) expect(present(v)).toBe(v);
    const blank = structuredClone(data); blank.alerts.forEach((a) => { if (!a.endpointId) a.endpointId = '-'; });
    expect(countBy(alertRows(blank, 'all'), 'host')).toEqual(countBy(rows, 'host'));
  });
});
