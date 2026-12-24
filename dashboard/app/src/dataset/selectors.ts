import type { Alert, Dataset, Execution, Result, Rule, RuleGroup, Severity } from './types';

/** 'all' for every stored alert, or the id of one test run. */
export type Scope = string;
const sum = (xs: number[]) => xs.reduce((a, b) => a + b, 0);

export const SEVERITIES: Severity[] = ['low', 'medium', 'high', 'critical'];
export const severityRank = (s: Severity) => SEVERITIES.indexOf(s);
export const RESULTS: Result[] = ['PASS', 'PARTIAL', 'NOT APPLICABLE'];
export const GROUPS: RuleGroup[] = ['core', 'web', 'ids'];
export const resultCounts = (rules: Rule[]) => Object.fromEntries(RESULTS.map((r) => [r, rules.filter((x) => x.result === r).length])) as Record<Result, number>;

/** Alerts with row-level detail, newest first. An alert listed in two reports exists only once. */
export const alertsIn = (d: Dataset, scope: Scope) =>
  d.alerts.filter((a) => scope === 'all' || a.runs.includes(scope)).sort((a, b) => b.timestamp.localeCompare(a.timestamp) || b.id.localeCompare(a.id));
export const isTraced = (a: Alert, scope: Scope) => (scope === 'all' ? a.traced : a.tracedIn.includes(scope));

export interface RuleSummary { rule: Rule; total: number; traced: number; untraced: number; unchecked: number }

/** 'all' uses the stored totals of the SIEM. A test run uses the rows of its own report. */
export function ruleSummaries(d: Dataset, scope: Scope): RuleSummary[] {
  if (scope === 'all') {
    return d.rules.map((rule) => ({
      rule, total: rule.storedAlerts, traced: rule.tracedAlerts, untraced: rule.checkedAlerts - rule.tracedAlerts, unchecked: rule.storedAlerts - rule.checkedAlerts,
    }));
  }
  const rows = alertsIn(d, scope);
  return d.rules.map((rule) => {
    const own = rows.filter((a) => a.ruleId === rule.id);
    const traced = own.filter((a) => isTraced(a, scope)).length;
    return { rule, total: own.length, traced, untraced: own.length - traced, unchecked: 0 };
  });
}

export function totals(d: Dataset, scope: Scope) {
  const s = ruleSummaries(d, scope);
  const by = (f: (r: Rule) => boolean) => sum(s.filter((x) => f(x.rule)).map((x) => x.total));
  return {
    alerts: sum(s.map((x) => x.total)), traced: sum(s.map((x) => x.traced)), untraced: sum(s.map((x) => x.untraced)), unchecked: sum(s.map((x) => x.unchecked)),
    alerting: s.filter((x) => x.total > 0).length,
    severity: Object.fromEntries(SEVERITIES.map((v) => [v, by((r) => r.severity === v)])) as Record<Severity, number>,
    platform: { windows: by((r) => r.platform === 'windows'), linux: by((r) => r.platform === 'linux'), network: by((r) => r.platform === 'network') },
  };
}

export function endpointActivity(d: Dataset, scope: Scope) {
  const rows = alertsIn(d, scope);
  return d.endpoints.map((endpoint) => {
    const own = rows.filter((a) => a.endpointId === endpoint.id);
    return { endpoint, alerts: own.length, rules: new Set(own.map((a) => a.ruleId)).size, lastAlert: own[0]?.timestamp ?? null };
  }).filter((x) => x.alerts > 0).sort((a, b) => b.alerts - a.alerts);
}

/** Attacks of the selected test run, or of all runs, oldest first. */
export const executionsIn = (d: Dataset, scope: Scope) =>
  d.executions.filter((x) => scope === 'all' || x.runId === scope).sort((a, b) => (a.start ?? '9').localeCompare(b.start ?? '9') || a.id.localeCompare(b.id));
export type Detection = 'all' | 'some' | 'none' | 'blocked';
/** How many of the tested rules raised an alert that was traced to this attack. */
export function detection(xs: Execution[]): { result: Detection; tested: number; alerted: number } {
  const seen = new Map<string, boolean>();
  for (const o of xs.flatMap((x) => x.outcomes)) seen.set(o.ruleId, (seen.get(o.ruleId) ?? false) || o.alerts > 0);
  const tested = seen.size; const alerted = [...seen.values()].filter(Boolean).length;
  return { tested, alerted, result: !tested ? 'blocked' : alerted === tested ? 'all' : alerted ? 'some' : 'none' };
}

/** The first later attack in which this rule alerted. Null if there is none, or if the rule is not PASS today. */
export function validatedLater(d: Dataset, after: string, ruleId: string): Execution | null {
  if (d.rules.find((r) => r.id === ruleId)?.result !== 'PASS') return null;
  return executionsIn(d, 'all').find((x) => x.start && x.start > after && x.outcomes.some((o) => o.ruleId === ruleId && o.alerts)) ?? null;
}
/** complete: every tested rule alerted. historical: some did not, but each alerted in a later run and is PASS today. open: at least one was never settled. blocked: nothing was sent. */
export type ResultState = 'complete' | 'historical' | 'open' | 'blocked';
export function resultState(d: Dataset, xs: Execution[]): { state: ResultState; missed: string[]; later: string[] } {
  const all = xs.flatMap((x) => x.outcomes.map((o) => ({ ...o, start: x.start! })));
  if (!all.length) {
    const names = new Set(xs.map((x) => x.scenario));
    return { state: 'blocked', missed: [], later: [...new Set(executionsIn(d, 'all').filter((x) => x.start && names.has(x.scenario)).map((x) => x.runId))] };
  }
  const missed = [...new Set(all.map((o) => o.ruleId))].filter((r) => !all.some((o) => o.ruleId === r && o.alerts));
  const later = missed.map((r) => validatedLater(d, all.filter((o) => o.ruleId === r).map((o) => o.start).sort().at(-1)!, r));
  return { state: !missed.length ? 'complete' : later.every(Boolean) ? 'historical' : 'open', missed, later: [...new Set(later.flatMap((x) => (x ? [x.runId] : [])))].sort() };
}

export interface TimeBucket { start: number; values: Record<string, number> }
/** Groups real timestamps. Empty periods stay visible as gaps. */
export function timeBuckets<T>(items: T[], time: (x: T) => string, series: (x: T) => string, minutes: number, weight: (x: T) => number = () => 1): TimeBucket[] {
  if (!items.length) return [];
  const size = minutes * 60_000;
  const slots = items.map((x) => Math.floor(Date.parse(time(x)) / size) * size);
  const first = Math.min(...slots); const last = Math.max(...slots);
  const out: TimeBucket[] = [];
  for (let t = first; t <= last; t += size) out.push({ start: t, values: {} });
  items.forEach((x, i) => { const v = out[(slots[i] - first) / size].values; const k = series(x); v[k] = (v[k] ?? 0) + weight(x); });
  return out;
}

export const delay = (a: Alert) => (Date.parse(a.timestamp) - Date.parse(a.eventTime)) / 1000;
/** Seconds from the first source event to the alert, only for alerts that a program traced to that event. */
export const latencies = (d: Dataset, scope: Scope) => alertsIn(d, scope).filter((a) => isTraced(a, scope)).map(delay);

export function median(xs: number[]): number | null {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

export type Check = 'yes' | 'partial' | 'no' | 'na';
/** What exists for a rule. The result itself always comes from the project's validation matrix. */
export function checks(r: Rule): { test: Check; alert: Check; traced: Check; picture: Check } {
  if (r.result === 'NOT APPLICABLE') return { test: 'na', alert: 'na', traced: 'na', picture: 'na' };
  return {
    test: !r.testRan ? 'no' : r.result === 'PASS' ? 'yes' : 'partial',
    alert: r.storedAlerts ? 'yes' : 'no',
    traced: !r.tracedAlerts ? 'no' : r.result === 'PASS' ? 'yes' : 'partial',
    picture: r.evidenceId ? 'yes' : r.similarEvidence ? 'partial' : 'no',
  };
}
