import type { Dataset } from './types';

const SCHEMA_VERSION = 4;

/** Returns every integrity problem found. An empty array means the dataset is safe to display. */
export function findProblems(d: Dataset): string[] {
  const out: string[] = [];
  if (d?.meta?.schemaVersion !== SCHEMA_VERSION) return [`Unsupported schema version: ${d?.meta?.schemaVersion}`];
  if (d.meta.classification !== 'evidence') out.push('Dataset is not classified as evidence.');
  for (const key of ['runs', 'endpoints', 'rules', 'alerts', 'events', 'volume', 'attacks', 'executions', 'simulationGaps', 'machines', 'operatorFacts', 'misses', 'investigations', 'evidence', 'withheld', 'retired', 'limitations'] as const) {
    if (!Array.isArray(d[key])) return [...out, `Missing list: ${key}`];
  }
  const ids = (list: { id: string }[], name: string) => {
    const set = new Set(list.map((x) => x.id));
    if (set.size !== list.length) out.push(`Duplicate ids in ${name}`);
    return set;
  };
  const runs = ids(d.runs, 'runs'); const endpoints = ids(d.endpoints, 'endpoints'); const rules = ids(d.rules, 'rules');
  const alerts = ids(d.alerts, 'alerts'); const evidence = ids(d.evidence, 'evidence');
  ids(d.events, 'events'); ids(d.investigations, 'investigations');
  const need = (set: Set<string>, id: string | null, where: string) => { if (id !== null && !set.has(id)) out.push(`${where} refers to unknown id "${id}"`); };

  for (const r of d.rules) {
    need(runs, r.resultRun, r.id); need(evidence, r.evidenceId, r.id);
    if (r.tracedAlerts > r.checkedAlerts || r.checkedAlerts > r.storedAlerts) out.push(`${r.id}: alert counts contradict each other`);
    if (d.alerts.filter((a) => a.ruleId === r.id).length > r.storedAlerts) out.push(`${r.id}: more alert rows than stored alerts`);
    if (r.result === 'PASS' && !(r.testRan && r.tracedAlerts > 0 && r.resultRun)) out.push(`${r.id}: PASS without a traced alert`);
    if (r.result === 'PARTIAL' && !r.open) out.push(`${r.id}: PARTIAL without an explanation`);
  }
  for (const a of d.alerts) {
    need(rules, a.ruleId, a.id); need(endpoints, a.endpointId, a.id); need(evidence, a.evidenceId, a.id); a.runs.forEach((x) => need(runs, x, a.id));
    if (Number.isNaN(Date.parse(a.timestamp)) || Number.isNaN(Date.parse(a.eventTime))) out.push(`${a.id} has an invalid timestamp`);
    if (![null, 'open', 'acknowledged', 'closed'].includes(a.status) || (a.status !== null) !== (a.evidenceId !== null)) out.push(`${a.id}: status without a picture`);
    if (a.eventTime > a.timestamp) out.push(`${a.id} precedes its source event`);
    if (a.traced !== a.tracedIn.length > 0 || a.traced !== !!a.scenario) out.push(`${a.id}: unclear attribution`);
  }
  for (const r of d.runs) {
    const rows = d.alerts.filter((a) => a.runs.includes(r.id));
    if (rows.length !== r.alerts || rows.filter((a) => a.tracedIn.includes(r.id)).length !== r.traced) out.push(`Run ${r.id}: alert rows do not match its total`);
  }
  const attacks = ids(d.attacks, 'attacks'); ids(d.executions, 'executions');
  for (const a of d.attacks) a.ruleIds.forEach((x) => need(rules, x, a.id));
  for (const x of d.executions) {
    need(attacks, x.scenario, x.id); need(runs, x.runId, x.id); x.targets.forEach((t) => need(endpoints, t, x.id)); x.alertIds.forEach((a) => need(alerts, a, x.id));
    if (!/^[\d.]+$/.test(x.source)) need(endpoints, x.source, x.id);
    const own = d.alerts.filter((a) => a.scenario === x.scenario && a.tracedIn.includes(x.runId));
    if (own.map((a) => a.id).join() !== x.alertIds.join() || x.outcomes.some((o) => o.alerts !== own.filter((a) => a.ruleId === o.ruleId).length)) out.push(`${x.id}: outcome does not match its traced alerts`);
    if (x.status === 'blocked' ? x.outcomes.length > 0 || x.start : !x.outcomes.length || !x.start || !x.end) out.push(`${x.id}: execution state contradicts its results`);
  }
  const missed = d.executions.flatMap((x) => x.outcomes.filter((o) => !o.alerts).map((o) => `${x.id} ${o.ruleId}`)).sort();
  if (missed.join() !== d.misses.map((m) => `${m.runId}/${m.scenario} ${m.ruleId}`).sort().join()) out.push('Incomplete results and their explanations differ');
  for (const m of d.misses) need(runs, m.alertedIn, m.ruleId);
  for (const a of d.alerts) for (const r of a.tracedIn) if (!d.executions.some((x) => x.runId === r && x.alertIds.includes(a.id))) out.push(`${a.id}: traced alert without an execution`);
  for (const e of d.events) { need(rules, e.ruleId, e.id); need(alerts, e.alertId, e.id); need(endpoints, e.endpointId, e.id); need(evidence, e.evidenceId, e.id); }
  for (const i of d.investigations) { i.ruleIds.forEach((x) => need(rules, x, i.id)); i.endpointIds.forEach((x) => need(endpoints, x, i.id)); need(runs, i.runId, i.id); }
  for (const e of d.evidence) { need(rules, e.ruleId, e.id); need(runs, e.runId, e.id); need(alerts, e.alertId, e.id); if (!e.images.length) out.push(`${e.id} has no picture`); }
  return out;
}
