import type { Alert, Dataset, Rule } from './types';
import { alertsIn, isTraced, type Scope } from './selectors';

/** Filter value for alerts that do not have the field. */
export const ABSENT = '(none)';
export type Field = 'origin' | 'severity' | 'host' | 'user' | 'status' | 'rule' | 'source' | 'destination' | 'platform';
export interface AlertRow { alert: Alert; rule: Rule; values: Record<Field, string | null> }

/** Name on the page, and the Elastic field it stands for. */
export const FIELDS: Record<Field, { label: string; ecs: string | null }> = {
  origin: { label: 'Origin', ecs: null }, severity: { label: 'Severity', ecs: 'kibana.alert.severity' }, host: { label: 'Host', ecs: 'host.name' }, user: { label: 'User', ecs: 'user.name' },
  status: { label: 'Status', ecs: 'kibana.alert.workflow_status' }, rule: { label: 'Alert name', ecs: 'kibana.alert.rule.name' }, source: { label: 'Source IP', ecs: 'source.ip' }, destination: { label: 'Destination IP', ecs: 'destination.ip' }, platform: { label: 'Rule platform', ecs: null },
};

/** Account in the published source event of an alert. The test reports do not list accounts. */
export function usersByAlert(d: Dataset): Map<string, string> {
  const out = new Map<string, string>();
  for (const e of d.events) { const u = e.fields['user.name']; if (u && !out.has(e.alertId)) out.set(e.alertId, u); }
  return out;
}

/** A blank or a dash in a record is a missing value, not a name. Words such as "withheld" are recorded values and stay. */
export const present = (v: string | null | undefined): string | null => (v && !/^\s*(?:[-–—]|n\/a)?\s*$/i.test(v) ? v : null);

export function alertRows(d: Dataset, scope: Scope): AlertRow[] {
  const users = usersByAlert(d); const rules = new Map(d.rules.map((r) => [r.id, r]));
  return alertsIn(d, scope).map((alert) => {
    const rule = rules.get(alert.ruleId)!;
    return { alert, rule, values: {
      origin: isTraced(alert, scope) ? 'test' : 'other', severity: rule.severity, host: present(alert.endpointId), user: present(users.get(alert.id)),
      status: alert.status, rule: rule.id, source: present(alert.sourceIp), destination: present(alert.destinationIp), platform: rule.platform,
    } };
  });
}

export interface AlertFilters { only: Partial<Record<Field, string>>; not: [Field, string][]; time: string; text: string }
export const NO_FILTERS: AlertFilters = { only: {}, not: [], time: '', text: '' };
export const isFiltered = (f: AlertFilters) => !!(f.text || f.time || f.not.length || Object.values(f.only).some(Boolean));

/** A day (2026-12-24) or one hour of it (2026-12-24T12), in UTC. */
const inTime = (timestamp: string, time: string) => timestamp.startsWith(time);
export function filterAlerts(rows: AlertRow[], f: AlertFilters): AlertRow[] {
  const only = (Object.entries(f.only) as [Field, string][]).filter(([, v]) => v);
  const words = f.text.toLowerCase().split(/\s+/).filter(Boolean);
  return rows.filter(({ alert: a, rule, values }) => {
    const has = (k: Field, v: string) => (values[k] ?? ABSENT) === v;
    const text = () => `${a.id} ${rule.name} ${Object.values(values).filter(Boolean).join(' ')} ${a.scenario ?? ''} ${a.alertRef ?? ''} ${rule.techniques.map((t) => t.id).join(' ')}`.toLowerCase();
    return only.every(([k, v]) => has(k, v)) && !f.not.some(([k, v]) => has(k, v)) && inTime(a.timestamp, f.time) && (!words.length || words.every((w) => text().includes(w)));
  });
}

/** Keeps the field filter and the exclusions free of contradictions: the newest choice wins. */
export const keepOnly = (f: AlertFilters, field: Field, value: string): AlertFilters => ({ ...f, only: { ...f.only, [field]: value }, not: f.not.filter(([k, v]) => k !== field || v !== value) });
export const exclude = (f: AlertFilters, field: Field, value: string): AlertFilters => ({
  ...f, only: f.only[field] === value ? { ...f.only, [field]: '' } : f.only, not: f.not.some(([k, v]) => k === field && v === value) ? f.not : [...f.not, [field, value]],
});

/** Selects a value, or clears the selection when it is already selected. */
export const toggleOnly = (f: AlertFilters, field: Field, value: string): AlertFilters => (f.only[field] === value ? without(f, field) : keepOnly(f, field, value));
/** The filters without the choice in one field. A chart of that field uses it, so its other values stay visible and can be selected next. */
export const without = (f: AlertFilters, field: Field): AlertFilters => ({ ...f, only: { ...f.only, [field]: '' } });

/** Filters in the address, so that a view can be shared and the back button restores it. Links with ?endpoint= are older and still work. */
export function toParams(f: AlertFilters): URLSearchParams {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(f.only)) if (v) p.set(k === 'host' ? 'endpoint' : k, v);
  for (const [k, v] of f.not) p.append('not', `${k}:${v}`);
  if (f.time) p.set('time', f.time);
  if (f.text) p.set('q', f.text);
  return p;
}
export function fromParams(p: URLSearchParams): AlertFilters {
  const only: AlertFilters['only'] = {}; const not: AlertFilters['not'] = [];
  for (const k of Object.keys(FIELDS) as Field[]) { const v = p.get(k) ?? (k === 'host' ? p.get('endpoint') : null); if (v) only[k] = v; }
  for (const x of p.getAll('not')) { const i = x.indexOf(':'); const k = x.slice(0, i); if (k in FIELDS) not.push([k as Field, x.slice(i + 1)]); }
  const time = p.get('time') ?? '';
  return { only, not, time: /^\d{4}-\d\d-\d\d(T\d\d)?$/.test(time) ? time : '', text: p.get('q') ?? '' };
}

export interface Count { value: string; count: number }
/** Most frequent values first. Alerts without the field are counted separately, never spread over the others. */
export function countBy(rows: AlertRow[], field: Field): { known: Count[]; absent: number } {
  const n = new Map<string, number>(); let absent = 0;
  for (const r of rows) { const v = r.values[field]; if (v === null) absent++; else n.set(v, (n.get(v) ?? 0) + 1); }
  return { known: [...n].map(([value, count]) => ({ value, count })).sort((a, b) => b.count - a.count || a.value.localeCompare(b.value)), absent };
}
