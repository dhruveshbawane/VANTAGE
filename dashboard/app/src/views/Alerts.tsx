import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { ArrowDown, ArrowUp, ChevronDown, Columns3, Compass, Copy, EllipsisVertical, ListFilter, ListX, Search, SlidersHorizontal, X } from 'lucide-react';
import { useApp } from '../context';
import { ABSENT, alertRows, countBy, exclude, FIELDS, filterAlerts, fromParams, isFiltered, keepOnly, NO_FILTERS, toggleOnly, toParams, without, type AlertFilters, type AlertRow, type Count, type Field } from '../dataset/alerts';
import { delay, SEVERITIES, severityRank, timeBuckets, totals } from '../dataset/selectors';
import type { Platform, Severity } from '../dataset/types';
import { fmtDay, fmtHour, fmtSeconds, fmtTime, href, PLATFORM_LABEL, remember, SEV_COLOR, shortRule, type Route } from '../lib';
import { AlertFields, AlertTimeline, cap, Origin, SourceEvents } from '../components/alert';
import { ColumnChart, Donut, Meter } from '../components/charts';
import { DataTable, type Column } from '../components/DataTable';
import { Pages } from '../components/Pages';
import { HelpTip, place, Popover, useCloseOnScroll } from '../components/Popover';
import { Missing, Mono, PageHead, Panel, Segmented, Select, SeverityTag } from '../components/ui';

const TOP: Field[] = ['host', 'user', 'source', 'destination'];
const BAR: Field[] = ['origin', 'severity', 'status', 'host'];
const MORE: Field[] = ['user', 'rule', 'source', 'destination', 'platform'];
const NAMES_PER_PAGE = 25;
const HOUR = 3_600_000;
/** 2026-12-24T12 */
const hourOf = (bucket: string) => new Date(Number(bucket)).toISOString().slice(0, 13);
const COLUMNS_KEY = 'vantage-alert-columns';
const DEFAULT_COLUMNS = ['time', 'rule', 'severity', 'status', 'host', 'user', 'source', 'destination', 'origin'];
const savedColumns = () => { try { const v = localStorage.getItem(COLUMNS_KEY)?.split(',').filter(Boolean); return v?.length ? v : DEFAULT_COLUMNS; } catch { return DEFAULT_COLUMNS; } };

/** The address bar follows the filters and the open alert, so a view can be shared and the back button restores it, without extra steps in the history. */
const showInAddress = (f: AlertFilters, alert: string | null) => {
  const p = toParams(f); if (alert) p.set('alert', alert);
  history.replaceState(null, '', `#/alerts${p.size ? `?${p}` : ''}`);
};

interface MenuTarget { field: Field; value: string; label: string }
/** One menu for every value on the page: filter for it, filter it out, or copy it. */
function useValueMenu(names: (f: Field, v: string) => string, apply: (change: (f: AlertFilters) => AlertFilters) => void) {
  const panel = useRef<HTMLDivElement>(null);
  const [target, setTarget] = useState<MenuTarget | null>(null);
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState('');
  useCloseOnScroll(panel, open);
  useEffect(() => { if (!copied) return; const t = setTimeout(() => setCopied(''), 2000); return () => clearTimeout(t); }, [copied]);
  const show = (e: React.MouseEvent<HTMLElement>, field: Field, value: string) => {
    e.stopPropagation();
    setTarget({ field, value, label: names(field, value) });
    place(panel.current!, e.currentTarget.getBoundingClientRect());
    panel.current!.showPopover();
    requestAnimationFrame(() => panel.current?.querySelector('button')?.focus());
  };
  const run = (fn: () => void) => { panel.current?.hidePopover(); fn(); };
  const copy = async (text: string) => {
    try { await navigator.clipboard.writeText(text); setCopied(`Copied ${text}`); } catch { setCopied('The browser did not allow copying'); }
  };
  const menu = (
    <>
      <div ref={panel} popover="auto" className="popover menu" role="group" aria-label="Value actions" onToggle={(e) => setOpen(e.newState === 'open')}>
        {target && <>
          <p className="menu-title">{FIELDS[target.field].label}<b>{target.label}</b></p>
          <button type="button" onClick={() => run(() => apply((f) => keepOnly(f, target.field, target.value)))}><ListFilter size={15} aria-hidden />Filter for</button>
          <button type="button" onClick={() => run(() => apply((f) => exclude(f, target.field, target.value)))}><ListX size={15} aria-hidden />Filter out</button>
          {target.value !== ABSENT && <button type="button" onClick={() => run(() => void copy(target.label))}><Copy size={15} aria-hidden />Copy</button>}
        </>}
      </div>
      <div className="toast" role="status">{copied && <span>{copied}</span>}</div>
    </>
  );
  return { show, menu };
}

function Flyout({ row, onClose }: { row: AlertRow; onClose: () => void }) {
  const { data } = useApp();
  const box = useRef<HTMLElement>(null);
  const { alert: a, rule } = row;
  const events = data.events.filter((e) => e.alertId === a.id);
  useEffect(() => { box.current?.focus(); box.current?.scrollTo(0, 0); }, [a.id]);
  useEffect(() => {
    // Escape closes an open menu first, then this panel.
    const on = (e: KeyboardEvent) => { if (e.key === 'Escape' && !document.querySelector(':popover-open')) onClose(); };
    window.addEventListener('keydown', on);
    return () => window.removeEventListener('keydown', on);
  }, [onClose]);
  return (
    <aside ref={box} className="flyout" tabIndex={-1} role="dialog" aria-label={`Alert ${a.id}`}>
      <header>
        <div><p><Mono>{a.id}</Mono><SeverityTag value={rule.severity} /></p><h2>{shortRule(rule.name)}</h2></div>
        <button type="button" className="icon-btn" aria-label="Close details" onClick={onClose}><X size={18} /></button>
      </header>
      <div className="flyout-body">
        <p>{rule.description}</p>
        <h3>Alert</h3><AlertFields a={a} rule={rule} />
        <h3>Timeline</h3><AlertTimeline a={a} rule={rule} />
        <h3>Origin</h3><Origin a={a} />
        <h3>Source event</h3><SourceEvents events={events} />
        <h3>Rule</h3>
        <p>{cap(rule.condition)}.</p>
        <p className="tech">{rule.techniques.map((t) => <span key={t.id + t.tactic}><Mono>{t.id}</Mono> <span className="muted">{t.name}, {t.tactic}</span><br /></span>)}</p>
      </div>
      <footer>
        <a className="btn primary" href={href('investigations', { alert: a.id })}><Compass size={15} aria-hidden />Investigate</a>
        <a className="btn" href={href('detections', { rule: rule.id })}>Open rule</a>
        {events[0] && <a className="btn" href={href('telemetry', { event: events[0].id })}>Telemetry</a>}
        {a.evidenceId && <a className="btn" href={href('evidence/register', { item: a.evidenceId })}>Open {a.evidenceId}</a>}
      </footer>
    </aside>
  );
}

/** How often each rule alerted, 25 names on a page. A name filters the page for its alerts. */
function NameList({ counts, picked, onPick, name, actions }: { counts: Count[]; picked?: string; onPick: (rule: string) => void; name: (rule: string) => string; actions: (rule: string) => ReactNode }) {
  const [sort, setSort] = useState<{ by: 'name' | 'count'; desc: boolean }>({ by: 'count', desc: true });
  const [page, setPage] = useState(0);
  const list = useRef<HTMLDivElement>(null);
  const sorted = [...counts].sort((a, b) => (sort.desc ? -1 : 1) * (sort.by === 'name' ? name(a.value).localeCompare(name(b.value)) : a.count - b.count) || name(a.value).localeCompare(name(b.value)));
  const pages = Math.max(1, Math.ceil(sorted.length / NAMES_PER_PAGE)); const at = Math.min(page, pages - 1);
  const go = (n: number) => { setPage(n); list.current?.scrollTo(0, 0); };
  const head = (by: 'name' | 'count', text: string) => {
    const on = sort.by === by; const Icon = sort.desc ? ArrowDown : ArrowUp;
    return <th className={by === 'count' ? 'right' : undefined} aria-sort={on ? (sort.desc ? 'descending' : 'ascending') : undefined}><button type="button" className={on ? 'sort active' : 'sort'} onClick={() => { setSort({ by, desc: on ? !sort.desc : by === 'count' }); go(0); }}>{text}{on && <Icon size={13} aria-hidden />}</button></th>;
  };
  return (
    <>
      <div ref={list} className="scroll-list" tabIndex={0} role="region" aria-label="Alerts by name">
        <table>
          <thead><tr>{head('name', 'Rule name')}{head('count', 'Count')}<th><span className="sr">Actions</span></th></tr></thead>
          <tbody>{sorted.slice(at * NAMES_PER_PAGE, (at + 1) * NAMES_PER_PAGE).map((c) => (
            <tr key={c.value} className={picked ? (picked === c.value ? 'picked' : 'dim') : undefined}>
              <th scope="row"><button type="button" className="pick-name" aria-pressed={picked === c.value} onClick={() => onPick(c.value)}>{name(c.value)}</button></th>
              <td className="right mono">{c.count}</td><td className="act">{actions(c.value)}</td>
            </tr>
          ))}</tbody>
        </table>
      </div>
      {pages > 1 && <div className="list-foot"><span>{at * NAMES_PER_PAGE + 1}-{Math.min(sorted.length, (at + 1) * NAMES_PER_PAGE)} of {sorted.length}</span><Pages label="Alerts by name" pages={pages} at={at} go={go} /></div>}
    </>
  );
}

export function Alerts({ route }: { route: Route }) {
  const { data, scope, setScope } = useApp();
  const [f, setF] = useState<AlertFilters>(() => fromParams(route.params));
  const [more, setMore] = useState(false);
  const [summary, setSummary] = useState<'summary' | 'trend'>('summary');
  const [folded, setFolded] = useState(false);
  const [top, setTop] = useState<Field>('host');
  const [open, setOpen] = useState<string | null>(route.params.get('alert'));
  const [shown, setShown] = useState<string[]>(savedColumns);

  // A link or the back button brings its own filters. Changes made on the page go to the address.
  const seen = useRef(route);
  useEffect(() => { if (seen.current !== route) { seen.current = route; setF(fromParams(route.params)); setOpen(route.params.get('alert')); } }, [route]);
  useEffect(() => showInAddress(f, open), [f, open]);

  const all = useMemo(() => alertRows(data, scope), [data, scope]);
  const rows = useMemo(() => filterAlerts(all, f), [all, f]);
  const ruleName = useMemo(() => new Map(data.rules.map((r) => [r.id, shortRule(r.name)])), [data]);
  const name = (field: Field, v: string): string => (v === ABSENT ? '—' : field === 'rule' ? ruleName.get(v) ?? v : field === 'platform' ? PLATFORM_LABEL[v as Platform] ?? v : field === 'origin' ? (v === 'test' ? 'Attributed to a test' : 'Not attributed to a test') : field === 'severity' || field === 'status' ? cap(v) : v);
  const { show, menu } = useValueMenu(name, setF);
  const close = () => { document.querySelector<HTMLElement>('.alert-table tr.open .cell-title')?.focus({ preventScroll: true }); setOpen(null); };
  const openRow = (r: AlertRow) => setOpen(r.alert.id);
  const pick = (field: Field, v: string) => setF((x) => toggleOnly(x, field, v));

  const current = open ? all.find((r) => r.alert.id === open) : undefined;
  const outside = open && !current && data.alerts.some((a) => a.id === open);
  // Every chart counts the alerts that match all filters except its own. So it always agrees with the table and its other values can still be picked.
  const base = useMemo(() => ({ severity: filterAlerts(all, without(f, 'severity')), rule: filterAlerts(all, without(f, 'rule')), top: filterAlerts(all, without(f, top)), time: filterAlerts(all, { ...f, time: '' }) }), [all, f, top]);
  const severity = countBy(base.severity, 'severity').known; const names = countBy(base.rule, 'rule').known; const topBy = countBy(base.top, top).known; // Alerts without the field are not ranked. They still count in the percentages.
  const pct = (n: number, of: number) => `${of ? ((n / of) * 100).toFixed(1) : 0}%`;
  const severities = [...SEVERITIES].reverse().filter((s) => data.rules.some((r) => r.severity === s)).map((s) => ({ key: s, label: cap(s), value: severity.find((c) => c.value === s)?.count ?? 0, color: SEV_COLOR[s] }));
  const look = (field: Field, v: string) => (f.only[field] ? (f.only[field] === v ? 'picked' : 'dim') : undefined);
  const hidden = MORE.filter((x) => f.only[x]).length; const any = BAR.filter((x) => f.only[x]).length + hidden + (f.time ? 1 : 0);
  const select = (x: Field) => <Select key={x} label={FIELDS[x].label} value={f.only[x] ?? ''} active={!!f.only[x]} onChange={(v) => setF(v ? keepOnly(f, x, v) : without(f, x))} options={facet(x)} />;
  const facet = (field: Field): [string, string][] => {
    const { known, absent } = countBy(all, field);
    const list = field === 'severity' ? [...known].sort((a, b) => severityRank(b.value as Severity) - severityRank(a.value as Severity)) : field === 'rule' || field === 'host' ? [...known].sort((a, b) => name(field, a.value).localeCompare(name(field, b.value))) : known;
    const chosen = f.only[field];
    return [['', 'Any'], ...list.map((c): [string, string] => [c.value, `${name(field, c.value)} (${c.count})`]), ...(absent ? [[ABSENT, `— no value (${absent})`] as [string, string]] : []),
      ...(chosen && chosen !== ABSENT && !known.some((c) => c.value === chosen) ? [[chosen, `${name(field, chosen)} (0)`] as [string, string]] : [])];
  };
  const times = useMemo<[string, string][]>(() => {
    const n = (t: string) => all.filter((r) => r.alert.timestamp.startsWith(t)).length;
    const days = [...new Set(all.map((r) => r.alert.timestamp.slice(0, 10)))].sort(); const hours = [...new Set(all.map((r) => r.alert.timestamp.slice(0, 13)))].sort();
    const label = (h: string) => { const t = Date.parse(`${h}:00:00Z`); return `${fmtDay(t)}, ${fmtHour(t)} to ${fmtHour(t + HOUR)}`; };
    return [['', 'Any'], ...days.map((d): [string, string] => [d, `${fmtDay(Date.parse(d))}, all day (${n(d)})`]), ...hours.map((h): [string, string] => [h, `${label(h)} (${n(h)})`])];
  }, [all]);

  const value = (r: AlertRow, field: Field, children?: ReactNode) => {
    const v = r.values[field];
    return v === null ? <Missing />
      : <button type="button" className="cell-val" aria-label={`${FIELDS[field].label}: ${name(field, v)}, actions`} onClick={(e) => show(e, field, v)}>{children ?? <Mono>{name(field, v)}</Mono>}</button>;
  };
  const fieldColumn = (field: Field, cell?: (r: AlertRow) => ReactNode): Column<AlertRow> => ({ key: field, header: FIELDS[field].label, sort: (r) => (r.values[field] === null ? null : name(field, r.values[field]!)), cell: (r) => value(r, field, cell?.(r)) });
  /** Test and full run ID behind the short label. One run can list an alert that only another run attributes to a test. */
  const originNote = ({ alert: a, values }: AlertRow) => (!a.traced ? 'Not matched to a recorded test run' : `${values.origin === 'test' ? '' : 'Not attributed in this run. '}${a.scenario}: ${data.scenarios[a.scenario!]}. Test run ${a.tracedIn.join(', ')}`);
  const columns: Column<AlertRow>[] = [
    { key: 'time', header: 'Time (UTC)', sort: (r) => r.alert.timestamp, cell: (r) => <Mono>{fmtTime(r.alert.timestamp, false)}</Mono> },
    { key: 'id', header: 'ID', sort: (r) => r.alert.id, cell: (r) => <Mono>{r.alert.id}</Mono> },
    { key: 'rule', header: 'Alert name', main: true, sort: (r) => ruleName.get(r.rule.id)!, cell: (r) => <button type="button" className="link cell-title" onClick={() => openRow(r)}>{ruleName.get(r.rule.id)}</button> },
    { ...fieldColumn('severity', (r) => <SeverityTag value={r.rule.severity} />), sort: (r) => severityRank(r.rule.severity) },
    { ...fieldColumn('status', (r) => cap(r.alert.status ?? '-')), help: 'The test reports do not record the status. It is known only for alerts with a published picture, as it was when the picture was taken.' },
    fieldColumn('host'),
    { ...fieldColumn('user'), help: 'Known only from published source events. The test reports do not list accounts.' },
    fieldColumn('source'), fieldColumn('destination'),
    { ...fieldColumn('origin', (r) => r.values.origin === 'test' ? <span title={originNote(r)}>Test · <Mono>{r.alert.scenario}</Mono></span> : <span className="muted" title={originNote(r)}>Not attributed to a test</span>), sort: (r) => (r.values.origin === 'test' ? r.alert.scenario : null) },
    { key: 'risk', header: 'Risk score', align: 'right', sort: (r) => r.rule.riskScore, cell: (r) => <Mono>{r.rule.riskScore}</Mono> },
    { key: 'delay', header: 'Time to alert', align: 'right', sort: (r) => delay(r.alert), cell: (r) => <Mono>{fmtSeconds(delay(r.alert))}</Mono> },
  ];
  const setColumns = (next: string[]) => { setShown(next); remember(COLUMNS_KEY, next.join(',')); };
  const actions = (field: Field, v: string) => <button type="button" className="icon-btn small" aria-label={`Actions for ${name(field, v)}`} onClick={(e) => show(e, field, v)}><EllipsisVertical size={16} aria-hidden /></button>;
  const stored = totals(data, scope).alerts;

  return (
    <>
      <PageHead title="Alerts">{scope === 'all'
        ? <>{all.length} of {stored} stored alerts are listed one by one in the published test reports. The other {stored - all.length} are known only as totals per rule, shown in the <a href={href('overview')}>Overview</a>.</>
        : <>All {all.length} alerts in the report of test run <Mono>{scope}</Mono>.</>}</PageHead>
      {outside && <p className="banner warn">Alert {open} is not part of the selected test run. <button type="button" className="link" onClick={() => setScope('all')}>Show all alerts</button></p>}

      <div className={more ? 'alert-filters open' : 'alert-filters'}>
        <div className="filter-row first">
          <label className="search-box"><Search size={16} aria-hidden /><input type="search" value={f.text} onChange={(e) => setF({ ...f, text: e.target.value })} placeholder="Search alerts" title="Name, address, account, test, technique or ID" aria-label="Search alerts" /></label>
          <Select label="Time" value={f.time} active={!!f.time} onChange={(time) => setF({ ...f, time })} options={times} />
          <button type="button" className="btn" aria-expanded={more} aria-controls="more-filters" onClick={() => setMore(!more)}><SlidersHorizontal size={15} aria-hidden /><span className="wide-only">{more ? 'Fewer filters' : 'More filters'}{hidden > 0 && <b className="count">{hidden}</b>}</span><span className="narrow-only">Filters{any > 0 && <b className="count">{any}</b>}</span></button>
        </div>
        <div className="filter-row">{BAR.map(select)}</div>
        <div className="filter-row more" id="more-filters">{MORE.map(select)}</div>
      </div>
      <div className="chips">
        <span aria-live="polite"><b>{rows.length}</b> of {all.length} alerts</span>
        {!isFiltered(f) && <span className="hint">Select any value to filter this page.</span>}
        {f.time && <button type="button" className="chip" aria-label="Remove the time filter" onClick={() => setF({ ...f, time: '' })}>{(times.find(([v]) => v === f.time)?.[1] ?? f.time).replace(/ \(\d+\)$/, '')}<X size={14} aria-hidden /></button>}
        {(Object.keys(FIELDS) as Field[]).filter((k) => f.only[k]).map((k) => <button key={k} type="button" className="chip" aria-label={`Remove filter: ${FIELDS[k].label}`} onClick={() => setF(without(f, k))}><span><span className="muted">{FIELDS[k].label}</span> {name(k, f.only[k]!)}</span><X size={14} aria-hidden /></button>)}
        {f.not.map(([k, v]) => <button key={k + v} type="button" className="chip" aria-label={`Remove filter: not ${name(k, v)}`} onClick={() => setF({ ...f, not: f.not.filter((x) => x[0] !== k || x[1] !== v) })}><b>NOT</b><span><span className="muted">{FIELDS[k].label}</span> {name(k, v)}</span><X size={14} aria-hidden /></button>)}
        {isFiltered(f) && <button type="button" className="link" onClick={() => setF(NO_FILTERS)}>Clear filters</button>}
      </div>

      <section className="summary" aria-label="Summary">
        <header>
          <button type="button" className="icon-btn" aria-expanded={!folded} aria-label={folded ? 'Show summary' : 'Hide summary'} onClick={() => setFolded(!folded)}><ChevronDown size={18} className={folded ? 'turned' : ''} /></button>
          <Segmented label="Summary view" value={summary} onChange={(v) => { setSummary(v); setFolded(false); }} options={[['summary', 'Summary'], ['trend', 'Trend']]} />
        </header>
        {folded ? null : summary === 'trend' ? (
          <Panel title="Alerts by hour" sub="Select a column for its hour, or a severity in the legend. Select it again to clear it.">
            {base.time.length ? <ColumnChart
              label="Alerts by hour and severity" height={200} series={[...severities].reverse()}
              picked={f.only.severity} onPick={(s) => pick('severity', s)} selected={f.time ? (id) => hourOf(id).startsWith(f.time) : undefined}
              onSelect={(id) => setF({ ...f, time: f.time === hourOf(id) ? '' : hourOf(id) })}
              buckets={timeBuckets(base.time, (r) => r.alert.timestamp, (r) => r.rule.severity, 60).map((b) => ({ id: String(b.start), axis: fmtHour(b.start), title: `${fmtDay(b.start)}, ${fmtHour(b.start)}-${fmtHour(b.start + HOUR)}`, values: b.values }))}
              note="The columns follow the test schedule, not a trend in attacks. UTC."
            /> : <div className="empty">No alert matches these filters.</div>}
          </Panel>
        ) : (
          <div className="summary-grid">
            <Panel title="Severity levels">
              <div className="severity-box">
                <table>
                  <thead><tr><th>Level</th><th className="right">Count</th><th className="right share">Share</th><th><span className="sr">Actions</span></th></tr></thead>
                  <tbody>
                    {severities.map((s) => (
                      <tr key={s.key} className={look('severity', s.key)}>
                        <th scope="row"><button type="button" className="pick-name" aria-pressed={f.only.severity === s.key} onClick={() => pick('severity', s.key)}><SeverityTag value={s.key} /></button></th>
                        <td className="right mono">{s.value}</td><td className="right mono muted share">{pct(s.value, base.severity.length)}</td><td className="act">{actions('severity', s.key)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <Donut label={`${rows.length} selected alerts by severity`} center={rows.length} parts={severities} picked={f.only.severity} onPick={(s) => pick('severity', s)} />
              </div>
            </Panel>
            <Panel title="Alerts by name" sub={`${names.length} ${names.length === 1 ? 'rule' : 'rules'}`} flush>
              {names.length ? <NameList counts={names} picked={f.only.rule} onPick={(r) => pick('rule', r)} name={(r) => name('rule', r)} actions={(r) => actions('rule', r)} /> : <div className="empty">No alert matches these filters.</div>}
            </Panel>
            <Panel title="Top alerts by" actions={<Select label="Field" value={top} onChange={(v) => setTop(v as Field)} options={TOP.map((t): [string, string] => [t, FIELDS[t].ecs!])} />} flush>
              <div className="scroll-list" tabIndex={0} role="region" aria-label={`Top alerts by ${FIELDS[top].label}`}>
                <table className="top-list"><tbody>
                  {topBy.map((c) => (
                    <tr key={c.value} className={look(top, c.value)}>
                      <th scope="row"><button type="button" className="pick-name" aria-pressed={f.only[top] === c.value} onClick={() => pick(top, c.value)}>
                        <span className="top-line"><Mono>{c.value}</Mono><Mono>{c.count} <span className="muted">{pct(c.count, base.top.length)}</span></Mono></span>
                        <Meter value={c.count} max={base.top.length} />
                      </button></th>
                      <td className="act">{actions(top, c.value)}</td>
                    </tr>
                  ))}
                </tbody></table>
                {!topBy.length && <div className="empty">No matching alert has a recorded value.</div>}
              </div>
            </Panel>
          </div>
        )}
      </section>

      <Panel flush className="alert-table">
        <div className="table-bar">
          <h2>{rows.length} {rows.length === 1 ? 'alert' : 'alerts'}</h2>
          <HelpTip about="actions">Click a row for its details. Click a host, address or other value to filter for it, filter it out or copy it.</HelpTip>
          <Popover label="Choose columns" className="btn" panelClass="menu" button={<><Columns3 size={15} aria-hidden />Columns <Mono>{columns.filter((c) => shown.includes(c.key)).length}</Mono></>}>
            <p className="menu-title">Columns</p>
            {columns.map((c) => <label key={c.key}><input type="checkbox" checked={shown.includes(c.key)} disabled={c.key === 'rule'} onChange={(e) => setColumns(e.target.checked ? [...shown, c.key] : shown.filter((x) => x !== c.key))} />{c.header}</label>)}
            <button type="button" onClick={() => setColumns(DEFAULT_COLUMNS)}>Restore default</button>
          </Popover>
        </div>
        <DataTable
          resetKey={`${scope}|${JSON.stringify(f)}`} label="Alerts" rows={rows} rowKey={(r) => r.alert.id} initialSort={{ key: 'time', desc: true }} pageSize={25} pageSizes={[25, 50, 100]}
          onRow={openRow} activeKey={open} empty={<>No alert matches these filters. <button type="button" className="link" onClick={() => setF(NO_FILTERS)}>Clear filters</button></>}
          columns={columns.filter((c) => c.key === 'rule' || shown.includes(c.key))}
        />
      </Panel>
      {menu}
      {current && <Flyout row={current} onClose={close} />}
    </>
  );
}
