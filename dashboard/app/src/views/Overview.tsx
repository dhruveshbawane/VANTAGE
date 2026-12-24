import { useMemo, useState } from 'react';
import { X } from 'lucide-react';
import { useApp } from '../context';
import { toParams, type AlertFilters } from '../dataset/alerts';
import { alertsIn, endpointActivity, isTraced, latencies, median, resultCounts, ruleSummaries, SEVERITIES, timeBuckets, totals } from '../dataset/selectors';
import type { Dataset, Platform, Rule, Severity } from '../dataset/types';
import { fmtDay, fmtHour, fmtSeconds, fmtTime, href, PLATFORM_LABEL, RESULT_LABEL, runLabel, SEV_COLOR, shortRule } from '../lib';
import { ColumnChart, Meter, PartsBar } from '../components/charts';
import { DataTable } from '../components/DataTable';
import { TextTable } from '../components/TextTable';
import { Missing, Mono, None, PageHead, Panel, Segmented, SeverityTag, StatusTag } from '../components/ui';

const cap = (s: string) => s[0].toUpperCase() + s.slice(1);
const TOP = 8;

/** The dataset with only the rules that match, and their alerts. Every figure on the page is counted from it. */
const withRules = (d: Dataset, keep: (r: Rule) => boolean): Dataset => {
  const rules = d.rules.filter(keep); const ids = new Set(rules.map((r) => r.id));
  return { ...d, rules, alerts: d.alerts.filter((a) => ids.has(a.ruleId)) };
};
const PLATFORMS: [Platform, string, string][] = [['windows', 'Windows', 'var(--os-windows)'], ['linux', 'Linux', 'var(--os-linux)'], ['network', 'Network IDS', 'var(--c-neutral)']];

export function Overview(_: { route: unknown }) {
  const { data: full, scope } = useApp();
  const [sev, setSev] = useState<Severity | ''>('');
  const [platform, setPlatform] = useState<Platform | ''>('');
  const data = useMemo(() => withRules(full, (r) => (!sev || r.severity === sev) && (!platform || r.platform === platform)), [full, sev, platform]);
  // Each bar ignores its own choice, so its other parts stay visible and can be selected next.
  const bySev = useMemo(() => totals(withRules(full, (r) => !platform || r.platform === platform), scope).severity, [full, scope, platform]);
  const byPlatform = useMemo(() => totals(withRules(full, (r) => !sev || r.severity === sev), scope).platform, [full, scope, sev]);
  const alertsUrl = (more: Partial<AlertFilters['only']> = {}, time = '') => { const p = toParams({ only: { severity: sev, platform, ...more }, not: [], time, text: '' }); return `#/alerts${p.size ? `?${p}` : ''}`; };
  const [step, setStep] = useState<'60' | '15'>('60');
  const run = data.runs.find((r) => r.id === scope);
  const rules = ruleSummaries(data, scope);
  const t = totals(data, scope);
  const results = resultCounts(data.rules);
  const usedSev = SEVERITIES.filter((s) => full.rules.some((r) => r.severity === s));
  const endpoints = endpointActivity(data, scope);
  const rows = alertsIn(data, scope);
  const lat = latencies(data, scope);
  const mid = median(lat);
  const alerted = rules.filter((r) => r.total > 0).sort((a, b) => b.total - a.total);
  const maxEp = Math.max(...endpoints.map((e) => e.alerts));
  const withHost = rows.filter((a) => a.endpointId).length;
  const ruleOf = new Map(data.rules.map((r) => [r.id, r]));
  const minutes = Number(step);
  const period = run ? `Test run ${runLabel(run)}` : `${fmtDay(Date.parse(data.meta.alertsSince))} to ${fmtDay(Date.parse(data.meta.alertsUntil))}, ${fmtHour(Date.parse(data.meta.alertsUntil))} UTC`;
  const spread = Array.from({ length: 6 }, (_x, i) => ({ label: i < 5 ? `${i} to ${i + 1} min` : 'Over 5 min', n: lat.filter((s) => (i < 5 ? Math.floor(s / 60) === i : s >= 300)).length })).filter((x, i) => i < 5 || x.n);
  const maxSpread = Math.max(...spread.map((x) => x.n));

  const kpis: [string, string, string][] = [
    ['Alerts', String(t.alerts), period],
    ['High severity', String(t.severity.high), t.severity.high ? `From ${alerted.filter((r) => r.rule.severity === 'high').length} rules` : 'None in this selection'],
    ['Rules that alerted', `${t.alerting} of ${data.rules.length}`, 'Alerting alone is not proof'],
    ['Rules validated', `${results.PASS} of ${data.rules.length}`, `${results.PARTIAL} partial, ${results['NOT APPLICABLE']} not applicable`],
    ['Median time to alert', mid === null ? '—' : fmtSeconds(mid), mid === null ? 'No traced alerts' : `From ${lat.length} traced alerts`],
  ];

  return (
    <>
      <PageHead title="Overview">Alerts raised by the {full.rules.length} VANTAGE detection rules during controlled tests and routine lab activity.</PageHead>
      <div className="chips">
        {!sev && !platform && <span className="hint">Select a severity or platform to filter this page, or a column to open its alerts.</span>}
        {sev && <button type="button" className="chip" aria-label="Remove the severity filter" onClick={() => setSev('')}><span><span className="muted">Severity</span> {cap(sev)}</span><X size={14} aria-hidden /></button>}
        {platform && <button type="button" className="chip" aria-label="Remove the platform filter" onClick={() => setPlatform('')}><span><span className="muted">Rule platform</span> {PLATFORMS.find(([p]) => p === platform)![1]}</span><X size={14} aria-hidden /></button>}
        {(sev || platform) && <button type="button" className="link" onClick={() => { setSev(''); setPlatform(''); }}>Clear filters</button>}
      </div>
      <dl className="kpis">{kpis.map(([k, v, s]) => <div key={k}><dt>{k}</dt><dd>{v}</dd><span>{s}</span></div>)}</dl>

      <div className="grid g-2-1">
        <Panel title="Alerts over time" sub={run ? `${rows.length} alerts in the report of this test run` : `${rows.length} of ${t.alerts} alerts, those listed with a time in a published test report`}>
          {rows.length ? <ColumnChart
            picked={sev} onPick={(s) => setSev(s === sev ? '' : s as Severity)} onSelect={(id) => { window.location.hash = alertsUrl({}, new Date(Number(id)).toISOString().slice(0, 13)); }}
            label="Alerts over time by severity"
            series={usedSev.map((s) => ({ key: s, label: cap(s), color: SEV_COLOR[s] }))}
            buckets={timeBuckets(rows, (a) => a.timestamp, (a) => ruleOf.get(a.ruleId)!.severity, minutes).map((b) => ({
              id: String(b.start), axis: new Date(b.start).getUTCMinutes() ? '' : fmtHour(b.start), title: `${fmtDay(b.start)}, ${fmtHour(b.start)}-${fmtHour(b.start + minutes * 60_000)}`, values: b.values,
            }))}
            controls={<Segmented label="Interval" value={step} onChange={setStep} options={[['60', 'Hourly'], ['15', '15 min']]} />}
            note={`${run ? '' : 'An alert that appears in two reports is counted once. '}The columns follow the test schedule, not a trend in attacks. UTC.`}
          /> : <div className="empty">No listed alert matches this selection.</div>}
        </Panel>
        <Panel title="Severity" sub={`${t.alerts} alerts`}>
          <PartsBar label="Alerts by severity" picked={sev} onPick={(s) => setSev(s === sev ? '' : s as Severity)} parts={[...usedSev].reverse().map((s) => ({ key: s, label: cap(s), value: bySev[s], color: SEV_COLOR[s] }))} />
          <h3>Platform of the rule</h3>
          <PartsBar label="Alerts by platform" picked={platform} onPick={(p) => setPlatform(p === platform ? '' : p as Platform)} parts={PLATFORMS.map(([key, label, color]) => ({ key, label, color, value: byPlatform[key] }))} />
        </Panel>
      </div>

      <div className="grid g-1-1">
        <Panel title="Alerts by rule" sub={alerted.length > TOP ? `The ${TOP} rules with the most alerts` : undefined} actions={<a className="btn" href={href('detections')}>View all rules</a>} flush>
          <table className="bars">
            <tbody>
              {alerted.slice(0, TOP).map(({ rule, total }) => (
                <tr key={rule.id}>
                  <th scope="row"><a href={href('detections', { rule: rule.id })}>{shortRule(rule.name)}</a></th>
                  <td className="bar-cell"><a href={alertsUrl({ rule: rule.id })} aria-label={`Listed alerts of ${shortRule(rule.name)}`} title="Open the listed alerts"><Meter value={total} max={alerted[0].total} color={SEV_COLOR[rule.severity]} /></a></td>
                  <td className="right mono">{total}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
        <div className="stack">
          <Panel title="Where the alerts come from" sub="A documented test, or other activity in the lab">
            <PartsBar label="Alerts by attribution" parts={[
              { key: 't', label: 'Traced to a documented test', value: t.traced, color: 'var(--c-accent-fill)' },
              { key: 'u', label: 'Checked, not caused by a documented test', value: t.untraced, color: 'var(--sev-medium)' },
              ...(run ? [] : [{ key: 'x', label: 'Not covered by a published test report', value: t.unchecked, color: 'var(--c-neutral)' }]),
            ]} />
            <p className="note">Listed one by one: <a href={alertsUrl({ origin: 'test' })}>alerts from tests</a> and <a href={alertsUrl({ origin: 'other' })}>alerts not from a test</a>.</p>
            <p className="note">Alerts without a test are side effects of the vulnerability scan, normal lab traffic, administration, software installation or false positives. They never count towards validation.</p>
          </Panel>
          <Panel title="Endpoint activity" sub={`${withHost} of ${rows.length} listed alerts name a host`} flush>
            {endpoints.length ? (
              <TextTable plain label="Endpoint activity" limit={500} head={['Endpoint', 'Platform', 'Rules', 'Alerts', 'Latest (UTC)']} rows={endpoints.map(({ endpoint: e, alerts, rules: n, lastAlert }) => ({ key: e.id, cells: [
                <a className="mono" href={alertsUrl({ host: e.id })}>{e.id}</a>, PLATFORM_LABEL[e.platform], <Mono>{n}</Mono>,
                <span className="inline-meter"><Mono>{alerts}</Mono><Meter value={alerts} max={maxEp} color={`var(--os-${e.platform})`} /></span>, <Mono>{fmtTime(lastAlert, false)}</Mono>,
              ] }))} />
            ) : <div className="empty">No alert in this selection names a host.</div>}
            <p className="note pad">Network IDS and most threshold alerts name addresses instead of a host.</p>
          </Panel>
        </div>
      </div>

      <div className="grid g-2-1">
        <Panel title="Recent detections" actions={<a className="btn" href={alertsUrl()}>View {sev || platform ? 'these' : 'all'} alerts</a>} flush>
          <DataTable label="Recent detections" rows={rows.slice(0, 8)} rowKey={(a) => a.id} pageSize={8} columns={[
            { key: 't', header: 'Time (UTC)', cell: (a) => <a className="mono" href={href('investigations', { alert: a.id })}>{fmtTime(a.timestamp, false)}</a> },
            { key: 'r', header: 'Rule', main: true, cell: (a) => <span className="cell-title">{shortRule(ruleOf.get(a.ruleId)!.name)}</span> },
            { key: 's', header: 'Severity', cell: (a) => <SeverityTag value={ruleOf.get(a.ruleId)!.severity} /> },
            { key: 'e', header: 'Endpoint', cell: (a) => a.endpointId ? <Mono>{a.endpointId}</Mono> : <Missing /> },
            { key: 'x', header: 'Test', cell: (a) => isTraced(a, scope) ? <Mono>{a.scenario}</Mono> : <None>None</None> },
          ]} />
        </Panel>
        <Panel title="Time to alert" sub="First source event to alert, traced alerts only" flush>
          {lat.length ? (
            <>
              <table className="bars">
                <tbody>
                  {spread.map((x) => (
                    <tr key={x.label}><th scope="row">{x.label}</th><td className="bar-cell"><Meter value={x.n} max={maxSpread} /></td><td className="right mono">{x.n}</td></tr>
                  ))}
                </tbody>
              </table>
              <p className="note pad">Rules run every five minutes, so most of this time is waiting for the next run. Shortest {fmtSeconds(Math.min(...lat))}, longest {fmtSeconds(Math.max(...lat))}.</p>
            </>
          ) : <div className="empty">This selection has no traced alerts, so the time cannot be measured.</div>}
        </Panel>
      </div>

      <Panel title="Validation status" sub={`${sev || platform ? `${data.rules.length} of ${full.rules.length}` : `All ${data.rules.length}`} rules, each with its newest test of the current version`} actions={<a className="btn" href={href('evidence/validation')}>Open validation matrix</a>} flush>
        <div className="panel-body">
          <PartsBar label="Rules by validation result" parts={[
            { key: 'p', label: RESULT_LABEL.PASS, value: results.PASS, color: 'var(--sev-low)' },
            { key: 'i', label: RESULT_LABEL.PARTIAL, value: results.PARTIAL, color: 'var(--sev-medium)' },
            { key: 'n', label: RESULT_LABEL['NOT APPLICABLE'], value: results['NOT APPLICABLE'], color: 'var(--c-neutral)' },
          ]} />
        </div>
        <ul className="status-grid lined">
          {data.rules.map((rule) => <li key={rule.id}><a href={href('detections', { rule: rule.id })}>{shortRule(rule.name)}</a><StatusTag value={rule.result} /></li>)}
        </ul>
      </Panel>
    </>
  );
}
