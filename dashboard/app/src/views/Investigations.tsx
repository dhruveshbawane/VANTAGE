import { useEffect, useRef, useState } from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import { useApp } from '../context';
import { alertRows, filterAlerts, NO_FILTERS, type AlertRow } from '../dataset/alerts';
import { isTraced } from '../dataset/selectors';
import type { Alert } from '../dataset/types';
import { fmtTime, href, shortRule, type Route } from '../lib';
import { AlertFields, AlertTimeline, cap, Origin, SourceEvents } from '../components/alert';
import { Doc, Rich } from '../components/Doc';
import { Code, Fields, List, Mono, PageHead, Panel, SeverityTag, StatusTag, Tabs } from '../components/ui';

const TABS: [string, string, string][] = [['alerts', 'Alert workspace', href('investigations')], ['cases', 'Case records', href('investigations/cases')]];
const RELATED_WINDOW = 5 * 60_000;

function Related({ of, empty }: { of: Alert[]; empty: string }) {
  const { data } = useApp();
  if (!of.length) return <p className="muted">{empty}</p>;
  return (
    <ul className="related">
      {of.slice(0, 8).map((x) => <li key={x.id}><a className="mono" href={href('investigations', { alert: x.id })}>{x.id}</a><Mono>{fmtTime(x.timestamp, false).slice(11)}</Mono><span>{shortRule(data.rules.find((r) => r.id === x.ruleId)!.name)}</span></li>)}
      {of.length > 8 && <li className="muted">and {of.length - 8} more</li>}
    </ul>
  );
}

function Workspace({ row, before, after }: { row: AlertRow; before?: AlertRow; after?: AlertRow }) {
  const { data, scope } = useApp();
  const { alert: a, rule } = row;
  const events = data.events.filter((e) => e.alertId === a.id);
  const near = data.alerts
    .filter((x) => x.id !== a.id && Math.abs(Date.parse(x.timestamp) - Date.parse(a.timestamp)) <= RELATED_WINDOW)
    .sort((x, y) => x.timestamp.localeCompare(y.timestamp));
  const shares = near.filter((x) => (a.endpointId && x.endpointId === a.endpointId) || (a.sourceIp && a.sourceIp !== 'withheld' && x.sourceIp === a.sourceIp));
  const item = data.evidence.find((e) => e.id === a.evidenceId);
  const cases = data.investigations.filter((i) => i.runId !== null && a.runs.includes(i.runId) && i.ruleIds.includes(rule.id));
  const step = (to: AlertRow | undefined, label: string, icon: React.ReactNode) => to
    ? <a className="icon-btn" href={href('investigations', { alert: to.alert.id })} aria-label={label} title={label}>{icon}</a>
    : <button type="button" className="icon-btn" disabled aria-label={label}>{icon}</button>;
  return (
    <article className="workspace">
      <header className="panel work-head">
        <div>
          <p><Mono>{a.id}</Mono><SeverityTag value={rule.severity} />{isTraced(a, scope) ? <span className="muted">Test {a.scenario}</span> : <span className="muted">Not from a test</span>}</p>
          <h2>{shortRule(rule.name)}</h2>
          <p className="muted">{rule.description}</p>
        </div>
        <div className="work-nav">{step(before, 'Newer alert', <ChevronLeft size={17} />)}{step(after, 'Older alert', <ChevronRight size={17} />)}</div>
      </header>
      <div className="work-cols">
        <div>
          <Panel title="Alert fields"><AlertFields a={a} rule={rule} /></Panel>
          <Panel title="Source event" sub={events[0]?.basis === 'captured' ? 'Transcribed from the published picture' : undefined} actions={events[0] && <a className="btn" href={href('telemetry', { event: events[0].id })}>Open in Telemetry</a>}><SourceEvents events={events} /></Panel>
          <Panel title="Detection rule" actions={<a className="btn" href={href('detections', { rule: rule.id })}>Open rule</a>}>
            <Fields items={[['Condition', cap(rule.condition)], ['Telemetry', rule.source], ['ATT&CK', rule.techniques.map((t) => <div key={t.id + t.tactic}><Mono>{t.id}</Mono> {t.name}, {t.tactic}</div>)], ['Validation', <StatusTag key="v" value={rule.result} />]]} />
            <h3>Query</h3><Code>{rule.query}</Code>
            <h3>Known false positives</h3><List items={rule.falsePositives.map((x, i) => <Rich key={i} text={x} />)} />
          </Panel>
        </div>
        <div>
          <Panel title="Timeline"><AlertTimeline a={a} rule={rule} /></Panel>
          <Panel title="Origin"><Origin a={a} /></Panel>
          <Panel title="Related alerts" sub="Within five minutes, before or after">
            <h3 className="first">Same host or source address</h3><Related of={shares} empty="None listed." />
            <h3>Other alerts</h3><Related of={near.filter((x) => !shares.includes(x))} empty="None listed." />
          </Panel>
          {item && (
            <Panel title={`Evidence ${item.id}`} actions={<a className="btn" href={href('evidence/register', { item: item.id })}>Enlarge pictures</a>}>
              <p><Rich text={item.text} /></p>
              <p className="muted"><b>Does not show:</b> <Rich text={item.limit} /></p>
            </Panel>
          )}
          {cases.length > 0 && <Panel title="Case record"><ul className="related">{cases.map((i) => <li key={i.id}><a href={href(`investigations/cases/${i.id}`)}><Mono>{i.id}</Mono> {i.title}</a></li>)}</ul></Panel>}
        </div>
      </div>
    </article>
  );
}

function AlertWorkspace({ id }: { id: string | null }) {
  const { data, scope, setScope } = useApp();
  const [q, setQ] = useState('');
  const list = useRef<HTMLUListElement>(null);
  const all = alertRows(data, scope);
  const rows = filterAlerts(all, { ...NO_FILTERS, text: q });
  const row = all.find((r) => r.alert.id === id) ?? all[0];
  const outside = id && row.alert.id !== id && data.alerts.some((a) => a.id === id);
  const at = rows.findIndex((r) => r.alert.id === row.alert.id);
  // Only the list scrolls to the open alert, not the page.
  useEffect(() => {
    const box = list.current; const el = box?.querySelector<HTMLElement>('[aria-current]');
    if (box && el) box.scrollTop = el.offsetTop - box.clientHeight / 2;
    if (id) window.scrollTo(0, 0);
  }, [id, scope]);
  return (
    <>
      {outside && <p className="banner warn">Alert {id} is not part of the selected test run, so the newest alert of the run is open. <button type="button" className="link" onClick={() => setScope('all')}>Show all alerts</button></p>}
      <div className="work">
        <section className="panel queue" aria-label="Alert queue">
          <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Find an alert" aria-label="Find an alert" />
          <ul ref={list}>
            {rows.map(({ alert: a, rule }) => (
              <li key={a.id}><a href={href('investigations', { alert: a.id })} aria-current={a.id === row.alert.id ? 'true' : undefined}>
                <i className={`sev-mark ${rule.severity}`} aria-hidden /><span><b>{shortRule(rule.name)}</b><span className="muted"><Mono>{fmtTime(a.timestamp, false).slice(5)}</Mono> {a.endpointId ?? a.sourceIp}</span></span><span className="sr">{rule.severity} severity</span>
              </a></li>
            ))}
            {!rows.length && <li className="empty">No alert matches.</li>}
          </ul>
          <p className="queue-foot">{rows.length} of {all.length} alerts</p>
        </section>
        <Workspace row={row} before={at > 0 ? rows[at - 1] : undefined} after={at >= 0 ? rows[at + 1] : undefined} />
      </div>
    </>
  );
}

function Cases({ id }: { id?: string }) {
  const { data } = useApp();
  const c = data.investigations.find((i) => i.id === id) ?? data.investigations[0];
  const rules = data.rules.filter((r) => c.ruleIds.includes(r.id));
  const alerts = c.runId ? data.alerts.filter((a) => a.runs.includes(c.runId!)) : [];
  return (
    <div className="case">
      <nav aria-label="Case records">
        {data.investigations.map((i) => <a key={i.id} href={href(`investigations/cases/${i.id}`)} aria-current={i.id === c.id ? 'page' : undefined}><Mono>{i.id}</Mono>{i.title}</a>)}
      </nav>
      <article className="panel">
        <header className="case-head"><Mono>{c.id}</Mono><h2>{c.title}</h2><p>{c.outcome}</p></header>
        <div className="cols case-cols panel-body">
          <Doc blocks={c.content} label={c.title} />
          <div>
            <h4>Detection rules</h4>
            <ul className="case-rules">
              {rules.map((r) => <li key={r.id}><a href={href('detections', { rule: r.id })}>{shortRule(r.name)}</a><SeverityTag value={r.severity} /><StatusTag value={r.result} /></li>)}
            </ul>
            <h4>Machines</h4>
            <ul className="case-rules">{c.endpointIds.map((e) => { const x = data.endpoints.find((y) => y.id === e)!; return <li key={e}><Mono>{e}</Mono><span>{x.os}</span><span className="muted mono">{x.address}</span></li>; })}</ul>
            <h4>Listed alerts</h4>
            {alerts.length ? (
              <ol className="timeline">
                {alerts.map((a) => <li key={a.id}><a className="mono" href={href('investigations', { alert: a.id })}>{a.timestamp.slice(11, 23)}</a><span>{shortRule(data.rules.find((r) => r.id === a.ruleId)!.name)}</span></li>)}
              </ol>
            ) : <p className="muted">These alerts are from 22 December. They are described in this record, but no published test report lists them one by one.</p>}
            <h4>Source</h4>
            <p className="mono">{c.document}</p>
          </div>
        </div>
      </article>
    </div>
  );
}

export function Investigations({ route }: { route: Route }) {
  const cases = route.path[1] === 'cases';
  return (
    <>
      <PageHead title="Investigations">{cases ? 'Real alerts worked through step by step, as an analyst would.' : 'Everything that is published about one alert, on one page. To filter or compare alerts, use the Alerts page.'}</PageHead>
      <Tabs items={TABS} current={cases ? 'cases' : 'alerts'} />
      {cases ? <Cases id={route.path[2]} /> : <AlertWorkspace id={route.params.get('alert')} />}
    </>
  );
}
