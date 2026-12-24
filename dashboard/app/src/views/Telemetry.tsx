import { useMemo, useState } from 'react';
import { X } from 'lucide-react';
import { useApp } from '../context';
import { timeBuckets } from '../dataset/selectors';
import type { Basis, EventCategory, TelemetryEvent } from '../dataset/types';
import { BASIS_LABEL, CATEGORY_LABEL, fmtDay, fmtHour, fmtTime, href, shortRule, type Route } from '../lib';
import { ColumnChart } from '../components/charts';
import { DataTable } from '../components/DataTable';
import { BasisTag, Code, Fields, Missing, Mono, PageHead, Panel, Select } from '../components/ui';

const CATEGORIES = Object.keys(CATEGORY_LABEL) as EventCategory[];
const dash = <Missing />;
const HOUR = 3_600_000;

/** Short description of an event from the fields that were captured. */
const what = (e: TelemetryEvent) => e.fields['event.action'] ?? e.fields['rule.name'] ?? e.fields['url.path'] ?? e.fields['process.name'] ?? (e.fields['suricata.eve.event_type'] && `${e.fields['suricata.eve.event_type']} record`) ?? '';

function EventDetail({ e }: { e: TelemetryEvent }) {
  const { data } = useApp();
  const rule = data.rules.find((r) => r.id === e.ruleId)!;
  const alert = data.alerts.find((a) => a.id === e.alertId)!;
  const command = e.fields['process.command_line'];
  return (
    <div className="cols">
      <div>
        <h4>{e.basis === 'captured' ? 'Event fields' : 'Known fields'}</h4>
        <Fields items={[['@timestamp', <Mono key="t">{fmtTime(e.timestamp)}</Mono>], ...Object.entries(e.fields).filter(([k]) => k !== 'process.command_line').map(([k, v]): [string, React.ReactNode] => [k, <Mono key={k}>{v}</Mono>])]} />
      </div>
      <div>
        {command && <><h4>Command line</h4><Code>{command}</Code></>}
        <h4>Where this comes from</h4>
        <p>{e.basis === 'captured'
          ? <>Transcribed from the published picture of the source event, evidence item {e.evidenceId}.</>
          : <>From the trace in test report <Mono>{alert.tracedIn[0]}</Mono>. {e.count > 1 ? `It stands for ${e.count} stored events; the time is that of the first one.` : 'It stands for one stored event.'} The full event is not published.</>}</p>
        <h4>Matched by</h4>
        <p><a href={href('detections', { rule: rule.id })}>{shortRule(rule.name)}</a>: {rule.condition}</p>
        <p className="muted">Test {alert.scenario}: {data.scenarios[alert.scenario!]}.</p>
        {!e.endpointId && /iis\.access/.test(rule.query) && /suricata/.test(rule.query) && <p className="note">This rule reads the web server log and Suricata records. The report does not say which one matched, so the category is the most likely one.</p>}
        <div className="btn-row">
          <a className="btn" href={href('investigations', { alert: alert.id })}>Open alert {alert.id}</a>
          {e.evidenceId && <a className="btn" href={href('evidence/register', { item: e.evidenceId })}>Open {e.evidenceId}</a>}
        </div>
      </div>
    </div>
  );
}

export function Telemetry({ route }: { route: Route }) {
  const { data, scope } = useApp();
  const focus = route.params.get('event');
  const [category, setCategory] = useState<EventCategory | ''>('');
  const [basis, setBasis] = useState('');
  const [endpoint, setEndpoint] = useState('');
  const [q, setQ] = useState('');
  const [hour, setHour] = useState('');

  const all = useMemo(() => {
    const runsOf = new Map(data.alerts.map((a) => [a.id, a.tracedIn]));
    return data.events.filter((e) => scope === 'all' || runsOf.get(e.alertId)!.includes(scope));
  }, [data, scope]);
  // The chart ignores its own selection, so other hours can be selected next.
  const charted = all.filter((e) => (!category || e.category === category) && (!basis || e.basis === basis) && (!endpoint || e.endpointId === endpoint)
    && [e.id, shortRule(data.rules.find((r) => r.id === e.ruleId)!.name), ...Object.values(e.fields)].join(' ').toLowerCase().includes(q.toLowerCase()));
  const rows = hour ? charted.filter((e) => Math.floor(Date.parse(e.timestamp) / HOUR) * HOUR === Number(hour)) : charted;
  const volume = category ? data.volume.filter((v) => v.category === category) : data.volume;
  const stored = volume.reduce((n, v) => n + v.events, 0);
  const until = Date.parse(data.meta.alertsUntil);
  const count = rows.reduce((n, e) => n + e.count, 0);

  return (
    <>
      <PageHead title="Telemetry Explorer">Stored events that were traced from an alert back to a documented test, with how each one is known.</PageHead>
      <div className="cats" role="group" aria-label="Filter by category">
        <button type="button" aria-pressed={!category} onClick={() => setCategory('')}><b>{all.length}</b>All records</button>
        {CATEGORIES.map((c) => <button key={c} type="button" aria-pressed={category === c} onClick={() => setCategory(category === c ? '' : c)}><b>{all.filter((e) => e.category === c).length}</b>{CATEGORY_LABEL[c]}</button>)}
      </div>
      {charted.length > 0 && (
        <Panel title="Source events over time" sub={`${count} stored events behind the ${rows.length} records below, per hour. Select a column for its hour.`}>
          <ColumnChart label="Source events over time" height={170} selected={hour ? (id) => id === hour : undefined} onSelect={(id) => setHour(id === hour ? '' : id)} picked={basis} onPick={(b) => setBasis(b === basis ? '' : b as Basis)}
            buckets={timeBuckets(charted, (e) => e.timestamp, (e) => e.basis, 60, (e) => e.count).map((b) => ({ id: String(b.start), axis: fmtHour(b.start), title: `${fmtDay(b.start)}, ${fmtHour(b.start)}-${fmtHour(b.start + HOUR)}`, values: b.values }))}
            series={[{ key: 'captured', label: BASIS_LABEL.captured, color: 'var(--c-accent-fill)' }, { key: 'traced', label: BASIS_LABEL.traced, color: 'var(--c-neutral)' }]}
            note="Only events behind traced alerts. One event can raise alerts of several rules and then appears once for each. UTC." />
        </Panel>
      )}
      <Panel flush>
        <div className="filters">
          <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by rule, process, address or field value" aria-label="Filter telemetry" />
          <Select label="Known from" value={basis} onChange={setBasis} options={[['', 'Any'], ...Object.entries(BASIS_LABEL)]} />
          <Select label="Endpoint" value={endpoint} onChange={setEndpoint} options={[['', 'Any'], ...data.endpoints.map((e): [string, string] => [e.id, e.id])]} />
          {hour && <button type="button" className="chip" aria-label="Remove the hour filter" onClick={() => setHour('')}>{fmtDay(Number(hour))}, {fmtHour(Number(hour))} to {fmtHour(Number(hour) + HOUR)}<X size={14} aria-hidden /></button>}
          {(q || basis || endpoint || hour) && <button type="button" className="btn" onClick={() => { setQ(''); setBasis(''); setEndpoint(''); setHour(''); }}>Clear filters</button>}
        </div>
        <DataTable
          key={`${scope}${category}`} resetKey={`${basis}|${endpoint}|${hour}|${q}`} label="Telemetry records" rows={rows} rowKey={(e) => e.id} focusKey={focus} initialSort={{ key: 't', desc: true }} expand={(e) => <EventDetail e={e} />}
          empty={category && !all.some((e) => e.category === category)
            ? <>No {CATEGORY_LABEL[category]} event is published in this selection. {stored > 0 && `The SIEM stored ${stored.toLocaleString('en-GB')} of them in the hour before the measurement, but no traced alert depends on one here.`}</> : undefined}
          columns={[
            { key: 't', header: 'Time (UTC)', sort: (e) => e.timestamp, cell: (e) => <Mono>{fmtTime(e.timestamp, false)}</Mono> },
            { key: 'c', header: 'Category', sort: (e) => CATEGORY_LABEL[e.category], cell: (e) => CATEGORY_LABEL[e.category] },
            { key: 'code', header: 'Event', main: true, sort: (e) => e.fields['event.code'] ?? what(e), cell: (e) => <span className="tech">{e.fields['event.code'] && <><Mono>{e.fields['event.code']}</Mono> </>}{what(e) || <span className="muted">Matched by {shortRule(data.rules.find((r) => r.id === e.ruleId)!.name)}</span>}{e.count > 1 && <span className="muted"> x{e.count}</span>}</span> },
            { key: 'b', header: 'Known from', sort: (e) => e.basis, cell: (e) => <BasisTag value={e.basis} /> },
            { key: 'e', header: 'Endpoint', sort: (e) => e.endpointId, cell: (e) => e.endpointId ? <Mono>{e.endpointId}</Mono> : dash },
            { key: 'u', header: 'User', sort: (e) => e.fields['user.name'] ?? null, cell: (e) => e.fields['user.name'] ? <Mono>{e.fields['user.name']}</Mono> : dash },
            { key: 'net', header: 'Source / destination', sort: (e) => e.fields['source.ip'] ?? null, cell: (e) => { const f = e.fields; return f['source.ip'] ? <Mono>{f['source.ip']}{f['destination.ip'] && <><br />to {f['destination.ip']}</>}{f['destination.port'] && `:${f['destination.port']}`}</Mono> : dash; } },
          ]}
        />
      </Panel>
      {volume.length > 0 && (
        <Panel title="Stored telemetry by source" sub={`One hour, ${fmtDay(until)}, ${fmtHour(until - HOUR)} to ${fmtHour(until)} UTC, and how late events arrived`} flush>
          <DataTable label="Stored telemetry by source" rows={volume} rowKey={(v) => v.dataset} initialSort={{ key: 'n', desc: true }} columns={[
            { key: 'd', header: 'Dataset', sort: (v) => v.dataset, cell: (v) => <Mono>{v.dataset}</Mono> },
            { key: 'c', header: 'Category', sort: (v) => CATEGORY_LABEL[v.category], cell: (v) => CATEGORY_LABEL[v.category] },
            { key: 'n', header: 'Events', align: 'right', sort: (v) => v.events, cell: (v) => <Mono>{v.events.toLocaleString('en-GB')}</Mono> },
            { key: '5', header: 'Half arrived within', align: 'right', sort: (v) => v.p50, cell: (v) => <Mono>{v.p50.toFixed(1)} s</Mono> },
            { key: '9', header: '95% arrived within', align: 'right', sort: (v) => v.p95, cell: (v) => <Mono>{v.p95.toFixed(1)} s</Mono> },
            { key: 'l', header: 'Over 60 s', align: 'right', sort: (v) => v.late, cell: (v) => <Mono>{v.late}</Mono> },
          ]} />
          <p className="note pad">An event that arrives more than 60 seconds late can be missed, because rules run every five minutes and look back six.</p>
        </Panel>
      )}
    </>
  );
}
