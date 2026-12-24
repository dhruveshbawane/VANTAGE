import { useState } from 'react';
import { useApp } from '../context';
import { alertsIn, detection, executionsIn, validatedLater } from '../dataset/selectors';
import type { Attack, Execution, Miss, Outcome, Run } from '../dataset/types';
import { fmtDay, fmtTime, href, shortRule, type Route } from '../lib';
import { DataTable } from '../components/DataTable';
import { DetectionTag } from '../components/DetectionTag';
import { TextTable } from '../components/TextTable';
import { Fields, Missing, Mono, PageHead, Panel, Select, Tabs } from '../components/ui';

const TABS: [string, string, string][] = [['campaigns', 'Campaign Runs', href('simulation')], ['scenarios', 'Scenarios', href('simulation/scenarios')]];
const STATE = { done: 'Done by the campaign program', noted: 'Done by hand, times noted by the operator', blocked: 'Blocked in this run, nothing was sent' };
const RESULTS: [string, string][] = [['all', 'All tested rules alerted'], ['some', 'Some rules alerted'], ['none', 'No rule alerted'], ['blocked', 'Blocked, not run'], ['earlier', 'Incomplete in an earlier run']];

/** A machine by its alias. An address without a name belongs to no registered machine. */
const Machine = ({ id }: { id: string }) => (/^[\d.]+$/.test(id) ? <><Mono>{id}</Mono> <span className="muted">not registered</span></> : <Mono>{id}</Mono>);
const OPERATOR = 'VANTAGE-KALI-01';
const CLAIM = { verified: 'Kali, confirmed by its own report', note: "Kali, by the operator's note", planned: 'Kali, planned source' };
/** Where an attack came from. The stored events never name Kali, so its name always stands next to what the link rests on. */
const Source = ({ x }: { x: Execution }) => x.operatorMachine
  ? <span className="source"><Mono>{OPERATOR}</Mono><span className="muted">{CLAIM[x.operatorMachine]}{x.start && <>. Stored as <Mono>{x.source}</Mono></>}</span></span>
  : <Machine id={x.source} />;
const Machines = ({ ids }: { ids: string[] }) => <span className="machines">{[...new Set(ids)].map((x) => <span key={x}><Machine id={x} /></span>)}</span>;
const targetsOf = (x: Execution) => (x.targets.length ? <Machines ids={x.targets} /> : <span className="muted">{x.targetNote}</span>);
const period = (x: Execution) => (x.start ? `${fmtTime(x.start, false)} to ${x.end!.slice(11, 19)}` : null);

/** Cases and pictures that belong to an attack: same test run and same rule, or named by the register. */
function useLinks() {
  const { data } = useApp();
  return (xs: Execution[]) => ({
    cases: data.investigations.filter((i) => xs.some((x) => i.runIds.includes(x.runId) && x.outcomes.some((o) => i.ruleIds.includes(o.ruleId)))),
    pictures: data.evidence.filter((e) => xs.some((x) => x.runId === e.runId && x.scenario === e.scenario)),
  });
}
function LinkRow({ of }: { of: Execution[] }) {
  const { cases, pictures } = useLinks()(of);
  if (!cases.length && !pictures.length) return <p className="muted">No case record or picture was published for this.</p>;
  return (
    <div className="btn-row">
      {cases.map((i) => <a key={i.id} className="btn" href={href(`investigations/cases/${i.id}`)}>Open {i.id}</a>)}
      {pictures.map((e) => <a key={e.id} className="btn" href={href('evidence/register', { item: e.id })}>Open {e.id}</a>)}
    </div>
  );
}

/** Why tested rules raised no alert. */
function Reasons({ of, withRun }: { of: Miss[]; withRun?: boolean }) {
  const { data } = useApp();
  if (!of.length) return null;
  return (
    <TextTable label="Reasons for incomplete results" limit={withRun ? 760 : 620} head={[...(withRun ? ['Run'] : []), 'Rule without an alert', 'Reason', 'Now']} rows={of.map((m) => ({ key: m.runId + m.ruleId, cells: [
      ...(withRun ? [<a className="mono" href={href('simulation', { run: m.runId })}>{m.runId}</a>] : []),
      <><a href={href('detections', { rule: m.ruleId })}>{shortRule(data.rules.find((r) => r.id === m.ruleId)!.name)}</a> <a className="mono" href={href('simulation/scenarios', { scenario: m.scenario })}>{m.scenario}</a><br /><span className="muted">Report: {m.reported}</span></>,
      <><strong>{m.kind}.</strong> {m.cause}.</>,
      <>{m.correction}. Validated later in <a className="mono" href={href('simulation', { run: m.alertedIn })}>{m.alertedIn}</a>, {data.rules.find((r) => r.id === m.ruleId)!.result} today</>,
    ] }))} />
  );
}

function RunDetail({ run }: { run: Run }) {
  const { data, setScope } = useApp();
  const own = executionsIn(data, run.id);
  const changed = own.flatMap((x) => x.outcomes).filter((o) => o.changedLater).length;
  return (
    <div>
      <TextTable label={`Attacks of ${run.id}`} head={['Scenario', 'Time (UTC)', 'Source', 'Target', 'Detection']} rows={own.map((x) => ({ key: x.id, cells: [
        <a href={href('simulation/scenarios', { scenario: x.scenario })}><Mono>{x.scenario}</Mono> {data.scenarios[x.scenario]}</a>,
        x.start ? <Mono>{x.start.slice(11, 19)}</Mono> : <Missing />, <Source x={x} />, targetsOf(x), <DetectionTag of={[x]} />,
      ] }))} />
      <Reasons of={data.misses.filter((m) => m.runId === run.id)} />
      {changed > 0 && <p className="note">{changed} of the tested rules were changed after this test. The report does not count them, so its totals are lower.</p>}
      <LinkRow of={own} />
      <p className="note">
        <a href={href('alerts')} onClick={() => setScope(run.id)}>Show the {run.alerts} {run.alerts === 1 ? 'alert' : 'alerts'} of this run</a>. Report: <span className="mono">{run.report}</span>
      </p>
    </div>
  );
}

function Campaigns({ focus }: { focus: string | null }) {
  const { data } = useApp();
  return (
    <>
      <Panel title="Test runs" sub="One full campaign and single tests. Alerts not from a test are other activity in the same period. A blue result means that a tested rule raised no alert in that run. Open the row for the cause." flush>
        <DataTable
          label="Test runs" pageSize={24} rows={data.runs} rowKey={(r) => r.id} focusKey={focus} initialSort={{ key: 't', desc: true }} expand={(r) => <RunDetail run={r} />}
          columns={[
            { key: 't', header: 'Started (UTC)', sort: (r) => r.started, cell: (r) => <Mono>{fmtTime(r.started, false)}</Mono> },
            { key: 'id', header: 'Run', main: true, sort: (r) => r.id, cell: (r) => <><Mono>{r.id}</Mono>{r.full && <><br /><span className="tag core flush">Full campaign</span></>}</> },
            { key: 's', header: 'Scenarios', cell: (r) => <span className="machines codes">{executionsIn(data, r.id).map((x) => x.scenario).sort().map((s) => <Mono key={s}>{s}</Mono>)}</span> },
            { key: 'st', header: 'Status', cell: (r) => { const n = executionsIn(data, r.id).filter((x) => !x.start).length; return n ? <span>Finished, {n} blocked</span> : 'Finished'; } },
            { key: 'd', header: 'Detection', sort: (r) => { const x = detection(executionsIn(data, r.id)); return x.alerted / x.tested; }, cell: (r) => <DetectionTag of={executionsIn(data, r.id)} compact /> },
            { key: 'n', header: 'From tests', align: 'right', help: 'Alerts that a program traced back to an event of a test in this run. Only these count for validation.', sort: (r) => r.traced, cell: (r) => <Mono>{r.traced}</Mono> },
            { key: 'u', header: 'Not from a test', align: 'right', help: 'Other alerts in the same period: side effects of a scan, normal lab traffic, administration or false positives. They show how noisy a rule is and never count for validation.', sort: (r) => r.alerts - r.traced, cell: (r) => <Mono>{r.alerts - r.traced}</Mono> },
          ]}
        />
      </Panel>
      <Panel title="Why some results are incomplete" sub="Every tested rule that raised no alert, with its cause. A rule gap or telemetry gap was a real detection failure at that time. Each rule alerted later. The old results stay." flush>
        <Reasons of={data.misses} withRun />
      </Panel>
      <Panel title="Machines in these tests" sub="Source means the machine that sent the activity. The operator started most tests on the SIEM." flush>
        <TextTable label="Machines in these tests" head={['Machine', 'Part in the tests', 'Tests that started here']} rows={data.machines.map((m) => ({ key: m.id, cells: [
          <><Mono>{m.id}</Mono><br /><span className="muted"><Mono>{m.address}</Mono></span></>, m.role, <span className="machines">{m.tests.map((t) => <a key={t} className="mono" href={href('simulation/scenarios', { scenario: t })}>{t}</a>)}</span>,
        ] }))} />
      </Panel>
      <Panel title={`${OPERATOR}: Kali Linux red team operator`} sub="Kali has no agent and is not registered, so the stored events show only an alias. This is what the link to the machine rests on." flush>
        <TextTable label="What is known about Kali" head={['Fact', 'Status', 'Basis']} rows={data.operatorFacts.map((f) => ({ key: f.fact, cells: [f.fact, <strong>{f.status}</strong>, f.basis] }))} />
      </Panel>
      <Panel title="What cannot be linked" sub="Gaps in the stored data. Nothing was guessed to fill them.">
        <Fields items={data.simulationGaps.map((g) => [g.title, g.text])} />
      </Panel>
    </>
  );
}

function OutcomeText({ o, x }: { o: Outcome; x: Execution }) {
  const { data } = useApp();
  const why = data.misses.find((m) => m.runId === x.runId && m.scenario === x.scenario && m.ruleId === o.ruleId);
  const later = o.alerts ? null : validatedLater(data, x.start!, o.ruleId);
  return <>
    {why && <><strong>{why.kind}.</strong> {why.cause}. </>}
    {o.alerts ? `${o.alerts} ${o.alerts === 1 ? 'alert' : 'alerts'} from ${o.events} ${o.events === 1 ? 'event' : 'events'}` : o.eventStored ? 'Event stored, but no alert' : 'No matching event, no alert'}
    {later && <span className="muted">. Validated later in <a className="mono" href={href('simulation', { run: later.runId })}>{later.runId}</a></span>}
    {o.changedLater && <span className="muted">. Rule changed after this test</span>}
  </>;
}

function AttackDetail({ attack, runs }: { attack: Attack; runs: Execution[] }) {
  const { data } = useApp();
  const rule = (id: string) => data.rules.find((r) => r.id === id)!;
  const newest = [...runs.filter((x) => x.start).reverse(), ...runs.filter((x) => !x.start)];
  return (
    <div className="cols">
      <div>
        <p className="lead">{attack.activity}</p>
        <Fields items={[['Cleanup', attack.cleanup], ['Started', attack.byHand ? 'By hand' : 'By the campaign program']]} />
        <h4>Rules under test and ATT&CK</h4>
        <ul className="case-rules">
          {attack.ruleIds.map(rule).map((r) => <li key={r.id}><a href={href('detections', { rule: r.id })}>{shortRule(r.name)}</a>{r.techniques.map((t) => <span key={t.id + t.tactic}><Mono>{t.id}</Mono> <span className="muted">{t.name}, {t.tactic}</span></span>)}</li>)}
        </ul>
        <h4>Investigations and pictures</h4>
        <LinkRow of={runs} />
      </div>
      <div>
        {newest.map((x, i) => (
          <section key={x.id} className="attack-run">
            <h4><a className="mono" href={href('simulation', { run: x.runId })}>{x.runId}</a>{i === 0 && x.start && newest.length > 1 && <span className="tag core">Latest result</span>}</h4>
            <div className="attack-result"><DetectionTag of={[x]} /></div>
            <Fields items={[
              ['State', x.operatorMachine === 'verified' ? 'Done by hand, times reported by Kali' : STATE[x.status]],
              ...(x.start ? [['Time (UTC)', <span key="t"><Mono>{period(x)}</Mono>{x.sharedWith.length > 0 && <span className="muted"> The program recorded one period for this step, together with {x.sharedWith.join(', ')}.</span>}</span>] as [string, React.ReactNode]] : []),
              ['Source', <Source key="s" x={x} />],
              ['Target', <span key="g">{targetsOf(x)}{x.targetBasis === 'description' && <span className="muted"> From the test description, not from an alert</span>}</span>],
              ...(x.cleanup ? [['Cleanup checked', x.cleanup === 'yes' ? 'Yes' : 'Not checked'] as [string, React.ReactNode]] : []),
            ]} />
            {x.outcomes.length > 0 && <table className="mini"><tbody>{x.outcomes.map((o) => <tr key={o.ruleId}><th scope="row">{shortRule(rule(o.ruleId).name)}</th><td><OutcomeText o={o} x={x} /></td></tr>)}</tbody></table>}
            {x.alertIds.length > 0 && <p className="alert-links">Alerts: {x.alertIds.map((a) => <a key={a} className="mono" href={href('investigations', { alert: a })}>{a}</a>)}</p>}
          </section>
        ))}
      </div>
    </div>
  );
}

const missedRuns = (xs: Execution[]) => xs.filter((x) => x.start && detection([x]).result !== 'all').length;

function Scenarios({ focus }: { focus: string | null }) {
  const { data, scope, setScope } = useApp();
  const [q, setQ] = useState('');
  const [tactic, setTactic] = useState('');
  const [result, setResult] = useState('');
  const ruleOf = new Map(data.rules.map((r) => [r.id, r]));
  const techniques = (a: Attack) => [...new Map(a.ruleIds.flatMap((r) => ruleOf.get(r)!.techniques).map((t) => [t.id + t.tactic, t])).values()];
  const shown = executionsIn(data, scope);
  const all = data.attacks.map((attack) => ({ attack, runs: shown.filter((x) => x.scenario === attack.id) })).filter((r) => r.runs.length);
  const rows = all.filter(({ attack, runs }) => (!tactic || techniques(attack).some((t) => t.tactic === tactic)) && (!result || (result === 'earlier' ? missedRuns(runs) > 0 : detection(runs).result === result))
    && `${attack.id} ${attack.title} ${attack.activity} ${runs.flatMap((x) => [x.source, x.operatorMachine ? `${OPERATOR} Kali` : '', ...x.targets, x.runId]).join(' ')} ${techniques(attack).map((t) => `${t.id} ${t.name}`).join(' ')}`.toLowerCase().includes(q.toLowerCase()));
  const tactics = [...new Set(data.attacks.flatMap((a) => techniques(a).map((t) => t.tactic)))].sort();
  return (
    <>
      {focus && !all.some((r) => r.attack.id === focus) && data.attacks.some((a) => a.id === focus) && <p className="banner warn">Scenario {focus} is not part of the selected test run. <button type="button" className="link" onClick={() => setScope('all')}>Show all test runs</button></p>}
      <Panel flush>
        <div className="filters">
          <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by name, technique or machine" aria-label="Filter scenarios" />
          <Select label="Tactic" value={tactic} onChange={setTactic} options={[['', 'Any'], ...tactics.map((t): [string, string] => [t, t])]} />
          <Select label="Detection" value={result} onChange={setResult} options={[['', 'Any'], ...RESULTS]} />
          {(q || tactic || result) && <button type="button" className="btn" onClick={() => { setQ(''); setTactic(''); setResult(''); }}>Clear filters</button>}
        </div>
        <DataTable
          label="Scenarios" rows={rows} rowKey={(r) => r.attack.id} focusKey={focus} pageSize={24} initialSort={{ key: 'id', desc: false }} expand={(r) => <AttackDetail attack={r.attack} runs={r.runs} />}
          columns={[
            { key: 'id', header: 'Scenario', sort: (r) => r.attack.id, cell: (r) => <span className="cell-title"><Mono>{r.attack.id}</Mono> {r.attack.title}{r.attack.byHand && <span className="tag core">By hand</span>}</span> },
            { key: 'tech', header: 'ATT&CK', sort: (r) => techniques(r.attack)[0].id, cell: (r) => <span className="tech">{[...new Map(techniques(r.attack).map((t) => [t.id, t])).values()].map((t) => <span key={t.id} title={`${t.name} (${t.tactic})`}><Mono>{t.id}</Mono> </span>)}</span> },
            { key: 'src', header: 'Source', sort: (r) => r.runs[0].source, cell: (r) => r.runs[0].operatorMachine ? <Source x={r.runs.find((x) => x.start) ?? r.runs[0]} /> : <Machines ids={r.runs.map((x) => x.source)} /> },
            { key: 'dst', header: 'Target', sort: (r) => r.runs[0].targets[0] ?? null, cell: (r) => r.runs.some((x) => x.targets.length) ? <Machines ids={r.runs.flatMap((x) => x.targets)} /> : targetsOf(r.runs[0]) },
            { key: 'n', header: 'Runs', align: 'right', sort: (r) => r.runs.filter((x) => x.start).length, cell: (r) => r.runs.some((x) => x.start) ? <Mono>{r.runs.filter((x) => x.start).length}</Mono> : 'Blocked' },
            { key: 'a', header: 'Alerts', align: 'right', sort: (r) => r.runs.flatMap((x) => x.alertIds).length, cell: (r) => <Mono>{r.runs.flatMap((x) => x.alertIds).length}</Mono> },
            { key: 'd', header: 'Detection', sort: (r) => RESULTS.findIndex(([x]) => x === detection(r.runs).result), cell: (r) => { const n = missedRuns(r.runs); return <><DetectionTag of={r.runs} />{n > 0 && detection(r.runs).result === 'all' && <span className="muted later">{n} earlier {n === 1 ? 'run' : 'runs'} incomplete</span>}</>; } },
          ]}
        />
      </Panel>
    </>
  );
}

export function Simulation({ route }: { route: Route }) {
  const { data, scope } = useApp();
  const scenarios = route.path[1] === 'scenarios';
  const shown = executionsIn(data, scope);
  const ran = shown.filter((x) => x.start);
  const names = (xs: Execution[]) => new Set(xs.map((x) => x.scenario)).size;
  const { tested, alerted } = detection(ran);
  const run = data.runs.find((r) => r.id === scope);
  const never = names(shown) - names(ran);
  const traced = new Set(ran.flatMap((x) => x.alertIds)).size;
  const days = data.runs.map((r) => Date.parse(r.started));
  const kpis: [string, string, string][] = [
    ['Test runs', String(run ? 1 : data.runs.length), run ? run.id : `${fmtDay(Math.min(...days))} to ${fmtDay(Math.max(...days))}`],
    ['Scenarios run', `${names(ran)} of ${names(shown)}`, never ? `${never} blocked, not run` : run ? 'None blocked' : 'Each at least once'],
    ['Attacks carried out', String(ran.length), `${ran.filter((x) => x.status === 'noted').length} of them by hand`],
    run ? ['Rules that alerted', `${alerted} of ${tested}`, 'In this run, at that time'] : ['Rules validated today', `${data.rules.filter((r) => r.result === 'PASS').length} of ${data.rules.length}`, 'Not the sum of the runs'],
    ['Alerts from attacks', String(traced), `Of ${alertsIn(data, scope).length} listed alerts`],
  ];
  return (
    <>
      <PageHead title="Adversary Simulation & Detection Validation">Controlled attack simulations, each mapped to MITRE ATT&CK: the telemetry they produced and the rules that alerted. This was not a red team engagement: every test is harmless, no exploit was run, and most network tests started on the SIEM.</PageHead>
      <dl className="kpis">{kpis.map(([k, v, s]) => <div key={k}><dt>{k}</dt><dd>{v}</dd><span>{s}</span></div>)}</dl>
      <Tabs items={TABS} current={scenarios ? 'scenarios' : 'campaigns'} />
      {scenarios ? <Scenarios focus={route.params.get('scenario')} /> : <Campaigns focus={route.params.get('run')} />}
    </>
  );
}
