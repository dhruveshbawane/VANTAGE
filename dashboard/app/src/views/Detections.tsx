import { useState } from 'react';
import { useApp } from '../context';
import { checks, GROUPS, resultCounts, RESULTS, ruleSummaries, severityRank, type RuleSummary } from '../dataset/selectors';
import type { Result, RuleGroup } from '../dataset/types';
import { fmtDay, GROUP_LABEL, href, PLATFORM_LABEL, RESULT_HELP, runLabel, shortRule, type Route } from '../lib';
import { DataTable } from '../components/DataTable';
import { Rich } from '../components/Doc';
import { TextTable } from '../components/TextTable';
import { CheckMark, Code, Fields, List, Mono, None, PageHead, Panel, Select, SeverityTag, StatusTag, Tabs } from '../components/ui';

type Attribution = '' | 'traced' | 'mixed' | 'none' | 'silent';
const matches: Record<Exclude<Attribution, ''>, (s: RuleSummary) => boolean> = {
  traced: (s) => s.traced > 0, mixed: (s) => s.untraced > 0, none: (s) => s.total > 0 && s.traced === 0, silent: (s) => s.total === 0,
};

function RuleDetail({ s }: { s: RuleSummary }) {
  const { data } = useApp();
  const { rule } = s;
  const c = checks(rule);
  const run = data.runs.find((r) => r.id === rule.resultRun);
  const cases = data.investigations.filter((i) => i.ruleIds.includes(rule.id));
  const misses = data.misses.filter((m) => m.ruleId === rule.id);
  const listed = data.alerts.some((a) => a.ruleId === rule.id);
  return (
    <div className="cols">
      <div>
        <p className="lead">{rule.description}</p>
        <h4>Rule query ({rule.type})</h4>
        <Code>{rule.query}</Code>
        {rule.threshold && <p className="muted">Threshold: {rule.threshold}</p>}
        <h4>Rule</h4>
        <Fields items={[['Condition', rule.condition], ['Expected alert', rule.expected], ['Telemetry', rule.source], ['File', <Mono key="f">{rule.file}</Mono>]]} />
        <h4>False positives</h4><List items={rule.falsePositives} />
        {rule.limitations.length > 0 && <><h4>Known limitations</h4><List items={rule.limitations.map((x, i) => <Rich key={i} text={x} />)} /></>}
      </div>
      <div>
        <h4>Validation</h4>
        <p><StatusTag value={rule.result} /></p>
        <table className="mini">
          <tbody>
            <tr><th scope="row">Live test ran</th><td><CheckMark value={c.test} partial="Partly, substitute test only" /></td></tr>
            <tr><th scope="row">Scheduled alert stored</th><td><CheckMark value={c.alert} /></td></tr>
            <tr><th scope="row">Alert traced to the test event</th><td><CheckMark value={c.traced} partial="Only to the substitute test" /></td></tr>
            <tr><th scope="row">Screenshot published</th><td><CheckMark value={c.picture} partial={`Similar evidence: ${rule.similarEvidence}`} /></td></tr>
            <tr><th scope="row">Test</th><td>{rule.test}</td></tr>
            <tr><th scope="row">Test run that decides</th><td>{run ? <a className="mono" href={href('simulation', { run: run.id })}>{run.id}</a> : <None>None</None>}</td></tr>
            {misses.length > 0 && <tr><th scope="row">Earlier test without an alert</th><td>{misses.map((m) => <span key={m.runId} className="earlier"><a className="mono" href={href('simulation', { run: m.runId })}>{m.runId}</a>, {m.scenario}. {m.kind}: {m.cause}. Alerted later in <a className="mono" href={href('simulation', { run: m.alertedIn })}>{m.alertedIn}</a></span>)}</td></tr>}
          </tbody>
        </table>
        {rule.open && (
          <>
            <h4>Why it is PARTIAL</h4>
            <Fields items={[['Implemented', rule.open.implemented], ['Live evidence so far', rule.open.live], ['Still needed', rule.open.needed]]} />
          </>
        )}
        {rule.result === 'NOT APPLICABLE' && <p>{rule.resultNote}.</p>}
        <h4>Alerts</h4>
        <table className="mini">
          <tbody>
            <tr><th scope="row">Stored since {fmtDay(Date.parse(data.meta.alertsSince))}</th><td><Mono>{rule.storedAlerts}</Mono> from <Mono>{rule.storedEvents}</Mono> matching events</td></tr>
            <tr><th scope="row">Traced to a documented test</th><td><Mono>{rule.tracedAlerts}</Mono></td></tr>
            <tr><th scope="row">Checked, not caused by a test</th><td><Mono>{rule.checkedAlerts - rule.tracedAlerts}</Mono></td></tr>
            {rule.storedAlerts > rule.checkedAlerts && <tr><th scope="row">In no published report</th><td><Mono>{rule.storedAlerts - rule.checkedAlerts}</Mono></td></tr>}
            {rule.currentVersion && <tr><th scope="row">Current rule version only</th><td><Mono>{rule.currentVersion.traced}</Mono> of <Mono>{rule.currentVersion.alerts}</Mono> traced</td></tr>}
          </tbody>
        </table>
        <div className="btn-row">
          {listed && <a className="btn" href={href('investigations', { rule: rule.id })}>View alerts</a>}
          {rule.evidenceId && <a className="btn" href={href('evidence/register', { item: rule.evidenceId })}>Open {rule.evidenceId}</a>}
          {cases.map((i) => <a key={i.id} className="btn" href={href(`investigations/cases/${i.id}`)}>Open {i.id}</a>)}
        </div>
      </div>
    </div>
  );
}

function Coverage() {
  const { data } = useApp();
  const tactics = [...new Set(data.rules.flatMap((r) => r.techniques.map((t) => t.tactic)))].sort();
  return (
    <Panel title="ATT&CK coverage" sub="Techniques these rules relate to. A mapping shows relevance, not proof of an attack.">
      <div className="tactics">
        {tactics.map((t) => {
          const found = new Map(data.rules.flatMap((r) => r.techniques.filter((x) => x.tactic === t)).map((x) => [x.id, x.name]));
          return (
            <div key={t}>
              <h3>{t}</h3>
              <ul>
                {[...found].sort().map(([id, name]) => {
                  const own = data.rules.filter((r) => r.techniques.some((x) => x.id === id && x.tactic === t));
                  return <li key={id}><a href={href('detections', { technique: id })}><Mono>{id}</Mono> {name}</a><span className="muted">{own.length} {own.length === 1 ? 'rule' : 'rules'}, {own.filter((r) => r.result === 'PASS').length} validated</span></li>;
                })}
              </ul>
            </div>
          );
        })}
      </div>
    </Panel>
  );
}

function Retired() {
  const { data } = useApp();
  return (
    <Panel title="Retired rules" sub="Switched off and kept for the record. They are not counted in any figure." flush>
      <TextTable label="Retired rules" head={['Rule', 'Retired', 'Reason', 'Last result', 'Replaced by']} rows={data.retired.map((r) => ({ key: r.file, cells: [r.name, r.date, r.reason, r.last, <a href={href('detections', { rule: r.replacedBy })}>{shortRule(data.rules.find((x) => x.id === r.replacedBy)?.name ?? r.replacedBy)}</a>] }))} />
    </Panel>
  );
}

function Rules({ route }: { route: Route }) {
  const { data, scope } = useApp();
  const focus = route.params.get('rule');
  const [q, setQ] = useState(route.params.get('technique') ?? '');
  const [sev, setSev] = useState('');
  const [platform, setPlatform] = useState('');
  const [group, setGroup] = useState<RuleGroup | ''>('');
  const [attr, setAttr] = useState<Attribution>('');
  const [status, setStatus] = useState<Result | ''>('');
  const all = ruleSummaries(data, scope);
  const count = resultCounts(data.rules);
  const rows = all.filter((s) => {
    const { rule } = s;
    return (!sev || rule.severity === sev) && (!platform || rule.platform === platform) && (!group || rule.group === group) && (!status || rule.result === status) && (!attr || matches[attr](s))
      && `${rule.name} ${rule.description} ${rule.techniques.map((t) => `${t.id} ${t.name} ${t.tactic}`).join(' ')} ${rule.source}`.toLowerCase().includes(q.toLowerCase());
  });
  const clear = () => { setQ(''); setSev(''); setPlatform(''); setGroup(''); setAttr(''); setStatus(''); };
  const unattributed = all.filter(matches.none);
  const partial = data.rules.filter((r) => r.open);

  return (
    <>
      <div className="status-filter" role="group" aria-label="Filter by validation status">
        {RESULTS.map((s) => (
          <button key={s} type="button" aria-pressed={status === s} onClick={() => setStatus(status === s ? '' : s)}>
            <b>{count[s]}</b><StatusTag value={s} /><span>{RESULT_HELP[s]}</span>
          </button>
        ))}
      </div>
      {unattributed.length > 0 && (
        <p className="banner">Alerts without a documented test: {unattributed.map((s, i) => <span key={s.rule.id}>{i > 0 && ', '}<a href={href('detections', { rule: s.rule.id })}>{shortRule(s.rule.name)}</a> ({s.total})</span>)}. These alerts are real, but they prove nothing about the rule.</p>
      )}
      <Panel flush>
        <div className="filters">
          <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Filter by name, technique or tactic" aria-label="Filter rules" />
          <Select label="Set" value={group} onChange={(v) => setGroup(v as RuleGroup | '')} options={[['', `All ${all.length}`], ...GROUPS.map((g): [string, string] => [g, `${GROUP_LABEL[g]} (${data.rules.filter((r) => r.group === g).length})`])]} />
          <Select label="Severity" value={sev} onChange={setSev} options={[['', 'Any'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']]} />
          <Select label="Platform" value={platform} onChange={setPlatform} options={[['', 'Any'], ['windows', 'Windows'], ['linux', 'Linux'], ['network', 'Network']]} />
          <Select label="Alerts" value={attr} onChange={(v) => setAttr(v as Attribution)} options={[['', 'Any'], ['traced', 'Traced to a test'], ['mixed', 'Some not from a test'], ['none', 'None from a test'], ['silent', 'No alerts']]} />
          {(q || sev || platform || group || attr || status) && <button type="button" className="btn" onClick={clear}>Clear filters</button>}
        </div>
        <DataTable
          label="Detection rules" rows={rows} rowKey={(r) => r.rule.id} focusKey={focus} initialSort={{ key: 'st', desc: false }} pageSize={36}
          expand={(s) => <RuleDetail s={s} />}
          columns={[
            { key: 'name', header: 'Rule', sort: (r) => r.rule.name, cell: (r) => <span className="cell-title">{shortRule(r.rule.name)}{r.rule.group === 'core' && <span className="tag core" title="One of the nine core rules">Core</span>}</span> },
            { key: 'sev', header: 'Severity', sort: (r) => severityRank(r.rule.severity), cell: (r) => <SeverityTag value={r.rule.severity} /> },
            { key: 'risk', header: 'Risk', align: 'right', sort: (r) => r.rule.riskScore, cell: (r) => <Mono>{r.rule.riskScore}</Mono> },
            { key: 'src', header: 'Platform', sort: (r) => r.rule.platform, cell: (r) => PLATFORM_LABEL[r.rule.platform] },
            { key: 'tech', header: 'ATT&CK', sort: (r) => r.rule.techniques[0].id, cell: (r) => <span className="tech">{r.rule.techniques.map((t) => <span key={t.id + t.tactic} title={`${t.name} (${t.tactic})`}><Mono>{t.id}</Mono> </span>)}{r.rule.techniques.length === 1 && <span className="muted">{r.rule.techniques[0].name}</span>}</span> },
            { key: 'n', header: 'Alerts', align: 'right', sort: (r) => r.total, cell: (r) => <Mono>{r.total}</Mono> },
            { key: 'tr', header: 'From tests', align: 'right', help: 'Alerts that a program traced back to an event of a documented test. The others come from normal lab activity and never count for validation.', sort: (r) => (r.total ? r.traced : null), cell: (r) => r.total ? <Mono>{r.traced}</Mono> : <None>-</None> },
            { key: 'st', header: 'Validation', sort: (r) => RESULTS.indexOf(r.rule.result), cell: (r) => <StatusTag value={r.rule.result} /> },
          ]}
        />
      </Panel>
      {partial.length > 0 && <details className="panel fold">
        <summary><h2>What the {partial.length} PARTIAL rules still need</h2><span>Built and switched on, but not validated</span></summary>
        <TextTable label="Partial rules" head={['Rule', 'Implemented', 'Live evidence so far', 'Still needed']} rows={partial.map((r) => ({ key: r.id, cells: [<a href={href('detections', { rule: r.id })}>{shortRule(r.name)}</a>, r.open!.implemented, r.open!.live, r.open!.needed] }))} />
      </details>}
    </>
  );
}

export function Detections({ route }: { route: Route }) {
  const { data, scope } = useApp();
  const tab = route.path[1] === 'coverage' || route.path[1] === 'retired' ? route.path[1] : 'rules';
  const alerting = ruleSummaries(data, scope).filter((r) => r.total).length;
  const run = data.runs.find((r) => r.id === scope);
  return (
    <>
      <PageHead title="Detection Centre">{alerting} of {data.rules.length} rules raised alerts {run ? `in test run ${runLabel(run)}` : 'in the stored data'}. Validation is a separate question: it needs an alert that was traced to a documented test.</PageHead>
      <Tabs current={tab} items={[['rules', `Rules (${data.rules.length})`, href('detections')], ['coverage', 'ATT&CK coverage', href('detections/coverage')], ['retired', `Retired (${data.retired.length})`, href('detections/retired')]]} />
      {tab === 'rules' ? <Rules key={route.params.get('technique') ?? ''} route={route} /> : tab === 'coverage' ? <Coverage /> : <Retired />}
    </>
  );
}
