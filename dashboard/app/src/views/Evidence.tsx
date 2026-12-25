import { useEffect, useRef, useState } from 'react';
import { ArrowRight, ChevronLeft, ChevronRight, Maximize2, X } from 'lucide-react';
import { useApp } from '../context';
import { SNAPSHOT_TEXT, SNAPSHOT_TITLE } from '../disclaimer';
import { checks, executionsIn, GROUPS, resultCounts, RESULTS } from '../dataset/selectors';
import type { AlertRecord, EvidenceItem } from '../dataset/types';
import { fmtDay, fmtTime, GROUP_LABEL, href, RESULT_HELP, shortRule, type Route } from '../lib';
import { DataTable } from '../components/DataTable';
import { DetectionTag } from '../components/DetectionTag';
import { Doc, DocTable, Rich } from '../components/Doc';
import { TextTable } from '../components/TextTable';
import { SOURCE } from '../components/Contact';
import { CheckMark, Code, Fields, Missing, Mono, PageHead, Panel, Segmented, SeverityTag, StatusTag, Tabs } from '../components/ui';

const TABS: [string, string, string][] = [
  ['architecture', 'Architecture', href('evidence')], ['validation', 'Validation matrix', href('evidence/validation')],
  ['register', 'Evidence register', href('evidence/register')], ['anonymisation', 'Anonymisation', href('evidence/anonymisation')],
  ['limitations', 'Limitations', href('evidence/limitations')],
];

function Architecture() {
  const { data } = useApp();
  const stages = [
    ['Sources', ['Windows 10, Windows 11 and domain controller with Sysmon', 'Ubuntu endpoint', 'Suricata on the lab network']],
    ['Transport', ['Elastic Agent sends to Logstash', 'Certificates on both sides', 'Endpoints never reach the database']],
    ['Privacy', ['Names, accounts and private addresses become aliases', 'Happens before an event is stored']],
    ['Detection', ['Elasticsearch stores events', `${data.rules.length} rules run every five minutes`, 'Alerts are read in Kibana']],
    ['Proof', ['Harmless tests on lab machines', 'A program traces each alert to the test event']],
  ] as const;
  return (
    <>
      <Panel title="How the lab works" sub="Everything in this row runs in an isolated virtual network">
        <div className="flow">
          {stages.map(([t, items], i) => (
            <div key={t} className="flow-item">
              <div className="stage"><h3>{t}</h3><ul>{items.map((x) => <li key={x}>{x}</li>)}</ul></div>
              {i < stages.length - 1 && <ArrowRight size={18} aria-hidden />}
            </div>
          ))}
        </div>
        <div className="gap"><span><b>{SNAPSHOT_TITLE}</b><br />{SNAPSHOT_TEXT}</span></div>
        <div className="flow">
          <div className="flow-item"><div className="stage"><h3>Repository</h3><ul><li>Rules, test reports and evidence register</li><li>One script turns them into this dataset</li><li><a href={SOURCE} target="_blank" rel="noopener noreferrer">View source on GitHub<span className="sr">, opens in a new tab</span></a></li></ul></div><ArrowRight size={18} aria-hidden /></div>
          <div className="flow-item"><div className="stage"><h3>This dashboard</h3><ul><li>Static files, no backend</li><li>No credentials or outbound requests</li></ul></div></div>
        </div>
      </Panel>
      <Panel title="Machines" flush>
        <DataTable label="Machines" rows={data.endpoints} rowKey={(e) => e.id} columns={[
          { key: 'id', header: 'Alias', sort: (e) => e.id, cell: (e) => <Mono>{e.id}</Mono> },
          { key: 'os', header: 'Operating system', sort: (e) => e.os, cell: (e) => e.os },
          { key: 'role', header: 'Role', cell: (e) => <span className="wrap">{e.role}</span> },
          { key: 'ip', header: 'Alias address', sort: (e) => e.address, cell: (e) => <Mono>{e.address}</Mono> },
        ]} />
      </Panel>
      <Panel title="Trust boundaries" flush><DocTable table={data.trust} label="Trust boundaries" /></Panel>
      <Panel title="Telemetry sources" flush><DocTable table={data.sources} label="Telemetry sources" /></Panel>
    </>
  );
}

function Matrix() {
  const { data } = useApp();
  const n = resultCounts(data.rules);
  return (
    <>
      <Panel title="Validation matrix" sub={`All ${data.rules.length} rules: ${RESULTS.map((r) => `${n[r]} ${r}`).join(', ')}`} flush>
        <DataTable label="Validation matrix" rows={data.rules} rowKey={(r) => r.id} pageSize={36}
          expand={(r) => <Fields items={[['Result', RESULT_HELP[r.result]], ['Test', r.test], ['Condition', r.condition], ['Deciding test run', r.resultRun ? <Mono key="d">{r.resultRun}</Mono> : 'None'], ...(r.open ? [['Live evidence so far', r.open.live], ['Still needed', r.open.needed]] as [string, string][] : r.resultNote ? [['Note', r.resultNote]] as [string, string][] : [])]} />}
          columns={[
            { key: 'n', header: 'Rule', sort: (r) => r.name, cell: (r) => <a className="cell-title" href={href('detections', { rule: r.id })}>{shortRule(r.name)}</a> },
            { key: 'g', header: 'Set', sort: (r) => GROUPS.indexOf(r.group), cell: (r) => GROUP_LABEL[r.group] },
            { key: 'v', header: 'Severity', sort: (r) => r.riskScore, cell: (r) => <SeverityTag value={r.severity} /> },
            { key: 't', header: 'ATT&CK', sort: (r) => r.techniques[0].id, cell: (r) => <span className="tech"><Mono>{r.techniques.map((t) => t.id).join(' ')}</Mono></span> },
            { key: '1', header: 'Live test', cell: (r) => <CheckMark value={checks(r).test} /> },
            { key: '2', header: 'Alert stored', cell: (r) => <CheckMark value={checks(r).alert} /> },
            { key: '3', header: 'Traced to test', cell: (r) => <CheckMark value={checks(r).traced} /> },
            { key: 's', header: 'Result', sort: (r) => RESULTS.indexOf(r.result), cell: (r) => <StatusTag value={r.result} /> },
          ]} />
        <p className="note pad">Results come from the validation matrix in the repository. A rule counts with its newest test of the current version, so no single test run covers all {n.PASS} PASS rules.</p>
      </Panel>
      <Panel title="Test runs" sub="Historical results: what each report said at that time. They do not change when a later run passes. The state of today is the matrix above." flush>
        <DataTable label="Test runs" rows={data.runs} rowKey={(r) => r.id} initialSort={{ key: 't', desc: true }} columns={[
          { key: 'i', header: 'Test run', sort: (r) => r.id, cell: (r) => <><Mono>{r.id}</Mono>{r.full && <span className="tag core">Full campaign</span>}</> },
          { key: 't', header: 'Start (UTC)', sort: (r) => r.started, cell: (r) => <Mono>{fmtTime(r.started, false)}</Mono> },
          { key: 'n', header: 'Rules tested', align: 'right', sort: (r) => r.exercised, cell: (r) => <Mono>{r.exercised}</Mono> },
          { key: 'p', header: 'PASS', align: 'right', sort: (r) => r.pass, cell: (r) => <Mono>{r.pass}</Mono> },
          { key: 'h', header: 'PARTIAL', align: 'right', sort: (r) => r.partial, cell: (r) => <Mono>{r.partial}</Mono> },
          { key: 'f', header: 'FAIL', align: 'right', sort: (r) => r.fail, cell: (r) => <Mono>{r.fail}</Mono> },
          { key: 'a', header: 'Alerts', align: 'right', sort: (r) => r.alerts, cell: (r) => <Mono>{r.alerts}</Mono> },
          { key: 'c', header: 'Traced', align: 'right', sort: (r) => r.traced, cell: (r) => <Mono>{r.traced}</Mono> },
          { key: 'l', header: 'Alerts of tested rules', cell: (r) => <DetectionTag of={executionsIn(data, r.id)} /> },
        ]} />
        <p className="note pad">Every rule with FAIL or PARTIAL in one of these runs is PASS today. A report does not count a rule that was corrected after its run, so its numbers can be lower than the last column. PARTIAL in three runs is one rule, IDS Vulnerability Scanner Identified: it alerted, but only on a request that carried a scanner's name. The Nessus scan in run t20261224-130132 settled it.</p>
      </Panel>
      <Panel title="Detection content by type" sub="What was built, what was tested, and what was proven with live telemetry" flush>
        <DocTable label="Detection content by type" table={{ type: 'table', head: ['Type', 'Implemented', 'Tested', 'Validated live', 'Known limits'], rows: data.detectionContent.map((c) => [`**${c.name}**`, c.implemented, c.tested, c.live, c.limits]) }} />
      </Panel>
    </>
  );
}

/** Shorter wording for the page. The register in docs/ keeps the full sentence. */
const SHORT_LIMIT: Record<string, string> = { 'EV-02': 'Shows that rules run, not that they are validated. On 24 December the page also reported gaps in rule runs, probably while the lab was off.' };
const limitOf = (e: EvidenceItem) => SHORT_LIMIT[e.id] ?? e.limit;
/** In a pair the alert comes first and the event that caused it second. */
const pictureLabel = (e: EvidenceItem, i: number) => (e.images.length > 1 ? `${i + 1}  ${e.images[i].label}` : e.images[i].label);

function RegisterDetail({ e, show }: { e: EvidenceItem; show: (e: EvidenceItem, at: number) => void }) {
  const { data } = useApp();
  const alert = data.alerts.find((a) => a.id === e.alertId);
  const events = data.events.filter((x) => x.evidenceId === e.id);
  const run = data.runs.find((r) => r.id === e.runId);
  return (
    <div className="cols">
      <div>
        <Fields items={[['Shows', <Rich key="s" text={e.text} />], ['Does not show', <Rich key="d" text={limitOf(e)} />], ['Validation', e.validation]]} />
        <div className="btn-row">{e.images.map((p, i) => <button key={p.file} type="button" className="btn" onClick={() => show(e, i)}>{p.label === 'Alert' || p.label === 'Source event' ? `Picture of the ${p.label.toLowerCase()}` : 'Open picture'}</button>)}</div>
      </div>
      {alert && (
        <div>
          <Fields items={[
            ['Related alert', <a key="a" className="mono" href={href('investigations', { alert: alert.id })}>{alert.id}</a>], ['Alert raised', <Mono key="t">{fmtTime(alert.timestamp)}</Mono>],
            ['Source event', <span key="e"><a className="mono" href={href('telemetry', { event: events[0].id })}>{events[0].id}</a> <Mono>{fmtTime(events[0].timestamp)}</Mono>{events.length > 1 && <span className="muted"> and {events.length - 1} more</span>}</span>],
            ['Source', <Mono key="s">{alert.endpointId ?? alert.sourceIp}</Mono>],
            ['Test run', run ? <a key="r" className="mono" href={href('simulation', { run: run.id })}>{run.id}</a> : null],
          ]} />
        </div>
      )}
    </div>
  );
}

function RecordDetail({ r }: { r: AlertRecord }) {
  const { data } = useApp();
  return (
    <div className="cols">
      <div>
        <Fields items={[
          ['Why it matched', <Rich key="w" text={r.trigger} />], ['Outcome', `Scheduled alert, traced to the test. Rule result: ${data.rules.find((x) => x.id === r.ruleId)!.result}`],
          ['First source event', <Mono key="e">{fmtTime(r.eventTime)}</Mono>], ['Test', `${r.scenario}, ${data.scenarios[r.scenario]}`],
          ['Test run', <a key="r" className="mono" href={href('simulation', { run: r.runId })}>{r.runId}</a>], ['Alert', <a key="a" className="mono" href={href('investigations', { alert: r.alertId })}>{r.alertId}</a>],
        ]} />
      </div>
      <div>
        <h4>Alert document, {r.shown} of {r.original} fields</h4>
        <Code>{JSON.stringify(r.fields, null, 2)}</Code>
      </div>
    </div>
  );
}

function Register({ focus }: { focus: string | null }) {
  const { data } = useApp();
  const dialog = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState<{ item: EvidenceItem; at: number } | null>(null);
  const show = (item: EvidenceItem, at = 0) => { setOpen({ item, at }); if (!dialog.current?.open) dialog.current?.showModal(); };
  useEffect(() => { const e = data.evidence.find((x) => x.id === focus); if (e) show(e); }, [focus, data]);
  const ruleOf = new Map(data.rules.map((r) => [r.id, r]));
  const pictures = data.evidence.reduce((n, e) => n + e.images.length, 0);
  const proven = data.rules.filter((r) => r.result === 'PASS');
  const itemOf = new Map(data.evidence.filter((e) => e.ruleId).map((e) => [e.ruleId, e]));
  const pictured = proven.filter((r) => itemOf.has(r.id)).length;
  const slides = data.evidence.flatMap((e) => e.images.map((_p, at) => ({ item: e, at })));
  const move = (by: number) => { if (open) { const i = slides.findIndex((s) => s.item.id === open.item.id && s.at === open.at); const to = slides[i + by]; if (to) setOpen(to); } };
  const index = open ? slides.findIndex((s) => s.item.id === open.item.id && s.at === open.at) : 0;
  const card = (e: EvidenceItem) => (
    <article key={e.id} className="shot">
      {e.images.map((p, i) => (
        <button key={p.file} type="button" className={i ? 'strip' : undefined} onClick={() => show(e, i)} aria-label={`${e.id}, ${p.label.toLowerCase()}: ${e.title}`}>
          <em>{pictureLabel(e, i)}<Maximize2 size={13} aria-hidden /></em><img src={`./screenshots/${p.file}`} alt="" loading="lazy" width={p.width} height={p.height} />
        </button>
      ))}
      <div><h3><Mono>{e.id}</Mono> {e.title}</h3><p><Rich text={e.text} /></p></div>
    </article>
  );
  const item = open?.item; const picture = open && item!.images[open.at];
  return (
    <>
      <Panel title="Platform overview" sub={`${pictures} pictures in total. Names and private addresses in them are aliases or covered.`}>
        <div className="shots">{data.evidence.filter((e) => e.kind === 'overview').map(card)}</div>
      </Panel>
      {GROUPS.map((g) => {
        const own = data.evidence.filter((e) => e.ruleId && ruleOf.get(e.ruleId)!.group === g);
        return <Panel key={g} title={GROUP_LABEL[g]} sub={`${new Set(own.map((e) => e.ruleId)).size} validated rules, each with the alert in Kibana and the events behind it`}><div className="shots">{own.map(card)}</div></Panel>;
      })}
      <Panel title="Evidence register" flush>
        <DataTable label="Evidence register" rows={data.evidence} rowKey={(e) => e.id} pageSize={20} expand={(e) => <RegisterDetail e={e} show={show} />} columns={[
          { key: 'id', header: 'ID', sort: (e) => e.id, cell: (e) => <Mono>{e.id}</Mono> },
          { key: 't', header: 'Item', main: true, sort: (e) => e.title, cell: (e) => <b className="cell-title">{e.title}</b> },
          { key: 's', header: 'Test', sort: (e) => e.scenario, cell: (e) => e.scenario ? <span title={data.scenarios[e.scenario]}><Mono>{e.scenario}</Mono></span> : <Missing why="None linked to this item" /> },
          { key: 'r', header: 'Test run', sort: (e) => e.runId, cell: (e) => e.runId ? <Mono>{e.runId}</Mono> : <Missing why="None linked to this item" /> },
          { key: 'a', header: 'Alert', sort: (e) => e.alertId, cell: (e) => e.alertId ? <a className="mono" href={href('investigations', { alert: e.alertId })}>{e.alertId}</a> : <Missing why="None linked to this item" /> },
          { key: 'd', header: 'Captured', sort: (e) => e.captured, cell: (e) => fmtDay(Date.parse(e.captured)) },
          { key: 'p', header: 'Pictures', cell: (e) => <span className="links">{e.images.map((p, i) => <button key={p.file} type="button" className="link" onClick={() => show(e, i)}>{p.label}</button>)}</span> },
        ]} />
      </Panel>
      <Panel title="Proof of each validated rule" sub={`${pictured} rules with a picture of one alert, ${proven.length - pictured} proven only by a traced alert in a test report`} flush>
        <DataTable label="Proof of each validated rule" rows={proven} rowKey={(r) => r.id} pageSize={12} columns={[
          { key: 'n', header: 'Rule', main: true, sort: (r) => r.name, cell: (r) => <a className="cell-title" href={href('detections', { rule: r.id })}>{shortRule(r.name)}</a> },
          { key: 'p', header: 'Proof', sort: (r) => (itemOf.has(r.id) ? 0 : 1), cell: (r) => (itemOf.has(r.id) ? 'Alert picture and test report' : 'Test report only') },
          { key: 'e', header: 'Picture', sort: (r) => r.evidenceId, cell: (r) => { const e = itemOf.get(r.id); return e ? <button type="button" className="link" onClick={() => show(e)}>{e.id}</button> : <Missing why="No picture was made" />; } },
          { key: 'w', header: 'Run in the picture', sort: (r) => itemOf.get(r.id)?.runId ?? null, cell: (r) => { const e = itemOf.get(r.id); return e ? <Mono>{e.runId}</Mono> : <Missing why="No picture was made" />; } },
          { key: 'd', header: 'Run that decides', sort: (r) => r.resultRun, cell: (r) => <a className="mono" href={href('simulation', { run: r.resultRun! })}>{r.resultRun}</a> },
        ]} />
        <p className="note pad">A rule counts as validated because a test report traces its alert to the test, not because of a picture. A picture shows one alert. Where the two runs differ, the picture is from an earlier test that was traced as well.</p>
      </Panel>
      <Panel title="Sanitised alert records" sub={`${data.records.length} original alert documents, selected from different log sources and rule types.`} flush>
        <DataTable label="Sanitised alert records" rows={data.records} rowKey={(r) => r.id} pageSize={10} expand={(r) => <RecordDetail r={r} />} columns={[
          { key: 'i', header: 'ID', sort: (r) => r.id, cell: (r) => <Mono>{r.id}</Mono> },
          { key: 'n', header: 'Rule', main: true, sort: (r) => ruleOf.get(r.ruleId)!.name, cell: (r) => <b className="cell-title">{shortRule(ruleOf.get(r.ruleId)!.name)}</b> },
          { key: 'v', header: 'Severity', sort: (r) => ruleOf.get(r.ruleId)!.riskScore, cell: (r) => <SeverityTag value={r.severity} /> },
          { key: 't', header: 'Alert raised (UTC)', sort: (r) => r.timestamp, cell: (r) => <Mono>{fmtTime(r.timestamp)}</Mono> },
          { key: 's', header: 'Test', sort: (r) => r.scenario, cell: (r) => <span title={data.scenarios[r.scenario]}><Mono>{r.scenario}</Mono></span> },
          { key: 'e', header: 'Picture', sort: (r) => r.evidenceId, cell: (r) => <button type="button" className="link" onClick={() => show(data.evidence.find((e) => e.id === r.evidenceId)!)}>{r.evidenceId}</button> },
        ]} />
        <p className="note pad">Endpoint identity metadata, infrastructure identifiers and other raw security telemetry are excluded on purpose, as part of responsible evidence handling.</p>
      </Panel>
      <dialog ref={dialog} aria-label={item?.title} className={picture && picture.height > picture.width * 2.5 && item?.kind === 'detection' ? 'portrait' : undefined} onClick={(e) => { if (e.target === dialog.current) dialog.current.close(); }}
        onKeyDown={(e) => { if (e.key === 'ArrowLeft') move(-1); if (e.key === 'ArrowRight') move(1); }}>
        {item && picture && (
          <>
            <header>
              <span><Mono>{item.id}</Mono> {item.title}</span>
              {item.images.length > 1 && <Segmented label="Picture" value={String(open.at)} onChange={(v) => setOpen({ item, at: Number(v) })} options={item.images.map((_p, i): [string, string] => [String(i), pictureLabel(item, i)])} />}
              <button type="button" className="icon-btn" aria-label="Previous picture" disabled={index === 0} onClick={() => move(-1)}><ChevronLeft size={18} /></button>
              <button type="button" className="icon-btn" aria-label="Next picture" disabled={index === slides.length - 1} onClick={() => move(1)}><ChevronRight size={18} /></button>
              <button type="button" className="icon-btn" aria-label="Close" onClick={() => dialog.current?.close()}><X size={18} /></button>
            </header>
            <div className="shot-view">
              <div className="shot-full" tabIndex={0} key={picture.file}><img key={picture.file} src={`./screenshots/${picture.file}`} width={picture.width} height={picture.height} alt={`${picture.label}: ${item.title}. ${item.text.replaceAll('`', '')}`} /></div>
              <Fields items={[['Shows', <Rich key="s" text={item.text} />], ['Does not show', <Rich key="d" text={limitOf(item)} />], ['Validation', item.validation], ...(item.runId ? [['Test run', <Mono key="r">{item.runId}</Mono>]] as [string, React.ReactNode][] : [])]} />
            </div>
          </>
        )}
      </dialog>
    </>
  );
}

function Anonymisation() {
  const rows: [string, string, string][] = [
    ['Private IPv4 addresses', 'Replaced with addresses reserved for documentation', '192.0.2.10'],
    ['Private IPv6 addresses', 'Replaced with addresses reserved for documentation', '2001:db8::/32'],
    ['Private address without a registration', 'One fixed alias, so nothing leaks and the gap is visible', '203.0.113.254'],
    ['Loopback address', 'Kept, because it is the same on every machine and identifies nobody', '127.0.0.1'],
    ['Hostnames', 'Replaced with stable aliases', 'ENDPOINT-01'],
    ['Known accounts and their Windows IDs', 'Replaced with stable aliases', 'USER-01'],
    ['Invented test accounts', 'Replaced with numbered aliases', 'LAB-TEST-USER-09'],
    ['Domain names', 'Replaced', 'DOMAIN-01'],
    ['Passwords and tokens in common formats', 'Removed', '[REDACTED]'],
  ];
  return (
    <>
      <Panel title="How identifiers are handled" sub="Replaced before an event is stored, so rules, alerts and stored events only ever see aliases" flush>
        <TextTable label="How identifiers are handled" head={['Data', 'Treatment', 'Appears as']} rows={rows.map(([a, b, c]) => ({ key: a, cells: [<b className="cell-title">{a}</b>, b, <Mono>{c}</Mono>] }))} />
      </Panel>
      <Panel title="What is preserved">
        <p>The same machine always has the same alias, so links between alerts, rules, endpoints, users and times stay intact. This is pseudonymisation: the private list of aliases could reverse it. That list is not part of this application or the repository.</p>
      </Panel>
      <Panel title="What it does not cover">
        <p>MAC addresses and internal host IDs are not replaced in stored events. They are left out of the published evidence. An account name that nobody registered stays readable, because nothing shows that it is private.</p>
        <p>Automatic checks search the text of every file, including the transcribed text of the pictures. They cannot read the pictures themselves, so each one was also reviewed by eye.</p>
      </Panel>
    </>
  );
}

export function Evidence({ route }: { route: Route }) {
  const { data } = useApp();
  const tab = TABS.some(([t]) => t === route.path[1]) ? route.path[1] : 'architecture';
  return (
    <>
      <PageHead title="Evidence & Reports">How the lab is built, what was tested, and what the evidence can and cannot show.</PageHead>
      <Tabs items={TABS} current={tab} />
      {tab === 'architecture' && <Architecture />}
      {tab === 'validation' && <Matrix />}
      {tab === 'register' && <Register focus={route.params.get('item')} />}
      {tab === 'anonymisation' && <Anonymisation />}
      {tab === 'limitations' && data.limitations.map((l) => <Panel key={l.title} title={l.title}><Doc blocks={l.content} label={l.title} /></Panel>)}
    </>
  );
}
