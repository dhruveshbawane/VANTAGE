import { useApp } from '../context';
import { usersByAlert } from '../dataset/alerts';
import { delay } from '../dataset/selectors';
import type { Alert, Rule, TelemetryEvent } from '../dataset/types';
import { fmtSeconds, fmtTime, href } from '../lib';
import { Code, Fields, Missing, Mono, SeverityTag } from './ui';

/** "192.0.2.10 SIEM" for a known lab machine. */
export function useAddress() {
  const { data } = useApp();
  return (ip: string | null) => { const e = data.endpoints.find((x) => x.address === ip); return ip && <><Mono>{ip}</Mono>{e && <span className="muted"> {e.id}</span>}</>; };
}
const mono = (v: string | null) => (v ? <Mono>{v}</Mono> : <Missing />);
export const cap = (s: string) => s[0].toUpperCase() + s.slice(1);

export function AlertFields({ a, rule }: { a: Alert; rule: Rule }) {
  const { data } = useApp();
  const address = useAddress();
  const user = usersByAlert(data).get(a.id) ?? null;
  const missing = [a.status, a.endpointId, user, a.sourceIp, a.destinationIp].some((v) => !v);
  return <><Fields items={[
    ['@timestamp', mono(fmtTime(a.timestamp))], ['Severity', <SeverityTag key="s" value={rule.severity} />], ['Risk score', mono(String(rule.riskScore))],
    ['Status', a.status ? <>{cap(a.status)} <span className="muted">when the picture was taken</span></> : <Missing key="st" />],
    ['host.name', mono(a.endpointId)], ['user.name', mono(user)],
    ['source.ip', address(a.sourceIp) ?? <Missing key="i" />], ['destination.ip', address(a.destinationIp) ?? <Missing key="d" />],
    ...(a.alertRef ? [['Alert reference', mono(a.alertRef)] as [string, React.ReactNode]] : []),
  ]} />{missing && <p className="note">— The published evidence does not record this value.</p>}</>;
}

export function Origin({ a }: { a: Alert }) {
  const { data } = useApp();
  return (
    <>
      {a.traced
        ? <p>Traced to test <a className="mono" href={href('simulation/scenarios', { scenario: a.scenario! })}>{a.scenario}</a> ({data.scenarios[a.scenario!]}){a.runs.length > 1 && <> in run <span className="mono">{a.tracedIn.join(', ')}</span></>}. {a.sourceEvents === 1 ? 'One stored event of the test is' : `${a.sourceEvents} stored events of the test are`} behind this alert.</p>
        : <p>Not attributed to a test: it was not matched to a recorded test run. The test report lists it as unexpected, which does not say what caused it.</p>}
      <p className="note">Names and addresses are aliases. Listed in {a.runs.map((r, i) => <span key={r}>{i > 0 && ' and '}<a className="mono" href={href('simulation', { run: r })}>{r}</a></span>)}.</p>
    </>
  );
}

export function AlertTimeline({ a, rule }: { a: Alert; rule: Rule }) {
  return (
    <ol className="timeline">
      <li><Mono>{fmtTime(a.eventTime)}</Mono><span>{a.sourceEvents && a.sourceEvents > 1 ? `First of ${a.sourceEvents} source events` : 'Source event'}{a.endpointId && ` on ${a.endpointId}`}</span></li>
      <li className="mark"><Mono>{fmtTime(a.timestamp)}</Mono><span>{cap(rule.severity)}-severity alert raised, {fmtSeconds(delay(a))} later</span></li>
    </ol>
  );
}

/** Fields of the source event, or a plain statement that they are not published. */
export function SourceEvents({ events }: { events: TelemetryEvent[] }) {
  const captured = events.filter((e) => e.basis === 'captured');
  if (!captured.length) return <p className="muted">{events.length ? 'The trace in the test report names this event, but its full fields are not published.' : 'No source event of this alert is published.'}</p>;
  const { 'process.command_line': command, ...fields } = captured[0].fields;
  return (
    <>
      <Fields items={Object.entries(fields).map(([k, v]) => [k, <Mono key={k}>{v}</Mono>])} />
      {command && <Code>{command}</Code>}
      {captured.length > 1 && <p className="note">First of {captured.length} events. The Telemetry Explorer lists all of them.</p>}
    </>
  );
}
