import { CircleCheck, CircleMinus, CircleX, History } from 'lucide-react';
import { useApp } from '../context';
import { detection, resultState, type ResultState } from '../dataset/selectors';
import type { Execution } from '../dataset/types';
import { href } from '../lib';

const LOOK: Record<ResultState, [typeof CircleCheck, string]> = { complete: [CircleCheck, 'validated'], historical: [History, 'historical'], open: [CircleX, 'unattributed'], blocked: [CircleMinus, 'na'] };
export const StateMark = ({ state, children }: { state: ResultState; children: React.ReactNode }) => {
  const [Icon, look] = LOOK[state];
  return <span className={`status ${look}`}><Icon size={14} aria-hidden />{children}</span>;
};

const RunLinks = ({ ids }: { ids: string[] }) => <>{ids.map((id, i) => <span key={id}>{i > 0 && ' and '}<a className="mono" href={href('simulation', { run: id })}>{id}</a></span>)}</>;

/** What these attacks showed at the time. A miss stays a miss; the second line says whether a later run settled it. Compact: one line only, for a table whose rows open to the details. */
export function DetectionTag({ of, compact }: { of: Execution[]; compact?: boolean }) {
  const { data } = useApp();
  const { tested, alerted } = detection(of);
  const { state, missed, later } = resultState(data, of);
  if (compact && state !== 'open') return <StateMark state={state}>{alerted} of {tested} {tested === 1 ? 'rule' : 'rules'} alerted</StateMark>;
  return (
    <>
      <StateMark state={state}>{state === 'blocked' ? 'Blocked, not run' : `${alerted} of ${tested} ${tested === 1 ? 'rule' : 'rules'} alerted`}</StateMark>
      {state === 'historical' && <span className="muted later">Historical. {missed.length} missed, validated later in <RunLinks ids={later} /></span>}
      {state === 'open' && <span className="muted later">{missed.length} missed, not validated since</span>}
      {state === 'blocked' && later.length > 0 && <span className="muted later">Ran later in <RunLinks ids={later} /></span>}
    </>
  );
}
