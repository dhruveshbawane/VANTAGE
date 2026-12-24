import { useEffect, useId, useRef, type ReactNode } from 'react';
import { Check as CheckIcon, CircleCheck, CircleDashed, CircleMinus, Minus, X } from 'lucide-react';
import type { Basis, Result, Severity } from '../dataset/types';
import type { Check } from '../dataset/selectors';
import { BASIS_LABEL, RESULT_HELP, RESULT_LABEL } from '../lib';

export function Panel({ title, sub, actions, children, flush, className = '' }: {
  title?: ReactNode; sub?: ReactNode; actions?: ReactNode; children: ReactNode; flush?: boolean; className?: string;
}) {
  return (
    <section className={`panel ${className}`}>
      {title && (
        <header className="panel-head">
          <div><h2>{title}</h2>{sub && <p>{sub}</p>}</div>
          {actions && <div className="panel-actions">{actions}</div>}
        </header>
      )}
      <div className={flush ? 'panel-body flush' : 'panel-body'}>{children}</div>
    </section>
  );
}

export function PageHead({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="page-head"><h1>{title}</h1>{children && <p>{children}</p>}</div>;
}

export const SeverityTag = ({ value }: { value: Severity }) => (
  <span className="sev"><i className={`sev-mark ${value}`} aria-hidden />{value[0].toUpperCase() + value.slice(1)}</span>
);

const STATUS_ICON = { PASS: CircleCheck, PARTIAL: CircleDashed, 'NOT APPLICABLE': CircleMinus };
const STATUS_CLASS = { PASS: 'validated', PARTIAL: 'partial', 'NOT APPLICABLE': 'na' };
export function StatusTag({ value }: { value: Result }) {
  const Icon = STATUS_ICON[value];
  return <span className={`status ${STATUS_CLASS[value]}`} title={RESULT_HELP[value]}><Icon size={14} aria-hidden />{RESULT_LABEL[value]}</span>;
}

const CHECK = { yes: [CheckIcon, 'yes', 'Yes'], partial: [Minus, 'mid', 'Partly'], no: [X, 'no', 'No'], na: [Minus, 'na', 'N/A'] } as const;
export function CheckMark({ value, partial }: { value: Check; partial?: string }) {
  const [Icon, cls, label] = CHECK[value];
  return <span className={`check ${cls}`}><Icon size={14} aria-hidden />{value === 'partial' && partial ? partial : label}</span>;
}

export const BasisTag = ({ value }: { value: Basis }) => <span className={`tag ${value}`}>{BASIS_LABEL[value]}</span>;

export const Mono = ({ children }: { children: ReactNode }) => <span className="mono">{children}</span>;
/** A value that the evidence does not contain. Shown as a dash; the reason is in the tooltip and is read out by screen readers. */
export const Missing = ({ why = 'Not recorded' }: { why?: string }) => <span className="none" title={why}><span aria-hidden>—</span><span className="sr">{why}</span></span>;
/** A known "none", which is not the same as a missing value. */
export const None = ({ children }: { children: ReactNode }) => <span className="none">{children}</span>;

export function Fields({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="fields">
      {items.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v === null || v === '' ? <Missing why="Not captured" /> : v}</dd></div>)}
    </dl>
  );
}

export function Select({ label, value, onChange, options, active }: {
  active?: boolean; label: string; value: string; onChange: (v: string) => void; options: [string, string][];
}) {
  const id = useId();
  return (
    <div className={active ? 'select active' : 'select'}>
      <label htmlFor={id}>{label}</label>
      <select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
        {options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
      </select>
    </div>
  );
}

export function Segmented<T extends string>({ label, value, onChange, options }: {
  label: string; value: T; onChange: (v: T) => void; options: [T, string][];
}) {
  return (
    <div className="segmented" role="group" aria-label={label}>
      {options.map(([v, l]) => <button key={v} type="button" aria-pressed={v === value} onClick={() => onChange(v)}>{l}</button>)}
    </div>
  );
}

export function Tabs({ items, current }: { items: [string, string, string][]; current: string }) {
  // On a phone the row scrolls sideways, so the current tab is brought into view.
  const row = useRef<HTMLElement>(null);
  useEffect(() => { const el = row.current; const tab = el?.querySelector<HTMLElement>('[aria-current]'); if (el && tab) el.scrollLeft = tab.offsetLeft - el.offsetLeft - 48; }, [current]);
  return (
    <nav ref={row} className="tabs" aria-label="Section">
      {items.map(([id, label, url]) => <a key={id} href={url} aria-current={id === current ? 'page' : undefined}>{label}</a>)}
    </nav>
  );
}

export const Code = ({ children }: { children: string }) => <pre className="code" tabIndex={0}><code>{children}</code></pre>;
export const List = ({ items }: { items: ReactNode[] }) => <ul className="list">{items.map((x, i) => <li key={i}>{x}</li>)}</ul>;
