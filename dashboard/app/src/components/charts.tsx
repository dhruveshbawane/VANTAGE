import { useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { Segmented } from './ui';

export interface Series { key: string; label: string; color: string }
export interface Bucket { id: string; axis: string; title: string; values: Record<string, number> }

const niceMax = (n: number) => {
  if (n <= 4) return 4;
  const p = 10 ** Math.floor(Math.log10(n));
  return [1, 2, 4, 5, 10].map((m) => m * p).find((x) => x >= n)!;
};

/** With `onPick` every entry is a button that filters for its series, or clears that filter. */
export function Legend({ series, picked, onPick }: { series: Series[]; picked?: string; onPick?: (key: string) => void }) {
  return <ul className="legend">{series.map((s) => (
    <li key={s.key}>{onPick
      ? <button type="button" aria-pressed={picked === s.key} className={picked && picked !== s.key ? 'dim' : undefined} onClick={() => onPick(s.key)}><i style={{ background: s.color }} aria-hidden />{s.label}</button>
      : <><i style={{ background: s.color }} aria-hidden />{s.label}</>}</li>
  ))}</ul>;
}

/** Stacked columns with hover details and an equivalent table view. */
export function ColumnChart({ label, series, buckets, height = 214, note, controls, onSelect, selected, picked, onPick }: {
  label: string; series: Series[]; buckets: Bucket[]; height?: number; note?: ReactNode; controls?: ReactNode; onSelect?: (bucketId: string) => void;
  /** Columns that belong to the current selection. The others are dimmed. */
  selected?: (bucketId: string) => boolean; picked?: string; onPick?: (series: string) => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(720);
  const [hover, setHover] = useState<number | null>(null);
  const [view, setView] = useState<'chart' | 'table'>('chart');

  useLayoutEffect(() => {
    if (!box.current) return;
    setWidth(Math.max(240, box.current.clientWidth));
    const ro = new ResizeObserver(([e]) => setWidth(Math.max(240, e.contentRect.width)));
    ro.observe(box.current);
    return () => ro.disconnect();
  }, [view]);

  const total = (b: Bucket) => series.reduce((n, s) => n + (b.values[s.key] ?? 0), 0);
  const max = niceMax(Math.max(0, ...buckets.map(total)));
  const left = 30; const top = 8; const bottom = 24;
  const plotH = height - top - bottom;
  const band = (width - left) / Math.max(1, buckets.length);
  const barW = Math.min(24, Math.max(2, band - 2));
  // Label a column when it has axis text and the previous label is far enough away.
  const labelled = new Set<number>();
  let lastLabel = -Infinity;
  buckets.forEach((b, i) => { if (b.axis && (i - lastLabel) * band >= 48) { labelled.add(i); lastLabel = i; } });
  const y = (v: number) => top + plotH - (v / max) * plotH;
  const h = hover !== null ? buckets[hover] : null;

  return (
    <div className="chart">
      <div className="chart-bar">
        <Legend series={series} picked={picked} onPick={onPick} />
        <div className="chart-controls">
          {controls}
          <Segmented label={`${label} view`} value={view} onChange={setView} options={[['chart', 'Chart'], ['table', 'Table']]} />
        </div>
      </div>
      {view === 'table' ? (
        <div className="table-wrap chart-table" tabIndex={0} role="region" aria-label={label}>
          <table>
            <thead><tr><th>Period (UTC)</th>{series.map((s) => <th key={s.key} className="right">{s.label}</th>)}<th className="right">Total</th></tr></thead>
            <tbody>
              {buckets.filter((b) => total(b) > 0).map((b) => (
                <tr key={b.id}><td className="mono">{onSelect ? <button type="button" className="link" aria-pressed={selected?.(b.id)} onClick={() => onSelect(b.id)}>{b.title}</button> : b.title}</td>{series.map((s) => <td key={s.key} className="right mono">{b.values[s.key] ?? 0}</td>)}<td className="right mono">{total(b)}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="plot" ref={box} onMouseLeave={() => setHover(null)}>
          <svg width={width} height={height} role="img" aria-label={`${label}. Use the table view for exact values${onSelect ? ' and to select a period' : ''}.`}>
            {[0, max / 2, max].map((v) => (
              <g key={v}>
                <line x1={left} x2={width} y1={y(v)} y2={y(v)} className={v === 0 ? 'axis' : 'grid'} />
                <text x={left - 6} y={y(v) + 4} textAnchor="end">{v}</text>
              </g>
            ))}
            {buckets.map((b, i) => {
              const x = left + i * band + (band - barW) / 2;
              const shown = series.filter((s) => b.values[s.key] > 0);
              let acc = 0;
              return (
                <g key={b.id}>
                  {shown.map((s, j) => {
                    const y1 = y(acc); acc += b.values[s.key]; const y0 = y(acc);
                    const last = j === shown.length - 1;
                    const hgt = Math.max(1, y1 - y0 - (j > 0 ? 2 : 0));
                    const r = last ? Math.min(3, barW / 2, hgt) : 0;
                    return <path key={s.key} className="bar" fill={s.color} opacity={(selected && !selected(b.id)) || (hover !== null && hover !== i) ? (hover === i ? 0.7 : 0.35) : 1}
                      d={`M${x},${y0 + hgt}V${y0 + r}Q${x},${y0} ${x + r},${y0}H${x + barW - r}Q${x + barW},${y0} ${x + barW},${y0 + r}V${y0 + hgt}Z`} />;
                  })}
                  {labelled.has(i) && <text x={Math.min(left + i * band + band / 2, width - 16)} y={height - 6} textAnchor="middle">{b.axis}</text>}
                  <rect x={left + i * band} y={top} width={band} height={plotH} fill="transparent" className={onSelect && total(b) ? 'pick' : undefined} onMouseEnter={() => setHover(i)} onClick={onSelect && total(b) ? () => onSelect(b.id) : undefined} />
                </g>
              );
            })}
          </svg>
          {h && (
            <div className="tip" style={{ left: Math.min(Math.max(left + (hover! + 0.5) * band, 90), width - 90) }}>
              <b>{h.title}</b>
              {total(h) === 0 ? <span>No records</span> : series.filter((s) => h.values[s.key] > 0).map((s) => (
                <span key={s.key}><i style={{ background: s.color }} />{s.label}<em>{h.values[s.key]}</em></span>
              ))}
            </div>
          )}
        </div>
      )}
      {note && <p className="note">{note}</p>}
    </div>
  );
}

/** One whole split into parts, with the exact values listed underneath. With `onPick` the bar and the names are controls. */
export function PartsBar({ label, parts, picked, onPick }: { label: string; picked?: string; onPick?: (key: string) => void; parts: { key: string; label: ReactNode; value: number; color: string }[] }) {
  const total = parts.reduce((n, p) => n + p.value, 0);
  return (
    <div className="parts">
      <div className="parts-bar" role="img" aria-label={label}>
        {parts.filter((p) => p.value > 0).map((p) => <i key={p.key} className={`${picked && picked !== p.key ? 'dim' : ''} ${onPick ? 'pick' : ''}`} style={{ flexGrow: p.value, background: p.color }} onClick={onPick && (() => onPick(p.key))} />)}
      </div>
      <table>
        <tbody>
          {parts.map((p) => (
            <tr key={p.key} className={picked && picked !== p.key ? 'dim' : undefined}>
              <th scope="row">{onPick
                ? <button type="button" className="part" aria-pressed={picked === p.key} onClick={() => onPick(p.key)}><i style={{ background: p.color }} aria-hidden />{p.label}</button>
                : <><i style={{ background: p.color }} aria-hidden />{p.label}</>}</th>
              <td className="right mono">{p.value}</td>
              <td className="right mono muted">{total ? `${((p.value / total) * 100).toFixed(1)}%` : '0%'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Outline of a ring segment. Angles in turns, starting at the top. */
const ring = (from: number, to: number, outer: number, inner: number) => {
  const p = (turn: number, r: number) => `${(60 + r * Math.sin(turn * 2 * Math.PI)).toFixed(2)},${(60 - r * Math.cos(turn * 2 * Math.PI)).toFixed(2)}`;
  const big = to - from > 0.5 ? 1 : 0;
  return `M${p(from, outer)}A${outer},${outer} 0 ${big} 1 ${p(to, outer)}L${p(to, inner)}A${inner},${inner} 0 ${big} 0 ${p(from, inner)}Z`;
};

/** Ring with a number in the middle. The list next to it has the exact values and the same controls for the keyboard. */
export function Donut({ label, center, parts, picked, onPick }: { label: string; center: number; parts: { key: string; label: string; value: number; color: string }[]; picked?: string; onPick?: (key: string) => void }) {
  const shown = parts.filter((p) => p.value > 0); const total = shown.reduce((n, p) => n + p.value, 0); const gap = shown.length > 1 ? 0.004 : 0;
  let at = 0;
  return (
    <svg className="donut" viewBox="0 0 120 120" role="img" aria-label={label}>
      {shown.map((p) => {
        const from = at; at += p.value / total;
        const props = { fill: p.color, className: `${onPick ? 'pick' : ''} ${picked && picked !== p.key ? 'dim' : ''}`, onClick: onPick && (() => onPick(p.key)) };
        const tip = <title>{`${p.label}: ${p.value}, ${((p.value / total) * 100).toFixed(1)}%`}</title>;
        // A full circle has no start and end, so it is drawn as two halves.
        return <path key={p.key} {...props} d={shown.length === 1 ? ring(0, 0.5, 56, 42) + ring(0.5, 1, 56, 42) : ring(from + gap, Math.max(from + gap + 0.004, at - gap), 56, 42)}>{tip}</path>;
      })}
      <text x="60" y="62" textAnchor="middle" className="donut-total">{center}</text><text x="60" y="77" textAnchor="middle">{center === 1 ? 'alert' : 'alerts'}</text>
    </svg>
  );
}

export const Meter = ({ value, max, color = 'var(--c-accent-fill)' }: { value: number; max: number; color?: string }) => (
  <span className="meter" aria-hidden><i style={{ width: `${max ? (value / max) * 100 : 0}%`, background: color }} /></span>
);
