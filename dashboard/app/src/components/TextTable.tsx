import { useCallback, useState, type ReactNode } from 'react';

/** True while the element is narrower than the limit. Measured on the table itself, so it also works in half-width panels. */
export function useNarrow(limit: number) {
  const [narrow, setNarrow] = useState(false);
  const box = useCallback((el: HTMLDivElement | null) => {
    if (!el) return;
    const check = (w: number) => { if (w) setNarrow(w < limit); };
    check(el.clientWidth);
    const ro = new ResizeObserver(([e]) => check(e.contentRect.width));
    ro.observe(el);
    return () => ro.disconnect();
  }, [limit]);
  return [box, narrow] as const;
}

/** Table for text and links. Where it is narrow, every row becomes a card with the column names in it. */
export function TextTable({ label, head, rows, plain, limit = 620 }: { label: string; head: ReactNode[]; rows: { key: string; cells: ReactNode[] }[]; plain?: boolean; limit?: number }) {
  const [box, cards] = useNarrow(limit);
  return (
    <div ref={box} className={`table-wrap ${plain ? '' : 'doc-table'} ${cards ? 'cards' : ''}`} tabIndex={0} role="region" aria-label={label}>
      <table role="table">
        <thead role="rowgroup"><tr role="row">{head.map((h, i) => <th key={i} role="columnheader">{h}</th>)}</tr></thead>
        <tbody role="rowgroup">{rows.map((r) => (
          <tr key={r.key} role="row">{r.cells.map((c, i) => <td key={i} role="cell" className={i ? undefined : 'main-cell'}>{cards && i > 0 && <span className="cell-label" aria-hidden>{head[i]}</span>}{c}</td>)}</tr>
        ))}</tbody>
      </table>
    </div>
  );
}
