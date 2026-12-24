import { Fragment, useEffect, useRef, useState, type ReactNode } from 'react';
import { ArrowDown, ArrowUp, ChevronRight, ChevronsUpDown } from 'lucide-react';
import { Pages } from './Pages';
import { HelpTip } from './Popover';
import { useNarrow } from './TextTable';
import { Select } from './ui';

export interface Column<T> {
  key: string; header: string; cell: (row: T) => ReactNode;
  /** Return null for missing values: they always sort last. */
  sort?: (row: T) => string | number | null;
  align?: 'right';
  /** Heading of the card on a narrow screen. Without it the first column is the heading. */
  main?: boolean;
  /** Explains the column behind a question mark. */
  help?: string;
}

interface Props<T> {
  label: string; rows: T[]; columns: Column<T>[]; rowKey: (row: T) => string;
  initialSort?: { key: string; desc: boolean }; pageSize?: number;
  expand?: (row: T) => ReactNode; focusKey?: string | null; empty?: ReactNode;
  /** Opens a row somewhere else than below it. The row also needs a button for the keyboard. */
  onRow?: (row: T) => void; activeKey?: string | null; pageSizes?: number[];
  /** Back to the first page when this changes, for example with the filters. */
  resetKey?: string;
}

export function sortRows<T>(rows: T[], get: (r: T) => string | number | null, desc: boolean): T[] {
  return [...rows].sort((a, b) => {
    const x = get(a); const y = get(b);
    if (x === y) return 0;
    if (x === null) return 1;
    if (y === null) return -1;
    const c = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), 'en', { numeric: true });
    return desc ? -c : c;
  });
}

const CARDS_PER_PAGE = 10;

/** Sortable table with pages. Where it is too narrow for its columns, every row becomes a card with the same fields, sorting and details. */
export function DataTable<T>({ label, rows, columns, rowKey, initialSort, pageSize: firstSize = 15, expand, focusKey, empty, onRow, activeKey, pageSizes, resetKey }: Props<T>) {
  const [sort, setSort] = useState(initialSort);
  const [page, setPage] = useState(0);
  const [box, cards] = useNarrow(columns.length > 6 ? 800 : columns.length * 125);
  const [chosen, setChosen] = useState<number | null>(null);
  const pageSize = chosen ?? (cards ? Math.min(firstSize, CARDS_PER_PAGE) : firstSize);
  const main = columns.find((c) => c.main) ?? columns[0];
  const [open, setOpen] = useState<Set<string>>(() => new Set(focusKey ? [focusKey] : []));
  const focusRow = useRef<HTMLTableRowElement>(null);

  const by = columns.find((c) => c.key === sort?.key)?.sort;
  const sorted = by ? sortRows(rows, by, sort!.desc) : rows;
  const pages = Math.max(1, Math.ceil(sorted.length / pageSize));
  const current = Math.min(page, pages - 1);
  const visible = sorted.slice(current * pageSize, (current + 1) * pageSize);

  useEffect(() => setPage(0), [resetKey]);

  // A deep link opens its row, moves to its page and scrolls to it.
  useEffect(() => {
    if (!focusKey) return;
    const i = sorted.findIndex((r) => rowKey(r) === focusKey);
    if (i < 0) return;
    setPage(Math.floor(i / pageSize));
    setOpen((o) => new Set(o).add(focusKey));
    requestAnimationFrame(() => focusRow.current?.scrollIntoView({ block: 'center' }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusKey, cards]);

  const toggle = (k: string) => setOpen((o) => { const n = new Set(o); if (!n.delete(k)) n.add(k); return n; });
  if (!rows.length) return <div className="empty">{empty ?? 'No records match these filters.'}</div>;

  return (
    <>
      {cards && columns.some((c) => c.sort) && rows.length > 1 && (
        <div className="card-sort">
          <Select label="Sort by" value={sort?.key ?? ''} onChange={(key) => { setSort({ key, desc: sort?.desc ?? false }); setPage(0); }} options={[...(sort ? [] : [['', 'Default order'] as [string, string]]), ...columns.filter((c) => c.sort).map((c): [string, string] => [c.key, c.header])]} />
          {sort && <button type="button" className="btn" onClick={() => { setSort({ ...sort, desc: !sort.desc }); setPage(0); }}>{sort.desc ? <ArrowDown size={15} aria-hidden /> : <ArrowUp size={15} aria-hidden />}{sort.desc ? 'Descending' : 'Ascending'}</button>}
        </div>
      )}
      <div ref={box} className={cards ? 'table-wrap cards' : 'table-wrap'} tabIndex={0} role="region" aria-label={label}>
        <table role="table">
          <thead role="rowgroup">
            <tr role="row">
              {expand && <th role="columnheader" className="expander"><span className="sr">Details</span></th>}
              {columns.map((c) => {
                const active = sort?.key === c.key;
                const Icon = !active ? ChevronsUpDown : sort.desc ? ArrowDown : ArrowUp;
                return (
                  <th key={c.key} role="columnheader" className={c.align} aria-sort={active ? (sort.desc ? 'descending' : 'ascending') : undefined}>
                    {c.sort
                      ? <button type="button" className={active ? 'sort active' : 'sort'} onClick={() => { setSort({ key: c.key, desc: active ? !sort.desc : false }); setPage(0); }}>{c.header}<Icon size={12} aria-hidden /></button>
                      : c.header}
                    {c.help && <HelpTip about={c.header}>{c.help}</HelpTip>}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody role="rowgroup">
            {visible.map((r) => {
              const k = rowKey(r);
              const isOpen = !!expand && open.has(k);
              return (
                <Fragment key={k}>
                  <tr
                    role="row" ref={k === focusKey ? focusRow : undefined}
                    className={`${expand || onRow ? 'clickable' : ''} ${isOpen || (activeKey && k === activeKey) ? 'open' : ''}`}
                    onClick={expand || onRow ? (e) => { if (!(e.target as HTMLElement).closest('a,button') && !window.getSelection()?.toString()) { if (onRow) onRow(r); else toggle(k); } } : undefined}
                  >
                    {expand && (
                      <td role="cell" className="expander">
                        <button type="button" aria-expanded={isOpen} aria-label={`Details for ${k}`} onClick={() => toggle(k)}><ChevronRight size={16} /></button>
                      </td>
                    )}
                    {columns.map((c) => <td key={c.key} role="cell" className={`${c.align ?? ''} ${c === main ? 'main-cell' : ''}`.trim() || undefined}>{cards && c !== main && <span className="cell-label">{c.header}{c.help && <HelpTip about={c.header}>{c.help}</HelpTip>}</span>}{c.cell(r)}</td>)}
                  </tr>
                  {isOpen && <tr role="row" className="detail"><td role="cell" colSpan={columns.length + 1}><div className="detail-inner">{expand(r)}</div></td></tr>}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
      <footer className="pager">
        <span>{current * pageSize + 1}-{Math.min(sorted.length, (current + 1) * pageSize)} of {sorted.length}</span>
        {pageSizes && sorted.length > CARDS_PER_PAGE && <Select label="Rows" value={String(pageSize)} onChange={(v) => { setChosen(Number(v)); setPage(0); }} options={[...new Set([...pageSizes, pageSize])].sort((a, b) => a - b).map((n): [string, string] => [String(n), String(n)])} />}
        <Pages label={label} pages={pages} at={current} go={setPage} />
      </footer>
    </>
  );
}
