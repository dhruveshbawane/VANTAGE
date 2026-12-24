import { Fragment } from 'react';
import type { Block, TableBlock } from '../dataset/types';
import { TextTable } from './TextTable';
import { Code, List } from './ui';

/** Text from the project documents with `code` and **bold**. */
export function Rich({ text }: { text: string }) {
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*)/).map((part, i) => (
    <Fragment key={i}>{part.startsWith('`') && part.length > 1 ? <code>{part.slice(1, -1)}</code> : part.startsWith('**') && part.length > 4 ? <b><Rich text={part.slice(2, -2)} /></b> : part}</Fragment>
  ));
}

export const DocTable = ({ table, label }: { table: TableBlock; label: string }) => (
  <TextTable label={label} head={table.head.map((h, i) => <Rich key={i} text={h} />)} rows={table.rows.map((r, i) => ({ key: String(i), cells: r.map((c, j) => <Rich key={j} text={c} />) }))} />
);

export function Doc({ blocks, label }: { blocks: Block[]; label: string }) {
  return (
    <div className="doc">
      {blocks.map((b, i) => {
        if (b.type === 'heading') return <h4 key={i}><Rich text={b.text} /></h4>;
        if (b.type === 'text') return <p key={i}><Rich text={b.text} /></p>;
        if (b.type === 'code') return <Code key={i}>{b.text}</Code>;
        if (b.type === 'list') return <List key={i} items={b.items.map((x, j) => <Rich key={j} text={x} />)} />;
        return <DocTable key={i} table={b} label={label} />;
      })}
    </div>
  );
}
