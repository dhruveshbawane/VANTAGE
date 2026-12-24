import { ChevronLeft, ChevronRight } from 'lucide-react';

/** First, last and the pages around the current one. Null stands for a gap. */
export function pageNumbers(pages: number, at: number): (number | null)[] {
  if (pages <= 5) return Array.from({ length: pages }, (_x, i) => i);
  const keep = [...new Set([0, at - 1, at, at + 1, pages - 1])].filter((i) => i >= 0 && i < pages).sort((a, b) => a - b);
  return keep.flatMap((n, i) => (i && n - keep[i - 1] > 1 ? [n - keep[i - 1] === 2 ? n - 1 : null, n] : [n]));
}

export function Pages({ label, pages, at, go }: { label: string; pages: number; at: number; go: (page: number) => void }) {
  if (pages < 2) return null;
  return (
    <nav className="pages" aria-label={`${label}, pages`}>
      <button type="button" className="icon-btn" aria-label="Previous page" disabled={at === 0} onClick={() => go(at - 1)}><ChevronLeft size={17} /></button>
      {pageNumbers(pages, at).map((n, i) => n === null
        ? <span key={`gap${i}`} aria-hidden>...</span>
        : <button key={n} type="button" className="page" aria-label={`Page ${n + 1}`} aria-current={n === at ? 'page' : undefined} onClick={() => go(n)}>{n + 1}</button>)}
      <button type="button" className="icon-btn" aria-label="Next page" disabled={at === pages - 1} onClick={() => go(at + 1)}><ChevronRight size={17} /></button>
    </nav>
  );
}
