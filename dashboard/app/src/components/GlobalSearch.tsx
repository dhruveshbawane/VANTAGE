import { useEffect, useMemo, useRef, useState } from 'react';
import { Search } from 'lucide-react';
import { useApp } from '../context';
import { fmtTime, href, shortRule } from '../lib';

interface Hit { id: string; kind: string; title: string; meta: string; url: string; text: string }

export function GlobalSearch() {
  const { data } = useApp();
  const [q, setQ] = useState('');
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const input = useRef<HTMLInputElement>(null);

  const index = useMemo<Hit[]>(() => {
    const rule = new Map(data.rules.map((r) => [r.id, shortRule(r.name)]));
    return [
      ...data.rules.map((r) => ({ id: r.id, kind: 'Rule', title: shortRule(r.name), meta: r.techniques.map((t) => t.id).join(', '), url: href('detections', { rule: r.id }), text: `${r.name} ${r.result} ${r.techniques.map((t) => `${t.id} ${t.name}`).join(' ')} ${r.source}` })),
      ...data.attacks.map((a) => ({ id: a.id, kind: 'Scenario', title: `${a.id}  ${a.title}`, meta: 'Simulation', url: href('simulation/scenarios', { scenario: a.id }), text: `${a.id} ${a.title} adversary simulation attack scenario` })),
      ...data.runs.map((r) => ({ id: r.id, kind: 'Run', title: r.id, meta: r.full ? 'Full campaign' : 'Single test', url: href('simulation', { run: r.id }), text: `${r.id} campaign run test run adversary simulation` })),
      ...data.investigations.map((i) => ({ id: i.id, kind: 'Case', title: i.title, meta: i.id, url: href(`investigations/cases/${i.id}`), text: `${i.id} ${i.title}` })),
      ...data.endpoints.map((e) => ({ id: e.id, kind: 'Endpoint', title: e.id, meta: e.os, url: href('alerts', { endpoint: e.id }), text: `${e.id} ${e.role} ${e.os} ${e.address}` })),
      ...data.machines.filter((m) => m.id.includes('KALI')).map((m) => ({ id: m.id, kind: 'Operator', title: m.id, meta: 'Kali Linux', url: href('simulation/scenarios', { scenario: m.tests[0] }), text: `${m.id} ${m.role} ${m.address}` })),
      ...data.evidence.map((e) => ({ id: e.id, kind: 'Evidence', title: e.title, meta: e.id, url: href('evidence/register', { item: e.id }), text: `${e.id} ${e.title} ${e.text}` })),
      ...data.alerts.map((a) => ({ id: a.id, kind: 'Alert', title: `${a.id}  ${rule.get(a.ruleId)}`, meta: fmtTime(a.timestamp, false), url: href('investigations', { alert: a.id }), text: `${a.id} ${rule.get(a.ruleId)} ${a.endpointId ?? ''} ${a.sourceIp ?? ''} ${a.destinationIp ?? ''} ${a.scenario ?? ''}` })),
    ];
  }, [data]);

  const terms = q.toLowerCase().split(/\s+/).filter(Boolean);
  const hits = terms.length ? index.filter((h) => terms.every((t) => h.text.toLowerCase().includes(t))).slice(0, 9) : [];

  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); input.current?.focus(); input.current?.select(); }
    };
    window.addEventListener('keydown', on);
    return () => window.removeEventListener('keydown', on);
  }, []);

  const go = (h?: Hit) => { if (!h) return; window.location.hash = h.url; setOpen(false); setQ(''); input.current?.blur(); };

  return (
    <div className="search" onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) setOpen(false); }}>
      <Search size={15} aria-hidden />
      <input
        ref={input} value={q} placeholder="Search rules, alerts, cases, evidence" aria-label="Search everything"
        role="combobox" aria-expanded={open && terms.length > 0} aria-controls="search-results" aria-autocomplete="list"
        aria-activedescendant={open && hits[active] ? `hit-${active}` : undefined}
        onFocus={() => setOpen(true)} onChange={(e) => { setQ(e.target.value); setActive(0); setOpen(true); }}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') { e.preventDefault(); setActive((a) => Math.min(a + 1, hits.length - 1)); }
          if (e.key === 'ArrowUp') { e.preventDefault(); setActive((a) => Math.max(a - 1, 0)); }
          if (e.key === 'Enter') go(hits[active]);
          if (e.key === 'Escape') { setOpen(false); input.current?.blur(); }
        }}
      />
      <kbd>Ctrl K</kbd>
      {open && terms.length > 0 && (
        <ul id="search-results" role="listbox" aria-label="Results">
          {hits.map((h, i) => (
            <li key={h.kind + h.id} id={`hit-${i}`} role="option" aria-selected={i === active} onMouseEnter={() => setActive(i)} onMouseDown={(e) => { e.preventDefault(); go(h); }}>
              <span className="hit-kind">{h.kind}</span><span className="hit-title">{h.title}</span><span className="hit-meta">{h.meta}</span>
            </li>
          ))}
          {!hits.length && <li className="hit-none">No matches</li>}
        </ul>
      )}
    </div>
  );
}
