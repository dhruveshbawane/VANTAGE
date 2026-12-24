import { useEffect, useMemo, useRef, useState } from 'react';
import { Activity, Check, ChevronLeft, ChevronRight, Compass, Database, FileCheck2, LayoutDashboard, Menu, Palette, Route, ShieldCheck, TriangleAlert, X } from 'lucide-react';
import type { Dataset } from './dataset/types';
import type { Scope } from './dataset/selectors';
import { loadEvidence } from './dataset/source';
import { AppContext } from './context';
import { href, remember, runLabel, THEMES, useRoute, useTheme } from './lib';
import { Mark } from './components/Brand';
import { SNAPSHOT_TEXT, SNAPSHOT_TITLE } from './disclaimer';
import { Contact, ContactLinks } from './components/Contact';
import { GlobalSearch } from './components/GlobalSearch';
import { Popover } from './components/Popover';
import { Select } from './components/ui';
import { Alerts } from './views/Alerts';
import { Overview } from './views/Overview';
import { Detections } from './views/Detections';
import { Investigations } from './views/Investigations';
import { Simulation } from './views/Simulation';
import { Telemetry } from './views/Telemetry';
import { Evidence } from './views/Evidence';

const NAV = [
  { group: 'Monitor', pages: [
    { id: 'alerts', label: 'Alerts', icon: TriangleAlert, view: Alerts },
    { id: 'overview', label: 'Overview', icon: LayoutDashboard, view: Overview },
    { id: 'investigations', label: 'Investigations', icon: Compass, view: Investigations },
  ] },
  { group: 'Detect', pages: [
    { id: 'detections', label: 'Detection Centre', icon: ShieldCheck, view: Detections },
    { id: 'simulation', label: 'Adversary Simulation', icon: Route, view: Simulation },
  ] },
  { group: 'Evidence', pages: [
    { id: 'telemetry', label: 'Telemetry Explorer', icon: Activity, view: Telemetry },
    { id: 'evidence', label: 'Evidence & Reports', icon: FileCheck2, view: Evidence },
  ] },
];
const PAGES = NAV.flatMap((g) => g.pages);

function ThemePicker() {
  const [theme, setTheme] = useTheme();
  return (
    <Popover hover closeOnLeave label="Theme" panelClass="menu" button={<Palette size={17} aria-hidden />}>
      {(close) => <>
        <p className="menu-title">Theme</p>
        {THEMES.map(([id, name, about]) => (
          <button key={id} type="button" aria-pressed={theme === id} onClick={() => { setTheme(id); close(); }}>
            <span className={`swatch ${id}`} aria-hidden><i /><i /></span><span>{name}<small>{about}</small></span>{theme === id && <Check size={15} className="end" aria-hidden />}
          </button>
        ))}
      </>}
    </Popover>
  );
}

/** Names of the icons while the sidebar is collapsed, and of the collapse button always. One label moves to the item under the pointer or with the keyboard focus. */
function useIconLabel(compact: boolean) {
  const [tip, setTip] = useState<{ text: string; top: number; left: number } | null>(null);
  const show = (e: React.SyntheticEvent<HTMLElement>, text: string) => { const r = e.currentTarget.getBoundingClientRect(); setTip({ text, top: r.top + r.height / 2, left: r.right + 10 }); };
  const hide = () => setTip(null);
  return {
    bind: (text: string, on = compact) => (on ? { onPointerEnter: (e: React.PointerEvent<HTMLElement>) => { if (e.pointerType === 'mouse') show(e, text); }, onPointerLeave: hide, onFocus: (e: React.FocusEvent<HTMLElement>) => { if (e.currentTarget.matches(':focus-visible')) show(e, text); }, onBlur: hide } : {}),
    hide,
    label: tip && <span className="icon-label" style={{ top: tip.top, left: tip.left }} aria-hidden>{tip.text}</span>,
  };
}

const DRAWER = '(max-width: 820px)';

export function App() {
  const [data, error] = useMemo<[Dataset | null, string]>(() => { try { return [loadEvidence(), '']; } catch (e) { return [null, (e as Error).message]; } }, []);
  const [scope, setScope] = useState<Scope>('all');
  const [menu, setMenu] = useState(false);
  const [compact, setCompact] = useState(() => document.documentElement.dataset.sidebar === 'compact');
  const route = useRoute();
  const drawer = useRef<HTMLElement>(null); const opener = useRef<HTMLButtonElement>(null);
  const { bind, hide, label } = useIconLabel(compact);
  const page = PAGES.find((n) => n.id === route.path[0]) ?? PAGES[0];
  const key = route.path.join('/');

  useEffect(() => setMenu(false), [route]);
  useEffect(() => { window.scrollTo(0, 0); }, [key]); // Braces: newer browsers return a promise here, which React would take for a cleanup function.
  useEffect(() => {
    if (!menu) return;
    // The drawer takes the focus and holds the page still. Both go back when it closes, also when the window becomes wide.
    const close = () => setMenu(false);
    const on = (e: KeyboardEvent) => { if (e.key === 'Escape' && !document.querySelector(':popover-open')) close(); };
    const size = window.matchMedia(DRAWER); const from = opener.current;
    drawer.current?.querySelector<HTMLElement>('.menu-close')?.focus();
    document.documentElement.classList.add('locked');
    window.addEventListener('keydown', on); size.addEventListener('change', close);
    return () => { document.documentElement.classList.remove('locked'); window.removeEventListener('keydown', on); size.removeEventListener('change', close); from?.focus({ preventScroll: true }); };
  }, [menu]);
  const resize = () => {
    const next = compact ? 'full' : 'compact';
    document.documentElement.dataset.sidebar = next; remember('vantage-sidebar', next); setCompact(!compact);
  };

  if (!data) return <div className="splash" role="alert"><b>The dataset could not be loaded.</b><p>{error}</p></div>;

  const View = page.view;
  const Toggle = compact ? ChevronRight : ChevronLeft; const toggleLabel = compact ? 'Expand sidebar' : 'Collapse sidebar';
  const scopes: [string, string][] = [['all', 'All stored alerts'], ...data.runs.map((r): [string, string] => [r.id, `Test run ${runLabel(r)}`])];
  return (
    <AppContext value={{ data, scope, setScope }}>
      <div className="app">
        <a className="skip" href="#main" onClick={(e) => { e.preventDefault(); document.getElementById('main')?.focus(); }}>Skip to content</a>
        <aside ref={drawer} id="sidebar" className={menu ? 'sidebar open' : 'sidebar'}>
          <div className="brand">
            <a href={href('alerts')} aria-label="VANTAGE, go to Alerts"><Mark /><span className="full">VANTAGE</span></a>
            <button type="button" className="icon-btn menu-close" aria-label="Close menu" onClick={() => setMenu(false)}><X size={18} /></button>
          </div>
          <button type="button" className="side-toggle" aria-label={toggleLabel} aria-expanded={!compact} aria-controls="sidebar" {...bind(toggleLabel, true)} onClick={() => { hide(); resize(); }}><Toggle size={16} aria-hidden /></button>
          <nav aria-label="Main">
            {NAV.map((g) => (
              <div key={g.group} role="group" aria-label={g.group}>
                <p className="nav-group" aria-hidden><span className="full">{g.group}</span></p>
                {g.pages.map((n) => (
                  <a key={n.id} href={href(n.id)} aria-label={n.label} {...bind(n.label)} onClick={() => setMenu(false)} aria-current={n.id === page.id ? 'page' : undefined}><n.icon size={18} aria-hidden /><span className="full">{n.label}</span></a>
                ))}
              </div>
            ))}
          </nav>
          <div className="sidebar-foot">
            <Popover hover label={SNAPSHOT_TITLE} className="foot-btn" panelClass="help-text" button={<><Database size={18} aria-hidden /><span className="full">Stored evidence<small>Offline snapshot</small></span></>}>
              <b>{SNAPSHOT_TITLE}</b><br />{SNAPSHOT_TEXT}
            </Popover>
          </div>
          {label}
        </aside>
        {menu && <div className="scrim" onClick={() => setMenu(false)} />}
        <div className="main" inert={menu}>
          <header className="topbar">
            <button ref={opener} type="button" className="icon-btn menu-open" aria-label="Open menu" aria-expanded={menu} aria-controls="sidebar" onClick={() => setMenu(true)}><Menu size={20} /></button>
            <GlobalSearch />
            <Select label="Alerts from" value={scope} onChange={setScope} options={scopes} />
            <ThemePicker />
          </header>
          <div className="scope-row"><Select label="Alerts from" value={scope} onChange={setScope} options={scopes} /></div>
          <main id="main" tabIndex={-1} key={page.id}><View route={route} /></main>
          <ContactLinks />
        </div>
        <Contact />
      </div>
    </AppContext>
  );
}
