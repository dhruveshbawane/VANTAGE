import { useCallback, useEffect, useState } from 'react';
import type { Basis, EventCategory, Platform, Result, RuleGroup, Run, Severity } from './dataset/types';

/** 2026-12-19 17:23:32.513 (UTC) */
export const fmtTime = (iso: string | null, ms = true) =>
  iso ? iso.slice(0, 10) + ' ' + iso.slice(11, ms ? 23 : 19) : '';
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
export const fmtDay = (t: number) => { const d = new Date(t); return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]}`; };
export const fmtHour = (t: number) => new Date(t).toISOString().slice(11, 16);
export const fmtSeconds = (s: number) => `${Math.floor(s / 60)}m ${String(Math.round(s % 60)).padStart(2, '0')}s`;
export const runLabel = (r: Run) => `${r.id}, ${r.full ? 'full campaign' : 'single test'}`;
export const shortRule = (name: string) => name.replace(/^VANTAGE /, '');

export const RESULT_LABEL: Record<Result, string> = { PASS: 'PASS / Validated', PARTIAL: 'PARTIAL / Evidence incomplete', 'NOT APPLICABLE': 'NOT APPLICABLE' };
export const RESULT_HELP: Record<Result, string> = {
  PASS: 'A test on a real lab machine, its stored event and a scheduled alert were traced to each other.',
  PARTIAL: 'The logic works with invented events. The live test is missing or not sufficient.',
  'NOT APPLICABLE': 'The lab does not have the system that the rule watches.',
};
export const GROUP_LABEL: Record<RuleGroup, string> = { core: 'Core rules', web: 'Web attacks', ids: 'Network IDS' };
export const CATEGORY_LABEL: Record<EventCategory, string> = {
  'windows-security': 'Windows Security', 'windows-system': 'Windows System', sysmon: 'Sysmon', powershell: 'PowerShell', iis: 'IIS web server',
  'linux-auth': 'Linux authentication', 'linux-system': 'Linux system', network: 'Network IDS',
};
export const BASIS_LABEL: Record<Basis, string> = { captured: 'Captured event', traced: 'Test report' };
export const PLATFORM_LABEL: Record<Platform, string> = { windows: 'Windows', linux: 'Linux', network: 'Network' };

export const SEV_COLOR: Record<Severity, string> = { low: 'var(--sev-low)', medium: 'var(--sev-medium)', high: 'var(--sev-high)', critical: 'var(--sev-critical)' };

export interface Route { path: string[]; params: URLSearchParams }
const parse = (): Route => {
  const [p, q] = window.location.hash.replace(/^#\/?/, '').split('?');
  const path = p.split('/').filter(Boolean).map((s) => { try { return decodeURIComponent(s); } catch { return s; } });
  const params = new URLSearchParams(q);
  // The alert list used to be part of Investigations. Links to its filters still work.
  if (path.join() === 'investigations' && (params.has('rule') || params.has('endpoint'))) path[0] = 'alerts';
  return { path, params };
};
export const href = (path: string, params?: Record<string, string>) => {
  const q = params ? new URLSearchParams(params).toString() : '';
  return `#/${path}${q ? `?${q}` : ''}`;
};
export function useRoute(): Route {
  const [route, setRoute] = useState(parse);
  useEffect(() => {
    const on = () => setRoute(parse());
    window.addEventListener('hashchange', on);
    return () => window.removeEventListener('hashchange', on);
  }, []);
  return route;
}

/** Keeps a display preference in this browser. */
export const remember = (key: string, value: string) => { try { localStorage.setItem(key, value); } catch { /* not persisted */ } };

export type Theme = 'dark' | 'console' | 'light';
export const THEMES: [Theme, string, string][] = [['dark', 'VANTAGE Dark', 'Blue slate, the default'], ['console', 'Console Dark', 'Near black with teal'], ['light', 'Light', 'White and cool grey']];
export function useTheme(): [Theme, (t: Theme) => void] {
  const [theme, setTheme] = useState<Theme>(() => THEMES.find(([t]) => t === document.documentElement.dataset.theme)?.[0] ?? 'dark');
  const choose = useCallback((next: Theme) => { document.documentElement.dataset.theme = next; remember('vantage-theme', next); setTheme(next); }, []);
  return [theme, choose];
}
