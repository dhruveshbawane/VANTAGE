import { useSyncExternalStore } from 'react';
import { ArrowUpRight, Globe, IdCard } from 'lucide-react';
import { Popover } from './Popover';

/** Brand icons from Tabler Icons (MIT), because Lucide has none. */
const Brand = ({ d }: { d: string }) => <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden><path d={d} /></svg>;
const GITHUB = 'M9 19c-4.3 1.4 -4.3 -2.5 -6 -3m12 5v-3.5c0 -1 .1 -1.4 -.5 -2c2.8 -.3 5.5 -1.4 5.5 -6a4.6 4.6 0 0 0 -1.3 -3.2a4.2 4.2 0 0 0 -.1 -3.2s-1.1 -.3 -3.5 1.3a12.3 12.3 0 0 0 -6.2 0c-2.4 -1.6 -3.5 -1.3 -3.5 -1.3a4.2 4.2 0 0 0 -.1 3.2a4.6 4.6 0 0 0 -1.3 3.2c0 4.6 2.7 5.7 5.5 6c-.6 .6 -.6 1.2 -.5 2v3.5';
const LINKEDIN = 'M8 11v5M8 8v.01M12 16v-5M16 16v-3a2 2 0 1 0 -4 0M3 7a4 4 0 0 1 4 -4h10a4 4 0 0 1 4 4v10a4 4 0 0 1 -4 4h-10a4 4 0 0 1 -4 -4l0 -10';

export const SOURCE = 'https://github.com/dhruveshbawane/VANTAGE';
export const CONTACT = [
  ['Portfolio', 'https://dhruveshbawane.vercel.app/', <Globe size={18} aria-hidden />],
  ['GitHub', 'https://github.com/dhruveshbawane', <Brand d={GITHUB} />],
  ['LinkedIn', 'https://www.linkedin.com/in/dhruvesh-bawane/', <Brand d={LINKEDIN} />],
] as const;

const WIDE = '(min-width: 821px)';
const onWide = (changed: () => void) => { const m = window.matchMedia(WIDE); m.addEventListener('change', changed); return () => m.removeEventListener('change', changed); };

/** Floating profile button on every page. It opens with a click or tap, on wide screens also under the pointer or with keyboard focus. */
export function Contact() {
  const wide = useSyncExternalStore(onWide, () => window.matchMedia(WIDE).matches, () => true);
  return (
    <Popover hover={wide} label="Author profile: portfolio, GitHub and LinkedIn" className="contact" panelClass="menu" button={<IdCard size={19} aria-hidden />}>
      {(close) => <>
        <p className="menu-title">Built by Dhruvesh Bawane</p>
        {CONTACT.map(([name, url, icon]) => <a key={name} href={url} target="_blank" rel="noopener noreferrer" onClick={close}>{icon}{name}<ArrowUpRight size={14} className="end" aria-hidden /><span className="sr">, opens in a new tab</span></a>)}
      </>}
    </Popover>
  );
}
