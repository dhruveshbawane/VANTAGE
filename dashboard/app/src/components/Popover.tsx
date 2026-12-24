import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { CircleQuestionMark } from 'lucide-react';

/** Puts a popover next to its button. It opens upwards or to the left where there is more room, and never leaves the screen. */
export function place(el: HTMLElement, by: DOMRect) {
  const { clientWidth: w, clientHeight: h } = document.documentElement;
  const up = by.bottom > h * 0.62; const left = by.left > w / 2;
  Object.assign(el.style, {
    top: up ? 'auto' : `${by.bottom + 6}px`, bottom: up ? `${h - by.top + 6}px` : 'auto',
    left: left ? 'auto' : `${Math.max(8, by.left)}px`, right: left ? `${Math.max(8, w - by.right)}px` : 'auto',
    maxHeight: `${Math.min(460, (up ? by.top : h - by.bottom) - 14)}px`, maxWidth: `${Math.min(340, (left ? by.right : w - by.left) - 8)}px`,
  });
}

/** A fixed popover would lose its button when the page scrolls, so it closes. Scrolling inside it is fine. */
export function useCloseOnScroll(el: React.RefObject<HTMLElement | null>, open: boolean) {
  useEffect(() => {
    if (!open) return;
    const on = (e: Event) => { if (!(e.target instanceof Node && el.current?.contains(e.target))) el.current?.hidePopover(); };
    window.addEventListener('scroll', on, true); window.addEventListener('resize', on);
    return () => { window.removeEventListener('scroll', on, true); window.removeEventListener('resize', on); };
  }, [el, open]);
}

const OPEN_AFTER = 90; const CLOSE_AFTER = 240;
/**
 * Button with a panel in the browser's top layer. Escape and a click outside close it, and focus returns to the button.
 * With `hover` it also opens under a mouse pointer or with keyboard focus. A click then keeps it open, and a tap works as on any button.
 * With `closeOnLeave` it closes when the mouse pointer leaves, also after a click.
 */
export function Popover({ label, button, className = 'icon-btn', panelClass = '', hover, closeOnLeave, children }: {
  label: string; button: ReactNode; className?: string; panelClass?: string; hover?: boolean; closeOnLeave?: boolean; children: ReactNode | ((close: () => void) => ReactNode);
}) {
  const id = useId();
  const trigger = useRef<HTMLButtonElement>(null); const panel = useRef<HTMLDivElement>(null);
  const timer = useRef<number>(undefined); const pinned = useRef(false); const closedAt = useRef(0);
  const [open, setOpen] = useState(false);
  useCloseOnScroll(panel, open);
  useEffect(() => () => clearTimeout(timer.current), []);

  const isOpen = () => !!panel.current?.matches(':popover-open');
  const show = () => { panel.current!.dataset.light = ''; panel.current!.showPopover(); };
  const later = (fn: () => void, ms: number) => { clearTimeout(timer.current); timer.current = window.setTimeout(fn, ms); };
  const enter = (e: React.PointerEvent) => {
    if (!hover || e.pointerType !== 'mouse') return;
    // A menu that was opened with a click stays open: a passing pointer must not close it.
    later(() => { if (!isOpen() && !document.querySelector(':popover-open:not([data-light])')) show(); }, OPEN_AFTER);
  };
  const leave = (e: React.PointerEvent) => { if (hover && e.pointerType === 'mouse') later(() => { if ((closeOnLeave || !pinned.current) && isOpen()) panel.current?.hidePopover(); }, CLOSE_AFTER); };
  const blur = (e: React.FocusEvent) => {
    const to = e.relatedTarget as Node | null;
    if (hover && to && !trigger.current?.contains(to) && !panel.current?.contains(to) && isOpen()) panel.current?.hidePopover();
  };
  return (
    <>
      <button
        ref={trigger} type="button" className={className} popoverTarget={id} aria-expanded={open} aria-label={label} title={hover ? undefined : label}
        onPointerEnter={enter} onPointerLeave={leave} onBlur={blur}
        onFocus={(e) => { if (hover && e.currentTarget.matches(':focus-visible') && Date.now() - closedAt.current > 300 && !isOpen()) show(); }}
        onClick={(e) => { clearTimeout(timer.current); if (hover && isOpen() && !pinned.current) e.preventDefault(); pinned.current = !pinned.current; delete panel.current!.dataset.light; }}
      >{button}</button>
      <div
        ref={panel} id={id} popover="auto" role="group" aria-label={label} className={`popover ${panelClass}`} onPointerEnter={() => clearTimeout(timer.current)} onPointerLeave={leave} onBlur={blur}
        onBeforeToggle={(e) => { if (e.newState === 'open') place(panel.current!, trigger.current!.getBoundingClientRect()); else closedAt.current = Date.now(); /* Before the focus returns to the button, which must not open it again. */ }}
        onToggle={(e) => { setOpen(e.newState === 'open'); if (e.newState === 'closed') { pinned.current = false; closedAt.current = Date.now(); delete panel.current!.dataset.light; } }}
      >{typeof children === 'function' ? children(() => panel.current?.hidePopover()) : children}</div>
    </>
  );
}

/** Short explanation behind a question mark. */
export const HelpTip = ({ about, children }: { about: string; children: ReactNode }) => (
  <Popover hover label={`What does "${about}" mean?`} className="help" panelClass="help-text" button={<CircleQuestionMark size={14} aria-hidden />}>{children}</Popover>
);
