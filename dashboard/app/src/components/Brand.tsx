/** VANTAGE mark: an open hexagon is the monitored lab, the centre is the sensor, the dot in the opening is a detection. public/favicon.svg has the same shapes; a test compares them. */
export const Mark = ({ size = 24 }: { size?: number }) => (
  <svg viewBox="0 0 32 32" width={size} height={size} fill="none" aria-hidden>
    <path d="M16 3 4.7 9.5v13L16 29l11.3-6.5V15" stroke="var(--accent)" strokeWidth="3.6" strokeLinejoin="round" strokeLinecap="round" />
    <circle cx="16" cy="16" r="5" fill="var(--accent)" />
    <circle cx="24.6" cy="7" r="3.8" fill="currentColor" />
  </svg>
);
