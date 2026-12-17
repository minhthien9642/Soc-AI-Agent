const paths = {
  overview: <><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></>,
  alerts: <><path d="M12 3 2.8 19a1.3 1.3 0 0 0 1.1 2h16.2a1.3 1.3 0 0 0 1.1-2L12 3Z"/><path d="M12 9v5m0 3v.1"/></>,
  cases: <><path d="M3 7h6l2-3h10v15a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/><path d="M3 9h18"/></>,
  execution: <><rect x="9" y="2" width="6" height="5" rx="1"/><rect x="2" y="17" width="6" height="5" rx="1"/><rect x="16" y="17" width="6" height="5" rx="1"/><path d="M12 7v5M5 17v-5h14v5"/></>,
  assistant: <><path d="M21 11a8.5 8.5 0 0 1-8.5 8.5H8L3 22v-6A8.5 8.5 0 1 1 21 11Z"/><path d="M8 9h8m-8 4h5"/></>,
  responses: <><path d="M12 2 3.5 5v6c0 5 3.7 8.8 8.5 11 4.8-2.2 8.5-6 8.5-11V5L12 2Z"/><path d="m8 12 3 3 5-6"/></>,
  settings: <><path d="m9 3-.7 2.2-2 .9L4.2 5 2 8.8l1.5 1.8v2.8L2 15.2 4.2 19l2.1-1.1 2 .9L9 21h6l.7-2.2 2-.9 2.1 1.1 2.2-3.8-1.5-1.8v-2.8L22 8.8 19.8 5l-2.1 1.1-2-.9L15 3H9Z"/><circle cx="12" cy="12" r="3"/></>,
  menu: <><path d="M4 6h16M4 12h16M4 18h16"/></>,
  globe: <><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></>,
  close: <path d="m6 6 12 12M6 18 18 6"/>,
  moon: <path d="M20.5 14.5A9 9 0 0 1 9.5 3.5a9 9 0 1 0 11 11Z"/>,
  sun: <><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.4 1.4m11.2 11.2L19 19M5 19l1.4-1.4M17.6 6.4 19 5"/></>,
  logout: <><path d="M9 4H4v16h5m5-12 4 4-4 4m-6-4h12"/></>,
  arrow: <path d="m9 5 7 7-7 7"/>,
  copy: <><rect x="8" y="8" width="12" height="13" rx="2"/><path d="M16 8V3H3v13h5"/></>,
  search: <><circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/></>,
  shield: <><path d="M12 2 3.5 5v6c0 5 3.7 8.8 8.5 11 4.8-2.2 8.5-6 8.5-11V5L12 2Z"/><path d="m8.5 12 2.3 2.3 4.7-5"/></>,
};

export default function Icon({ name, size = 18, ...props }) {
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false" {...props}>{paths[name] || paths.overview}</svg>;
}
