// Small line icons (24px grid, 1.75 stroke) drawn inline so the dashboard needs no icon library.
import type { ReactNode } from 'react'

function Svg({ children, size = 18 }: { children: ReactNode; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75"
      strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="icon">{children}</svg>
  )
}

export const Icon = {
  logo: (s?: number) => <Svg size={s}><path d="M12 2.8 4 6v5.6c0 4.6 3.3 8.5 8 9.6 4.7-1.1 8-5 8-9.6V6z" /><path d="M8.5 12.2h2.2l1.2-2.7 1.9 5.2 1.2-2.5h2.4" /></Svg>,
  overview: (s?: number) => <Svg size={s}><rect x="3.5" y="3.5" width="7" height="8" rx="1.5" /><rect x="13.5" y="3.5" width="7" height="5" rx="1.5" /><rect x="13.5" y="11.5" width="7" height="9" rx="1.5" /><rect x="3.5" y="14.5" width="7" height="6" rx="1.5" /></Svg>,
  cases: (s?: number) => <Svg size={s}><path d="M4 7.5h16v11a1.5 1.5 0 0 1-1.5 1.5h-13A1.5 1.5 0 0 1 4 18.5z" /><path d="M9 7.5V5.5A1.5 1.5 0 0 1 10.5 4h3A1.5 1.5 0 0 1 15 5.5v2" /><path d="M4 12.5h16" /></Svg>,
  evaluation: (s?: number) => <Svg size={s}><path d="M4 20h16" /><path d="M7 16.5v-5" /><path d="M12 16.5V7" /><path d="M17 16.5v-8" /></Svg>,
  health: (s?: number) => <Svg size={s}><path d="M3 12h4l2.5-6 4 12 2.5-6h5" /></Svg>,
  report: (s?: number) => <Svg size={s}><path d="M7 3.5h7l4 4v13H7z" /><path d="M14 3.5v4h4" /><path d="M10 12h5M10 15.5h5" /></Svg>,
  arrow: (s?: number) => <Svg size={s}><path d="M5 12h14M13 6l6 6-6 6" /></Svg>,
  back: (s?: number) => <Svg size={s}><path d="M19 12H5M11 6l-6 6 6 6" /></Svg>,
  sun: (s?: number) => <Svg size={s}><circle cx="12" cy="12" r="4" /><path d="M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6 7 7M17 17l1.4 1.4M18.4 5.6 17 7M7 17l-1.4 1.4" /></Svg>,
  moon: (s?: number) => <Svg size={s}><path d="M20 14.2A8.2 8.2 0 0 1 9.8 4 8.2 8.2 0 1 0 20 14.2z" /></Svg>,
  bolt: (s?: number) => <Svg size={s}><path d="M13 3 5 13.5h6L10 21l8-10.5h-6z" /></Svg>,
}
