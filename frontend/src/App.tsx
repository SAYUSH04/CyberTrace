import { useCallback, useEffect, useMemo, useState } from 'react'
import { api } from './api'
import { Icon } from './components/Icons'
import { ThemeToggle } from './components/ThemeToggle'
import { type LiveEvent, throttle, useLiveConnection, useLiveEvents } from './live'
import { useOrigin } from './origin'
import { CaseDetail } from './pages/CaseDetail'
import { CaseList } from './pages/CaseList'
import { EvaluationPage } from './pages/EvaluationPage'
import { HealthPage } from './pages/HealthPage'
import { OverviewPage } from './pages/OverviewPage'
import { ReportPage } from './pages/ReportPage'

// Tiny hash router: #/ overview, #/cases list, #/cases/<id> one case, #/cases/<id>/report its printable
// report, #/evaluation the numbers, #/health the readiness checks.
type Page = 'overview' | 'cases' | 'evaluation' | 'health' | 'report'
function currentPage(): Page {
  const h = window.location.hash
  if (h.startsWith('#/evaluation')) return 'evaluation'
  if (h.startsWith('#/health')) return 'health'
  if (/^#\/cases\/[^/?]+\/report/.test(h)) return 'report'
  if (h.startsWith('#/cases')) return 'cases'
  return 'overview'
}
function currentCaseId(): string | null {
  const m = window.location.hash.match(/^#\/cases\/([^/?]+)/)
  return m ? decodeURIComponent(m[1]) : null
}

function useClock() {
  const [t, setT] = useState(() => new Date())
  useEffect(() => { const i = setInterval(() => setT(new Date()), 1000); return () => clearInterval(i) }, [])
  return t.toISOString().slice(11, 19)
}

export default function App() {
  const [caseId, setCaseId] = useState(currentCaseId())
  const [page, setPage] = useState(currentPage())
  const live = useLiveConnection()
  const [notices, setNotices] = useState<{ key: number; id: string; text: string }[]>([])

  // Day 18: a pop-up when the monitor opens a case or a report becomes ready for review.
  useLiveEvents(useCallback((e: LiveEvent) => {
    if (!e.case_id) return
    const text = e.type === 'new_case' ? `New case ${e.case_id} from ${e.source}: investigating...`
      : e.type === 'case' && e.status === 'NEEDS_REVIEW' ? `${e.case_id} is ready for review` : null
    if (!text) return
    const key = e.seq ?? Date.now()
    setNotices(n => [...n.filter(x => x.id !== e.case_id), { key, id: e.case_id!, text }].slice(-4))
    setTimeout(() => setNotices(n => n.filter(x => x.key !== key)), 8000)
  }, []))

  useEffect(() => {
    const onHash = () => { setCaseId(currentCaseId()); setPage(currentPage()); window.scrollTo(0, 0) }
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  // The sidebar's "waiting for review" count and the clock in the top bar.
  const origin = useOrigin()
  const [queue, setQueue] = useState<number | null>(null)
  const loadQueue = useCallback(() => { api.overview(origin).then(o => setQueue(o.needs_review)).catch(() => setQueue(null)) }, [origin])
  useEffect(() => { loadQueue() }, [loadQueue])
  const reloadQueue = useMemo(() => throttle(loadQueue, 1000), [loadQueue])
  useLiveEvents(useCallback(() => reloadQueue(), [reloadQueue]))
  const now = useClock()

  const nav = [
    { key: 'overview', href: '#/', label: 'Overview', icon: Icon.overview(), on: page === 'overview' },
    { key: 'cases', href: '#/cases', label: 'Cases', icon: Icon.cases(), on: page === 'cases' || page === 'report', count: queue },
    { key: 'evaluation', href: '#/evaluation', label: 'Evaluation', icon: Icon.evaluation(), on: page === 'evaluation' },
    { key: 'health', href: '#/health', label: 'System health', icon: Icon.health(), on: page === 'health' },
  ]
  const title = page === 'report' ? 'Incident report' : page === 'cases' && caseId ? 'Case investigation' : nav.find(n => n.on)?.label

  return (
    <div className={`shell page-${page}`}>
      <aside className="sidebar">
        <a href="#/" className="brand">
          <span className="brand-mark">{Icon.logo(20)}</span>
          <span><span className="brand-name">CyberTrace</span><span className="brand-sub">Security operations</span></span>
        </a>
        <nav className="side-nav" aria-label="Main">
          <span className="nav-group">Monitor</span>
          {nav.slice(0, 2).map(n => (
            <a key={n.key} href={n.href} className={n.on ? 'on' : ''} aria-current={n.on ? 'page' : undefined}>
              {n.icon}<span>{n.label}</span>{!!n.count && <span className="count" title="Waiting for review">{n.count}</span>}
            </a>
          ))}
          <span className="nav-group">Assurance</span>
          {nav.slice(2).map(n => (
            <a key={n.key} href={n.href} className={n.on ? 'on' : ''} aria-current={n.on ? 'page' : undefined}>{n.icon}<span>{n.label}</span></a>
          ))}
        </nav>
        <div className="side-foot">
          <div className={`conn ${live ? 'up' : 'down'}`} title="Live updates from the backend">
            <span className="dot" />{live ? 'Live stream connected' : 'Reconnecting…'}
          </div>
          <p>AI investigation, human approval. Every action is reviewed before it runs.</p>
        </div>
      </aside>
      <div className="workspace">
        <header className="topbar">
          <div className="crumbs"><span className="muted">CyberTrace</span><span className="sep">/</span><strong>{title}</strong>
            {page === 'cases' && caseId && <><span className="sep">/</span><code>{caseId}</code></>}</div>
          <div className="top-right">
            {!!queue && <a className="queue-chip" href="#/cases?status=NEEDS_REVIEW"><span className="pulse" />{queue} waiting for review</a>}
            <span className="clock" title="All times are UTC, to match the logs">{now} UTC</span>
            <ThemeToggle />
          </div>
        </header>
        <main>
          {page === 'overview' ? <OverviewPage /> : page === 'evaluation' ? <EvaluationPage /> : page === 'health' ? <HealthPage />
            : page === 'report' && caseId ? <ReportPage id={caseId} /> : caseId
            ? <CaseDetail id={caseId} back={() => { window.location.hash = '#/cases' }} />
            : <CaseList open={id => { window.location.hash = `#/cases/${id}` }} />}
        </main>
      </div>
      <div className="toast" aria-live="polite">
        {notices.map(n => <a key={n.key} href={`#/cases/${n.id}`}>{Icon.bolt(16)}<span>{n.text}</span></a>)}
      </div>
    </div>
  )
}
