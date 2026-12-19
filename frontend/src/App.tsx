import { useCallback, useEffect, useState } from 'react'
import { type LiveEvent, useLiveConnection, useLiveEvents } from './live'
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

  return (
    <>
      <header>
        <a href="#/" className="brand">CyberTrace</a>
        <nav className="tabs">
          <a href="#/" className={page === 'overview' ? 'on' : ''}>Overview</a>
          <a href="#/cases" className={page === 'cases' || page === 'report' ? 'on' : ''}>Cases</a>
          <a href="#/evaluation" className={page === 'evaluation' ? 'on' : ''}>Evaluation</a>
          <a href="#/health" className={page === 'health' ? 'on' : ''}>Health</a>
        </nav>
        <span className="muted tagline">AI incident investigation with human approval</span>
        <span className="live muted" title="Live updates from the backend">
          <span className={`dot ${live ? 'on' : ''}`} /> {live ? 'Live' : 'Not live (reconnecting)'}
        </span>
      </header>
      <main>
        {page === 'overview' ? <OverviewPage /> : page === 'evaluation' ? <EvaluationPage /> : page === 'health' ? <HealthPage />
          : page === 'report' && caseId ? <ReportPage id={caseId} /> : caseId
          ? <CaseDetail id={caseId} back={() => { window.location.hash = '#/cases' }} />
          : <CaseList open={id => { window.location.hash = `#/cases/${id}` }} />}
      </main>
      <div className="toast" aria-live="polite">
        {notices.map(n => <a key={n.key} href={`#/cases/${n.id}`}>{n.text}</a>)}
      </div>
    </>
  )
}
