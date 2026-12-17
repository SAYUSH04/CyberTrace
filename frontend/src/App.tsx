import { useEffect, useState } from 'react'
import { CaseDetail } from './pages/CaseDetail'
import { CaseList } from './pages/CaseList'

// Tiny hash router: #/ is the case list, #/cases/<id> is one case.
function currentCaseId(): string | null {
  const m = window.location.hash.match(/^#\/cases\/(.+)$/)
  return m ? decodeURIComponent(m[1]) : null
}

export default function App() {
  const [caseId, setCaseId] = useState(currentCaseId())

  useEffect(() => {
    const onHash = () => { setCaseId(currentCaseId()); window.scrollTo(0, 0) }
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  return (
    <>
      <header>
        <a href="#/" className="brand">CyberTrace</a>
        <span className="muted">AI investigation with human approval &middot; single agent · simulated scenarios and a real Docker lab</span>
      </header>
      <main>
        {caseId
          ? <CaseDetail id={caseId} back={() => { window.location.hash = '#/' }} />
          : <CaseList open={id => { window.location.hash = `#/cases/${id}` }} />}
      </main>
    </>
  )
}
