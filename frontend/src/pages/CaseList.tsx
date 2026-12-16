import { useEffect, useState } from 'react'
import { api } from '../api'
import { SeverityBadge, StatusBadge } from '../components/Badge'
import { LabPanel } from '../components/LabPanel'
import { formatTime } from '../format'
import type { CaseSummary } from '../types'

export function CaseList({ open }: { open: (id: string) => void }) {
  const [cases, setCases] = useState<CaseSummary[] | null>(null)
  const [scenarios, setScenarios] = useState<string[]>([])
  const [scenario, setScenario] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function load() {
    setError(null)
    try {
      setCases(await api.listCases())
    } catch (e) {
      setError((e as Error).message)
    }
  }

  useEffect(() => {
    load()
    api.listScenarios().then(s => { setScenarios(s); setScenario(s[0] ?? '') }).catch(() => {})
  }, [])

  async function submit() {
    setBusy(true)
    setError(null)
    try {
      const c = await api.submitScenario(scenario) // runs the agent; can take a few seconds with Gemini
      open(c.case_id)
    } catch (e) {
      setError((e as Error).message)
      setBusy(false)
    }
  }

  const waiting = cases?.filter(c => c.status === 'NEEDS_REVIEW').length ?? 0

  return (
    <>
      <section className="card toolbar">
        <div>
          <h1>Cases</h1>
          <p className="muted">{cases ? `${cases.length} case${cases.length === 1 ? "" : "s"}, ${waiting} waiting for review` : 'Loading...'}</p>
        </div>
        <div className="buttons">
          <select value={scenario} onChange={e => setScenario(e.target.value)} aria-label="Scenario">
            {scenarios.map(s => <option key={s} value={s}>{s}</option>)}
          </select>
          <button onClick={submit} disabled={busy || !scenario}>{busy ? 'Investigating...' : 'Submit scenario alert'}</button>
          <button className="secondary" onClick={load}>Refresh</button>
        </div>
      </section>
      <LabPanel onNewCases={ids => (ids.length === 1 ? open(ids[0]) : load())} />
      {error && <p className="alert bad">{error}</p>}
      {cases && cases.length === 0 && (
        <p className="card muted">No cases yet. Pick a scenario and click "Submit scenario alert".</p>
      )}
      {cases && cases.length > 0 && (
        <table className="card cases">
          <thead>
            <tr><th>Case</th><th>Status</th><th>Severity</th><th>Alert</th><th>User</th><th>Host</th><th>Source IP</th><th>Created (UTC)</th></tr>
          </thead>
          <tbody>
            {cases.map(c => (
              <tr key={c.case_id} onClick={() => open(c.case_id)} className={c.status === 'NEEDS_REVIEW' ? 'attention' : ''}>
                <td><a href={`#/cases/${c.case_id}`}>{c.case_id}</a></td>
                <td><StatusBadge status={c.status} /></td>
                <td><SeverityBadge severity={c.severity} /></td>
                <td>{c.rule_name}</td>
                <td>{c.user ?? '-'}</td>
                <td>{c.host ?? '-'}</td>
                <td><code>{c.source_ip ?? '-'}</code></td>
                <td>{formatTime(c.created_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  )
}
