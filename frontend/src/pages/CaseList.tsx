import { useCallback, useEffect, useMemo, useState } from 'react'
import { api } from '../api'
import { SeverityBadge, StatusBadge } from '../components/Badge'
import { LabPanel } from '../components/LabPanel'
import { MetricsBar } from '../components/MetricsBar'
import { MonitorPanel } from '../components/MonitorPanel'
import { type LiveEvent, throttle, useLiveEvents } from '../live'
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

  // Day 18: the list updates itself when any case changes, and briefly highlights the changed rows.
  const [changed, setChanged] = useState<Set<string>>(new Set())
  const reload = useMemo(() => throttle(() => { load() }, 500), [])
  useLiveEvents(useCallback((e: LiveEvent) => {
    if (e.type !== 'case' && e.type !== 'new_case') return
    if (e.case_id) {
      const id = e.case_id
      setChanged(s => new Set(s).add(id))
      setTimeout(() => setChanged(s => { const n = new Set(s); n.delete(id); return n }), 2000)
    }
    reload()
  }, [reload]))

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
                  </div>
      </section>
      <MetricsBar />
      <MonitorPanel />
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
              <tr key={c.case_id} onClick={() => open(c.case_id)} className={[c.status === 'NEEDS_REVIEW' ? 'attention' : '', changed.has(c.case_id) ? 'flash' : ''].join(' ')}>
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
