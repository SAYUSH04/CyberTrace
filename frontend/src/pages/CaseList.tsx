import { useCallback, useEffect, useMemo, useState } from 'react'
import { api } from '../api'
import { SeverityBadge, StatusBadge } from '../components/Badge'
import { LabPanel } from '../components/LabPanel'
import { MonitorPanel } from '../components/MonitorPanel'
import { type LiveEvent, throttle, useLiveEvents } from '../live'
import { formatTime } from '../format'
import { ORIGIN_LABEL, OriginTabs, useOrigin } from '../origin'
import type { CaseSummary } from '../types'

export function CaseList({ open }: { open: (id: string) => void }) {
  const origin = useOrigin()
  const [all, setCases] = useState<CaseSummary[] | null>(null)
  const cases = useMemo(() => all && all.filter(c => !origin || c.origin === origin), [all, origin])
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
  // Day 20: filters
  const [fStatus, setFStatus] = useState(new URLSearchParams(window.location.hash.split('?')[1] ?? '').get('status') ?? '')
  const [fSeverity, setFSeverity] = useState('')
  const [fText, setFText] = useState('')
  const statuses = [...new Set(cases?.map(c => c.status) ?? [])].sort()
  const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'unknown']
  const shown = (cases ?? []).filter(c => (!fStatus || c.status === fStatus) && (!fSeverity || c.severity === fSeverity)
    && (!fText || `${c.rule_name} ${c.user ?? ''} ${c.host ?? ''} ${c.source_ip ?? ''} ${c.response ?? ''}`.toLowerCase().includes(fText.toLowerCase())))

  return (
    <>
      <section className="page-head">
        <div>
          <h1>Cases</h1>
          <p className="muted">{cases ? `${cases.length} case${cases.length === 1 ? "" : "s"}, ${waiting} waiting for review` : 'Loading...'}</p>
        </div>
        <div className="buttons">
          <OriginTabs />
          {scenarios.length > 0 && <><select value={scenario} onChange={e => setScenario(e.target.value)} aria-label="Scenario">
            {scenarios.map(s => <option key={s} value={s}>{s}</option>)}
          </select>
          <button onClick={submit} disabled={busy || !scenario}>{busy ? 'Investigating...' : 'Submit scenario alert'}</button></>}
                  </div>
      </section>
      <MonitorPanel />
      <LabPanel onNewCases={ids => (ids.length === 1 ? open(ids[0]) : load())} />
      {error && <p className="alert bad">{error}</p>}
      {cases && cases.length === 0 && (
        <p className="card muted">{origin === 'real' ? 'No cases from real computers yet. The live monitor opens one when it sees something suspicious.' : 'No cases here yet.'}
          {all && all.length > 0 && ` ${all.length} other case${all.length === 1 ? '' : 's'} under Attack lab, Practice or All.`}</p>
      )}
      {cases && cases.length > 0 && (
        <div className="filters">
          <select value={fStatus} onChange={e => setFStatus(e.target.value)} aria-label="Status">
            <option value="">All statuses</option>
            {statuses.map(s => <option key={s} value={s}>{s.replace('_', ' ')} ({cases.filter(c => c.status === s).length})</option>)}
          </select>
          <select value={fSeverity} onChange={e => setFSeverity(e.target.value)} aria-label="Severity">
            <option value="">All severities</option>
            {SEVERITIES.filter(v => cases.some(c => c.severity === v)).map(v => <option key={v} value={v}>{v} ({cases.filter(c => c.severity === v).length})</option>)}
          </select>
          <input placeholder="Search alert, user, host, IP, response" value={fText} onChange={e => setFText(e.target.value)} />
          <span className="muted small">{shown.length} of {cases.length} shown</span>
        </div>
      )}
      {cases && cases.length > 0 && (
        <table className="card cases">
          <thead>
            <tr><th>Case</th><th>Status</th><th>Severity</th><th>Alert</th><th>User</th><th>Host</th><th>Source IP</th><th>Response</th><th>Created (UTC)</th></tr>
          </thead>
          <tbody>
            {shown.map(c => (
              <tr key={c.case_id} onClick={() => open(c.case_id)} className={[`sev-row sev-${c.severity}`, c.status === 'NEEDS_REVIEW' ? 'attention' : '', changed.has(c.case_id) ? 'flash' : ''].join(' ')}>
                <td className="nowrap"><a className="mono" href={`#/cases/${c.case_id}`}>{c.case_id}</a></td>
                <td><StatusBadge status={c.status} /></td>
                <td><SeverityBadge severity={c.severity} /></td>
                <td className="strong">{c.rule_name}{!origin && <div className="muted small">{ORIGIN_LABEL[c.origin]}</div>}</td>
                <td>{c.user ?? '-'}</td>
                <td>{c.host ?? '-'}</td>
                <td><code>{c.source_ip ?? '-'}</code></td>
                <td>{c.response ? <code>{c.response}</code> : '-'}{c.outcome && <div className="muted small">{c.outcome}</div>}</td>
                <td className="nowrap mono muted" title={formatTime(c.created_at)}>{formatTime(c.created_at).slice(5)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  )
}
