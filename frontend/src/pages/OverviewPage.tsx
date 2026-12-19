// Day 26: the landing page: what is happening now, in numbers and charts. Updates live.
import { useCallback, useEffect, useMemo, useState } from 'react'
import { api } from '../api'
import { Columns, HBars } from '../components/Charts'
import { MetricsBar } from '../components/MetricsBar'
import { throttle, useLiveEvents } from '../live'
import type { Overview } from '../types'

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'unknown']
const STATUSES = ['NEEDS_REVIEW', 'ANALYSING', 'ESCALATED', 'APPROVED', 'ACTION_EXECUTED', 'CLOSED', 'REJECTED', 'FAILED', 'RECEIVED']

function Kpi({ label, value, href, tone }: { label: string; value: number; href?: string; tone?: string }) {
  const body = <><div className="muted small">{label}</div><div className={`value ${tone ?? ''}`}>{value}</div></>
  return href ? <a className="tile kpi" href={href}>{body}</a> : <div className="tile kpi">{body}</div>
}

export function OverviewPage() {
  const [d, setD] = useState<Overview | null>(null)
  const [error, setError] = useState<string | null>(null)
  const load = useCallback(() => { api.overview().then(x => { setD(x); setError(null) }).catch(e => setError(String(e.message ?? e))) }, [])
  useEffect(() => { load() }, [load])
  const reload = useMemo(() => throttle(load, 1000), [load])
  useLiveEvents(useCallback(() => reload(), [reload]))
  if (error) return <div className="alert bad">{error}</div>
  if (!d) return <p className="muted">Loading…</p>
  const hours = d.last_24h.map(h => {
    const t = new Date(h.hour)
    const label = `${String(t.getUTCHours()).padStart(2, '0')}:00`
    return { label, value: h.cases, tip: `${label}-${String((t.getUTCHours() + 1) % 24).padStart(2, '0')}:00 UTC: ${h.cases} case${h.cases === 1 ? '' : 's'}` }
  })
  const pick = (rec: Record<string, number>, order: string[]) => order.filter(k => rec[k]).map(k => ({ label: k, value: rec[k] }))
  return (
    <>
      <div className="toolbar"><h1>Overview</h1><a href="#/cases">All cases →</a></div>
      <section className="kpis">
        <Kpi label="Waiting for review" value={d.needs_review} href="#/cases?status=NEEDS_REVIEW" tone={d.needs_review ? 'warn' : ''} />
        <Kpi label="Open cases" value={d.open} href="#/cases" />
        <Kpi label="Open, high or critical" value={d.critical_or_high} tone={d.critical_or_high ? 'bad' : ''} />
        <Kpi label="Threats contained" value={d.contained} tone="good" />
        <Kpi label="All cases" value={d.cases} />
      </section>
      <MetricsBar />
      <section className="card">
        <h2>Cases opened, last 24 hours <span className="muted small">(UTC, by hour)</span></h2>
        <Columns data={hours} />
        <div className="axis small muted"><span>{hours[0]?.label}</span><span>{hours[12]?.label}</span><span>now</span></div>
      </section>
      <div className="grid3">
        <section className="card"><h2>By severity</h2><HBars data={pick(d.by_severity, SEVERITIES)} /></section>
        <section className="card"><h2>By status</h2><HBars data={pick(d.by_status, STATUSES)} render={s => s.replace('_', ' ').toLowerCase()} /></section>
        <section className="card"><h2>By source</h2><HBars data={Object.entries(d.by_source).map(([label, value]) => ({ label, value }))} /></section>
      </div>
      <div className="grid3">
        <section className="card"><h2>Top attacking IPs</h2><HBars data={d.top_ips.map(([label, value]) => ({ label, value }))} render={l => <code>{l}</code>} /></section>
        <section className="card"><h2>Most targeted hosts</h2><HBars data={d.top_hosts.map(([label, value]) => ({ label, value }))} /></section>
        <section className="card"><h2>Top ATT&amp;CK techniques</h2>
          <HBars data={d.top_techniques.map(t => ({ label: `${t.id} ${t.name}`, value: t.cases }))}
            render={l => <a href={`https://attack.mitre.org/techniques/${l.split(' ')[0].replace('.', '/')}/`} target="_blank" rel="noreferrer">{l}</a>} /></section>
      </div>
    </>
  )
}
