// Day 26: the landing page: what is happening now, in numbers and charts. Updates live.
import { useCallback, useEffect, useMemo, useState } from 'react'
import { api } from '../api'
import { SEVERITY_COLOR, SeverityBadge, StatusBadge } from '../components/Badge'
import { Columns, HBars } from '../components/Charts'
import { Icon } from '../components/Icons'
import { LiveEventsCard } from '../components/LiveEventsCard'
import { MetricsBar } from '../components/MetricsBar'
import { throttle, useLiveEvents } from '../live'
import { formatTime } from '../format'
import { OriginTabs, useOrigin } from '../origin'
import type { CaseSummary, Overview } from '../types'

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'unknown']
const STATUSES = ['NEEDS_REVIEW', 'ANALYSING', 'ESCALATED', 'APPROVED', 'ACTION_EXECUTED', 'CLOSED', 'REJECTED', 'FAILED', 'RECEIVED']

function Kpi({ label, value, href, tone, sub }: { label: string; value: number; href?: string; tone?: string; sub: string }) {
  const body = <><div className="kpi-label">{label}</div><div className={`value ${tone ?? ''}`}>{value}</div><div className="kpi-sub">{sub}</div></>
  return href ? <a className={`tile kpi ${tone ?? ''}`} href={href}>{body}</a> : <div className={`tile kpi ${tone ?? ''}`}>{body}</div>
}

export function OverviewPage() {
  const origin = useOrigin()
  const [d, setD] = useState<Overview | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [cases, setCases] = useState<CaseSummary[]>([])
  const load = useCallback(() => {
    api.overview(origin).then(x => { setD(x); setError(null) }).catch(e => setError(String(e.message ?? e)))
    api.listCases().then(all => setCases(all.filter(c => !origin || c.origin === origin))).catch(() => {})
  }, [origin])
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
  const queue = cases.filter(c => c.status === 'NEEDS_REVIEW')
  const recent = [...cases].sort((a, b) => b.created_at.localeCompare(a.created_at)).slice(0, 8)
  const open = (id: string) => { window.location.hash = `#/cases/${id}` }
  return (
    <>
      <div className="page-head">
        <div><h1>Security overview</h1><p className="muted">What CyberTrace is seeing right now. Updates live as cases open and close.</p></div>
        <OriginTabs />
        <a className="button-link" href="#/cases">Open the case queue {Icon.arrow(16)}</a>
      </div>
      <section className="kpis">
        <Kpi label="Waiting for review" value={d.needs_review} href="#/cases?status=NEEDS_REVIEW" tone={d.needs_review ? 'warn' : ''} sub="AI report ready, needs a human" />
        <Kpi label="Open cases" value={d.open} href="#/cases" sub="not yet closed" />
        <Kpi label="Open, high or critical" value={d.critical_or_high} tone={d.critical_or_high ? 'bad' : ''} sub="highest priority" />
        <Kpi label="Threats contained" value={d.contained} tone="good" sub="approved action carried out" />
        <Kpi label="All cases" value={d.cases} sub="since the database was reset" />
      </section>
      <div className="split">
        <section className="card">
          <h2>Cases opened, last 24 hours <span className="muted small">UTC, by hour</span></h2>
          <Columns data={hours} height={250} />
          <div className="axis small muted"><span>{hours[0]?.label}</span><span>{hours[12]?.label}</span><span>now</span></div>
        </section>
        <section className="card queue">
          <h2>Review queue <span className="muted small">{queue.length ? `${queue.length} waiting` : 'empty'}</span></h2>
          {queue.length ? <ul className="feed">
            {queue.slice(0, 5).map(c => (
              <li key={c.case_id} className={`sev-row sev-${c.severity}`} onClick={() => open(c.case_id)}>
                <div className="feed-main"><a href={`#/cases/${c.case_id}`}>{c.rule_name}</a>
                  <span className="muted small">{[c.user, c.host, c.source_ip].filter(Boolean).join(' · ')}</span></div>
                <SeverityBadge severity={c.severity} />
              </li>
            ))}
          </ul> : <p className="muted">Nothing is waiting for a decision.</p>}
        </section>
      </div>
      <LiveEventsCard />
      <MetricsBar />
      <div className="grid3">
        <section className="card"><h2>By severity</h2><HBars data={pick(d.by_severity, SEVERITIES).map(x => ({ ...x, color: SEVERITY_COLOR[x.label] }))} /></section>
        <section className="card"><h2>By status</h2><HBars data={pick(d.by_status, STATUSES)} render={s => s.replace('_', ' ').toLowerCase()} /></section>
        <section className="card"><h2>By source</h2><HBars data={Object.entries(d.by_source).map(([label, value]) => ({ label, value }))} /></section>
      </div>
      <div className="grid3">
        <section className="card"><h2>Top attacking IPs</h2><HBars color="var(--chart-2)" data={d.top_ips.map(([label, value]) => ({ label, value }))} render={l => <code>{l}</code>} /></section>
        <section className="card"><h2>Most targeted hosts</h2><HBars data={d.top_hosts.map(([label, value]) => ({ label, value }))} /></section>
        <section className="card"><h2>Top ATT&amp;CK techniques</h2>
          <HBars color="var(--chart-4)" data={d.top_techniques.map(t => ({ label: `${t.id} ${t.name}`, value: t.cases }))}
            render={l => <a href={`https://attack.mitre.org/techniques/${l.split(' ')[0].replace('.', '/')}/`} target="_blank" rel="noreferrer">{l}</a>} /></section>
      </div>
      <section className="card">
        <h2>Latest activity</h2>
        <table className="cases compact">
          <tbody>{recent.map(c => (
            <tr key={c.case_id} className={`sev-row sev-${c.severity}`} onClick={() => open(c.case_id)}>
              <td className="nowrap mono muted">{formatTime(c.created_at).slice(5, 16)}</td>
              <td><a href={`#/cases/${c.case_id}`}>{c.case_id}</a></td>
              <td>{c.rule_name}</td>
              <td><SeverityBadge severity={c.severity} /></td>
              <td><StatusBadge status={c.status} /></td>
              <td>{c.response ? <code>{c.response}</code> : <span className="muted">-</span>}</td>
            </tr>
          ))}</tbody>
        </table>
      </section>
    </>
  )
}
