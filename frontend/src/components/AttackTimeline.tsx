// Day 26: the attack on one time axis: every related event as a dot (by outcome), and the case's own
// milestones (opened, AI report, decision, action) as lines. Click a dot to jump to the event.
import { useState } from 'react'
import { formatTime } from '../format'
import type { Case, NormalisedEvent } from '../types'
import { SERIES } from './Charts'

const LANES = [
  { key: 'failure', label: 'Failed', color: SERIES[1] },
  { key: 'success', label: 'Succeeded', color: SERIES[0] },
  { key: 'unknown', label: 'Other', color: SERIES[2] },
] as const

export function AttackTimeline({ c, events, highlight }: { c: Case; events: NormalisedEvent[]; highlight: (id: string) => void }) {
  const [hover, setHover] = useState<NormalisedEvent | null>(null)
  if (!events.length) return null
  const marks = [
    { label: 'case opened', at: c.created_at },
    { label: 'AI report', at: c.report_created_at },
    { label: 'decision', at: c.decision?.decided_at },
    { label: 'action', at: c.action_result?.executed_at },
  ].filter((m): m is { label: string; at: string } => !!m.at)
  // The axis covers the events. Case steps far outside it (e.g. a replayed scenario) are listed below instead.
  const evTimes = events.map(e => Date.parse(e.timestamp))
  const e0 = Math.min(...evTimes), e1 = Math.max(...evTimes)
  const slack = Math.max(60_000, (e1 - e0) * 0.5)
  const inside = marks.filter(m => Date.parse(m.at) <= e1 + slack && Date.parse(m.at) >= e0 - slack)
  const outside = marks.filter(m => !inside.includes(m))
  const times = [...evTimes, ...inside.map(m => Date.parse(m.at))]
  const t0 = Math.min(...times), t1 = Math.max(...times)
  const span = Math.max(1, t1 - t0)
  const W = 1000, L = 90, R = 20, laneH = 34, top = 26
  const x = (iso: string) => L + ((Date.parse(iso) - t0) / span) * (W - L - R)
  const H = top + LANES.length * laneH + 22
  return (
    <section className="card">
      <h2>Attack timeline <span className="muted small">{events.length} events, {formatTime(new Date(t0).toISOString())} to {formatTime(new Date(t1).toISOString())}</span></h2>
      <div className="legend small">{LANES.map(l => <span key={l.key}><i style={{ background: l.color }} />{l.label}</span>)}
        <span><i className="line" />case step</span></div>
      <svg className="chart timeline-chart" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Attack timeline">
        {LANES.map((l, i) => (
          <g key={l.key}>
            <line x1={L} x2={W - R} y1={top + i * laneH + laneH / 2} y2={top + i * laneH + laneH / 2} className="grid" />
            <text x={0} y={top + i * laneH + laneH / 2 + 4} className="lbl">{l.label}</text>
          </g>
        ))}
        {inside.map((m, i) => {
          const close = i > 0 && x(m.at) - x(inside[i - 1].at) < 80  // stagger labels that would overlap
          return (
            <g key={m.label}>
              <line x1={x(m.at)} x2={x(m.at)} y1={top - 6} y2={H - 18} className="milestone"><title>{m.label}: {formatTime(m.at)}</title></line>
              <text x={x(m.at)} y={close && i % 2 ? H - 6 : top - 10} className="lbl" textAnchor={x(m.at) > W - 80 ? 'end' : 'middle'}>{m.label}</text>
            </g>
          )
        })}
        {events.map(e => {
          const lane = Math.max(0, LANES.findIndex(l => l.key === e.outcome))
          const cy = top + lane * laneH + laneH / 2
          return (
            <g key={e.event_id} className="dot-mark" onMouseEnter={() => setHover(e)} onMouseLeave={() => setHover(null)}
              onClick={() => highlight(e.event_id)}>
              <circle cx={x(e.timestamp)} cy={cy} r="12" className="hit" />
              <circle cx={x(e.timestamp)} cy={cy} r="5.5" fill={LANES[lane].color} className="dot" />
            </g>
          )
        })}
        <text x={L} y={H - 4} className="lbl">{formatTime(new Date(t0).toISOString()).slice(11)}</text>
        <text x={W - R} y={H - 4} className="lbl" textAnchor="end">{formatTime(new Date(t1).toISOString()).slice(11)}</text>
      </svg>
      <p className="small tip">{hover
        ? <><code>{hover.event_id}</code> {formatTime(hover.timestamp)} · {hover.event_type}{hover.principal ? ` · ${hover.principal}` : ''}{hover.source_ip ? ` · from ${hover.source_ip}` : ''} · {hover.message}</>
        : <span className="muted">Point at a dot for the event; click it to find it in the evidence.</span>}</p>
      {outside.length > 0 && <p className="small muted">Case steps (later than the events): {outside.map(m => `${m.label} ${formatTime(m.at)}`).join(' · ')}</p>}
    </section>
  )
}
