// Day 19: response-time metrics, the numbers a SOC reports. Updates live.
import { useCallback, useEffect, useMemo, useState } from 'react'
import { api } from '../api'
import { throttle, useLiveEvents } from '../live'
import { useOrigin } from '../origin'
import type { Metrics, TimeSummary } from '../types'

export function duration(s: number | null): string {
  if (s === null) return '-'
  if (s < 60) return `${Math.round(s)}s`
  if (s < 3600) return `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`
  return `${Math.floor(s / 3600)}h ${Math.round((s % 3600) / 60)}m`
}

const TILES: { key: keyof Metrics['times_seconds']; label: string; help: string }[] = [
  { key: 'detect', label: 'Time to detect', help: 'attack seen in the logs → case opened (attacks that happened while the monitor was on)' },
  { key: 'analyse', label: 'Time to analyse', help: 'case opened → first AI report' },
  { key: 'decide', label: 'Time to decide', help: 'report ready → human decision' },
  { key: 'contain', label: 'Time to contain', help: 'attack seen → approved action done (attacks that happened while the monitor was on)' },
]

function Tile({ label, help, t }: { label: string; help: string; t: TimeSummary }) {
  return (
    <div className="tile" title={help}>
      <div className="muted small">{label} (median)</div>
      <div className="value">{duration(t.median)}</div>
      <div className="muted small">{t.n ? `${t.n} case${t.n === 1 ? '' : 's'} · worst ${duration(t.max)}` : 'no data yet'}</div>
    </div>
  )
}

export function MetricsBar() {
  const [m, setM] = useState<Metrics | null>(null)
  const origin = useOrigin()
  const load = useCallback(() => { api.metrics(origin).then(setM).catch(() => setM(null)) }, [origin])
  useEffect(() => { load() }, [load])
  const reload = useMemo(() => throttle(load, 1000), [load])
  useLiveEvents(useCallback(() => reload(), [reload]))
  if (!m || m.cases === 0) return null
  return (
    <section className="card metrics">
      {TILES.map(x => <Tile key={x.key} label={x.label} help={x.help} t={m.times_seconds[x.key]} />)}
      <div className="tile">
        <div className="muted small">Decisions</div>
        <div className="value">{Object.values(m.decisions).reduce((a, b) => a + b, 0)}</div>
        <div className="muted small">
          {m.decisions.approve} approved · {m.decisions.reject} rejected · {m.decisions.escalate} escalated
          {m.actions_undone > 0 && <> · {m.actions_undone} undone</>}
        </div>
      </div>
    </section>
  )
}
