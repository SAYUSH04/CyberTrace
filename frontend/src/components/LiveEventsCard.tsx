// Day 28: the newest real events, as they arrive from this computer and from Wazuh agents.
import { useCallback, useEffect, useMemo, useState } from 'react'
import { api } from '../api'
import { formatTime } from '../format'
import { throttle, useLiveEvents } from '../live'
import type { RecentEvents } from '../types'

export function LiveEventsCard() {
  const [data, setData] = useState<RecentEvents | null>(null)
  const load = useCallback(() => { api.recentEvents().then(setData).catch(() => setData(null)) }, [])
  useEffect(() => { load() }, [load])
  const reload = useMemo(() => throttle(load, 500), [load])
  useLiveEvents(useCallback(e => { if (e.type === 'events') reload() }, [reload]))
  if (!data) return null
  const total = Object.values(data.sources).reduce((n, s) => n + s.events, 0)
  const machines = Object.values(data.sources).reduce((n, s) => n + s.machines, 0)
  return (
    <section className="card">
      <h2>Live events <span className="muted small">{total ? `${total} saved from ${machines} computer${machines === 1 ? '' : 's'}, newest first` : 'none yet'}</span></h2>
      {data.events.length === 0
        ? <p className="muted">No real computer is sending events. Turn on <code>HOST_MONITOR=auto</code> in <code>.env</code> to
          watch this one, or connect laptops with Wazuh agents. <a href="#/health">System health</a> shows what is missing.</p>
        : <div className="table-scroll"><table className="cases compact live-events">
            <tbody>{data.events.map(e => (
              <tr key={e.event_id}>
                <td className="nowrap mono muted">{formatTime(e.timestamp).slice(5)}</td>
                <td className="nowrap">{e.asset_id ?? '-'}</td>
                <td className="nowrap">{e.event_type.replaceAll('_', ' ')}</td>
                <td>{e.message}</td>
              </tr>
            ))}</tbody>
          </table></div>}
    </section>
  )
}
