// Day 18: the live monitor. It watches this computer, the lab and Wazuh by itself and opens cases without a button press.
import { useCallback, useEffect, useState } from 'react'
import { api, ApiError } from '../api'
import { formatTime } from '../format'
import { throttle, useLiveEvents } from '../live'
import type { MonitorStatus } from '../types'

const KEY = 'cybertrace.reviewer' // the same reviewer login as the approval panel

export function MonitorPanel() {
  const [status, setStatus] = useState<MonitorStatus | null>(null)
  const [note, setNote] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const refresh = useCallback(() => { api.monitorStatus().then(setStatus).catch(() => setStatus(null)) }, [])
  useEffect(() => { refresh() }, [refresh])
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useLiveEvents(useCallback(throttle(refresh, 1000), [refresh]))
  useEffect(() => { // while it runs, show each round (rounds that find nothing send no event)
    if (!status?.running) return
    const t = setInterval(refresh, Math.max(2000, status.interval_seconds * 1000))
    return () => clearInterval(t)
  }, [status?.running, status?.interval_seconds, refresh])

  async function toggle() {
    const saved = JSON.parse(sessionStorage.getItem(KEY) ?? 'null')
    if (!saved?.username) {
      setNote('Starting or stopping the monitor needs the reviewer login: approve or reject a case once in this tab, or set MONITOR_ENABLED=true in .env.')
      return
    }
    setBusy(true); setNote(null)
    try { setStatus(await api.monitorSet(!status?.running, saved.username, saved.password)) }
    catch (e) { setNote(e instanceof ApiError && e.status === 401 ? 'Wrong reviewer login.' : (e as Error).message) }
    finally { setBusy(false) }
  }

  async function checkNow() {
    setBusy(true); setNote(null)
    try {
      const r = await api.monitorCheckNow()
      setStatus(r)
      setNote(r.new_case_ids.length ? `Opened ${r.new_case_ids.length} case(s); the agent is investigating.` : 'Nothing new.')
    } catch (e) { setNote((e as Error).message) } finally { setBusy(false) }
  }

  if (!status) return null
  const sources = Object.entries(status.sources)
  return (
    <section className="card lab">
      <div>
        <h2><span className={`dot ${status.running ? 'on' : ''}`} /> Live monitor {status.running ? 'on' : 'off'}</h2>
        <p className="muted">
          {status.running
            ? <>Checks every {status.interval_seconds}s and opens cases by itself · {status.rounds} checks, {status.cases_opened} cases opened</>
            : <>Off: cases open only when you press a button. Turn it on here or with MONITOR_ENABLED=true in .env.</>}
          {status.analysis_queue > 0 && <> · {status.analysis_queue} being investigated</>}
          {!!status.waiting_for_quota && <> · {status.waiting_for_quota} waiting: the hourly limit for AI analyses is reached</>}
        </p>
        {sources.length > 0 && (
          <p className="muted small">
            {sources.map(([name, s]) => (
              <span key={name} style={{ marginRight: 12 }}>
                {name}: {s.available ? `${s.events ?? 0} events, ${s.alerts ?? 0} alerts` : (s.error ? `error (${s.error})` : 'not running')}
              </span>
            ))}
            {status.last_round_at && <>· last check {formatTime(status.last_round_at)}</>}
          </p>
        )}
        {sources.flatMap(([, s]) => Object.entries(s.unreadable ?? {})).map(([log, why]) => (
          <p key={log} className="alert warn">Cannot read {log}: {why}</p>
        ))}
        {note && <p className="muted">{note}</p>}
      </div>
      <div className="buttons">
        <button onClick={toggle} disabled={busy}>{status.running ? 'Stop monitor' : 'Start monitor'}</button>
        <button className="secondary" onClick={checkNow} disabled={busy}>Check now</button>
      </div>
    </section>
  )
}
