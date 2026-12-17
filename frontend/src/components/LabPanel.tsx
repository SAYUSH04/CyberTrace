// Day 14: the Docker attack lab. Shows whether it is running and opens cases from its real auth.log.
import { useEffect, useState } from 'react'
import { api } from '../api'
import type { LabStatus, WazuhStatus } from '../types'

export function LabPanel({ onNewCases }: { onNewCases: (ids: string[]) => void }) {
  const [status, setStatus] = useState<LabStatus | null>(null)
  const [wazuh, setWazuh] = useState<WazuhStatus | null>(null)
  const [busy, setBusy] = useState(false)
  const [note, setNote] = useState<string | null>(null)

  const refresh = () => {
    api.labStatus().then(setStatus).catch(() => setStatus(null))
    api.wazuhStatus().then(setWazuh).catch(() => setWazuh(null))
  }
  useEffect(() => { refresh() }, [])

  async function detect() {
    setBusy(true)
    setNote(null)
    try {
      const r = await api.labDetect() // reads the lab's auth.log and investigates each new attack
      setNote(r.new_case_ids.length
        ? `Opened ${r.new_case_ids.length} new case(s) from ${r.log_events} log events.`
        : `No new attacks in ${r.log_events} log events${r.already_open.length ? ` (${r.already_open.length} already have a case)` : ''}.`)
      onNewCases(r.new_case_ids)
    } catch (e) {
      setNote((e as Error).message)
    } finally {
      setBusy(false)
      refresh()
    }
  }

  async function pullWazuh() {
    setBusy(true)
    setNote(null)
    try {
      const r = await api.wazuhSync() // Day 17: cases from the Wazuh SIEM's own alerts
      setNote(r.new_case_ids.length
        ? `Opened ${r.new_case_ids.length} new case(s) from ${r.wazuh_alerts} Wazuh alerts.`
        : `No new Wazuh alerts worth a case (${r.wazuh_alerts} alerts${r.already_open.length ? `, ${r.already_open.length} already have a case` : ''}).`)
      onNewCases(r.new_case_ids)
    } catch (e) {
      setNote((e as Error).message)
    } finally {
      setBusy(false)
      refresh()
    }
  }

  if (!status) return null
  const changes = status.running
    ? [status.blocked_ips?.length ? `blocked: ${status.blocked_ips.join(', ')}` : '',
       status.locked_accounts?.length ? `locked: ${status.locked_accounts.join(', ')}` : '',
       status.isolated ? 'server isolated' : '',
       status.quarantined_files?.length ? `${status.quarantined_files.length} file(s) in quarantine` : ''].filter(Boolean).join(' · ') || 'no changes yet'
    : ''
  return (
    <section className="card lab">
      <div>
        <h2>Attack lab</h2>
        <p className="muted">
          {status.running
            ? <>Running · {status.log_events} SSH log events · {changes}</>
            : <>Not running. Start it with <code>python scripts/lab.py up</code> (see docs/LAB.md).</>}
        </p>
        {wazuh?.running && <p className="muted">Wazuh SIEM: {wazuh.alerts} alerts, {wazuh.high_level_alerts} at level {wazuh.min_level}+</p>}
        {note && <p className="muted">{note}</p>}
      </div>
      {status.running && (
        <div className="buttons">
          <button onClick={detect} disabled={busy}>{busy ? 'Investigating...' : 'Check the lab for attacks'}</button>
          {wazuh?.running && <button onClick={pullWazuh} disabled={busy}>Pull Wazuh alerts</button>}
          <button className="secondary" onClick={refresh}>Refresh</button>
        </div>
      )}
    </section>
  )
}
