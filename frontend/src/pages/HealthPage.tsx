// Day 26: is everything real and live? The checks of scripts/check_live.py, on a page.
import { useCallback, useEffect, useState } from 'react'
import { api } from '../api'
import { Tag } from '../components/Badge'
import type { Health } from '../types'

const TONE = { OK: 'good', MISSING: 'warn', FAILED: 'bad' } as const

export function HealthPage() {
  const [h, setH] = useState<Health | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const load = useCallback((probe: boolean) => {
    setBusy(true)
    api.health(probe).then(x => { setH(x); setError(null) }).catch(e => setError(String(e.message ?? e))).finally(() => setBusy(false))
  }, [])
  useEffect(() => { load(false) }, [load])
  const groups = h ? [...new Set(h.checks.map(c => c.group))] : []
  return (
    <>
      <div className="page-head"><h1>System health</h1>
        <button onClick={() => load(true)} disabled={busy}>{busy ? 'Checking…' : 'Test every service now'}</button></div>
      <p className="muted">Whether CyberTrace is running on real data in real time. "Test every service" asks each threat-intel
        service about one harmless indicator (one lookup of each free quota).</p>
      {error && <div className="alert bad">{error}</div>}
      {h && <p><Tag tone="good">{h.ok} OK</Tag> <Tag tone="warn">{h.missing} missing</Tag> <Tag tone="bad">{h.failed} failed</Tag>
        {!h.probed && <span className="muted small"> · keys checked for presence only</span>}</p>}
      {groups.map(g => (
        <section className="card" key={g}>
          <h2>{g === 'AI' ? 'AI model' : g === 'real data' ? 'Real data sources' : 'Real-time sources'}</h2>
          <table><tbody>{h!.checks.filter(c => c.group === g).map(c => (
            <tr key={c.name}><td style={{ width: 110 }}><Tag tone={TONE[c.state]}>{c.state}</Tag></td>
              <td style={{ width: 200 }}><strong>{c.name}</strong></td><td>{c.detail}</td></tr>
          ))}</tbody></table>
        </section>
      ))}
    </>
  )
}
