// Day 19: undo an approved action (e.g. it turned out to be a false positive). Needs the reviewer login.
import { useState } from 'react'
import { api, ApiError } from '../api'
import { ACTION_LABELS } from '../format'
import type { Case } from '../types'

const KEY = 'cybertrace.reviewer'
const REVERSIBLE = ['block_ip', 'disable_account', 'isolate_host', 'quarantine_file']

export function canUndo(c: Case): boolean {
  return !!c.action_result && c.action_result.status === 'succeeded' && REVERSIBLE.includes(c.action_result.action_type)
    && c.rollback?.result.status !== 'succeeded'
}

export function RollbackPanel({ c, onDone }: { c: Case; onDone: (updated: Case) => void }) {
  const saved = JSON.parse(sessionStorage.getItem(KEY) ?? '{"username":"","password":""}')
  const [open, setOpen] = useState(false)
  const [username, setUsername] = useState<string>(saved.username)
  const [password, setPassword] = useState<string>(saved.password)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const a = c.action_result!

  async function undo() {
    if (!username || !password) return setError('Enter the reviewer username and password.')
    if (!reason.trim()) return setError('Say why the action is being undone.')
    setBusy(true); setError(null)
    try {
      const updated = await api.rollback(c.case_id, reason.trim(), username, password)
      sessionStorage.setItem(KEY, JSON.stringify({ username, password }))
      onDone(updated)
    } catch (e) {
      setError(e instanceof ApiError && e.status === 401 ? 'Wrong reviewer username or password.' : (e as Error).message)
    } finally { setBusy(false) }
  }

  if (!open) {
    return <button className="secondary" onClick={() => setOpen(true)}>Undo this action...</button>
  }
  return (
    <div className="undo">
      <p><strong>Undo {ACTION_LABELS[a.action_type] ?? a.action_type} on {a.target}</strong>{a.simulated ? ' (simulated)' : ' (real change in the lab)'}</p>
      <label className="full">Why? (kept in the audit log)
        <textarea rows={2} value={reason} onChange={e => setReason(e.target.value)} placeholder="e.g. false positive: booked pen-test" />
      </label>
      <div className="form-row">
        <label>Reviewer<input value={username} onChange={e => setUsername(e.target.value)} autoComplete="username" /></label>
        <label>Password<input type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" /></label>
      </div>
      {error && <p className="alert bad">{error}</p>}
      <div className="buttons" style={{ marginTop: 10 }}>
        <button className="reject" onClick={undo} disabled={busy}>{busy ? 'Undoing...' : 'Undo the action'}</button>
        <button className="secondary" onClick={() => setOpen(false)} disabled={busy}>Cancel</button>
      </div>
    </div>
  )
}
