import { useState } from 'react'
import { api, ApiError } from '../api'
import { ACTION_LABELS } from '../format'
import type { Case, DecisionType } from '../types'

// Login is kept only for this browser tab.
const KEY = 'cybertrace.reviewer'

export function ApprovalPanel({ c, onDone }: { c: Case; onDone: (updated: Case) => void }) {
  const saved = JSON.parse(sessionStorage.getItem(KEY) ?? '{"username":"","password":""}')
  const [username, setUsername] = useState<string>(saved.username)
  const [password, setPassword] = useState<string>(saved.password)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const action = c.agent_result!.proposed_action
  const evidenceOk = c.evidence_check?.valid === true
  const policyOk = c.policy_precheck?.allowed !== false

  async function decide(decision: DecisionType) {
    setError(null)
    if (!username || !password) return setError('Enter the reviewer username and password.')
    if (!reason.trim()) return setError('Write a reason for your decision; it goes into the audit log.')
    setBusy(true)
    try {
      const updated = await api.decide(c.case_id, {
        decision, reviewer: username, reason: reason.trim(),
        action_type: action.action_type, target: action.target, // the exact proposed action
        report_version: c.report_version, // the report on this page; refused if a newer one exists
      }, username, password)
      sessionStorage.setItem(KEY, JSON.stringify({ username, password }))
      onDone(updated)
    } catch (e) {
      setError(e instanceof ApiError && e.status === 401 ? 'Wrong reviewer username or password.' : String((e as Error).message))
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="card approval">
      <h2>Your decision</h2>
      <p>
        The agent proposes <strong>{ACTION_LABELS[action.action_type]}</strong>
        {action.target && <> on <code>{action.target}</code></>}. {c.origin === 'real'
          ? <>This is a real computer: approving shows the exact commands for its owner to run, or runs them through Wazuh if the owner opted in.</>
          : <>Approving runs {c.origin === 'lab' ? <>a <em>real</em> change on the lab server</> : <>a <em>simulated</em> action</>} and then checks whether it worked.</>}{' '}
        Rejecting closes the case and runs nothing.
        <em> Request more evidence</em> sends your reason to the agent as a question and gives you a new report.
        <em> Escalate</em> hands the case to a senior analyst. Neither of those runs any action.
      </p>
      {!policyOk && (
        <p className="alert bad">Policy would refuse this action: {c.policy_precheck?.reason}. Reject or escalate instead.</p>
      )}
      {!evidenceOk && (
        <p className="alert bad">The evidence check failed, so this report cannot be approved. Reject it, or ask for a re-analysis.</p>
      )}
      <div className="form-row">
        <label>Reviewer<input value={username} onChange={e => setUsername(e.target.value)} autoComplete="username" /></label>
        <label>Password<input type="password" value={password} onChange={e => setPassword(e.target.value)} autoComplete="current-password" /></label>
      </div>
      <label className="full">Reason
        <textarea rows={2} value={reason} onChange={e => setReason(e.target.value)}
          placeholder="e.g. Brute force from a known bad IP; user did not log in at 02:15" />
      </label>
      {error && <p className="alert bad">{error}</p>}
      <div className="buttons">
        <button className="approve" disabled={busy || !evidenceOk || !policyOk} onClick={() => decide('approve')}>
          Approve {ACTION_LABELS[action.action_type].toLowerCase()}
        </button>
        <button className="reject" disabled={busy} onClick={() => decide('reject')}>Reject</button>
        <button className="secondary" disabled={busy} onClick={() => decide('request_more_evidence')}
          title="Write your question in the reason box">Request more evidence</button>
        <button className="secondary" disabled={busy} onClick={() => decide('escalate')}>Escalate</button>
        {busy && <span className="muted">Working…</span>}
      </div>
    </section>
  )
}
