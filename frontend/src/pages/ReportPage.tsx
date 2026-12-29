// Day 26: a clean incident report for one case, to print or save as PDF (the browser's "Save as PDF").
import { useEffect, useState } from 'react'
import { api } from '../api'
import { ACTION_LABELS, formatTime } from '../format'
import type { AuditEntry, Case, NormalisedEvent } from '../types'

const SHOWN = 3 // records quoted per finding; the rest are listed by ID, so one finding never fills a page

const shorten = (text: string, max = 150) =>
  text.length <= max ? text : text.slice(0, max).replace(/\s+\S*$/, '') + '…'

function Evidence({ ids, messages }: { ids: string[]; messages: Map<string, string | null | undefined> }) {
  const rest = ids.slice(SHOWN)
  return <>
    {ids.slice(0, SHOWN).map(id => <div key={id}><code>{id}</code> {shorten(messages.get(id) ?? '')}</div>)}
    {rest.length > 0 && <div className="muted">and {rest.length} more: {rest.map((id, i) => <span key={id}>{i > 0 && ', '}<code>{id}</code></span>)}</div>}
  </>
}

export function ReportPage({ id }: { id: string }) {
  const [c, setC] = useState<Case | null>(null)
  const [events, setEvents] = useState<NormalisedEvent[]>([])
  const [audit, setAudit] = useState<AuditEntry[]>([])
  const [error, setError] = useState<string | null>(null)
  useEffect(() => {
    Promise.all([api.getCase(id), api.getEvents(id), api.getAudit(id)])
      .then(([a, b, d]) => { setC(a); setEvents(b); setAudit(d) }).catch(e => setError(String(e.message ?? e)))
  }, [id])
  if (error) return <div className="alert bad">{error}</div>
  if (!c) return <p className="muted">Loading…</p>
  const r = c.agent_result
  const messages = new Map(events.map(e => [e.event_id, e.message]))
  const check = c.evidence_check
  return (
    <article className="report">
      <div className="no-print buttons">
        <a href={`#/cases/${c.case_id}`}>← Back to the case</a>
        <button onClick={() => window.print()}>Print / save as PDF</button>
      </div>
      <header className="report-head">
        <div><div className="muted small">CyberTrace incident report</div><h1>{c.case_id}: {r?.alert_category ?? c.alert.rule_name}</h1></div>
        <table className="facts"><tbody>
          <tr><th>Status</th><td>{c.status.replace('_', ' ')}</td><th>Severity</th><td>{r?.severity ?? c.alert.severity}{r && ` (confidence ${r.confidence})`}</td></tr>
          <tr><th>Alert</th><td>{c.alert.rule_name} ({c.alert.source})</td><th>Seen</th><td>{formatTime(c.alert.timestamp)}</td></tr>
          <tr><th>Host / user / IP</th><td>{[c.alert.host, c.alert.user, c.alert.source_ip].filter(Boolean).join(' · ') || '-'}</td>
            <th>Report</th><td>version {c.report_version}{c.agent_model && `, ${c.agent_model}`}</td></tr>
        </tbody></table>
      </header>
      {r && <>
        <h2>Summary</h2><p>{r.summary}</p><p className="muted">{r.confidence_reason}</p>
        <h2>Findings and their evidence</h2>
        <table className="findings"><thead><tr><th>#</th><th>Type</th><th>Finding</th><th>Evidence</th></tr></thead><tbody>
          {r.claims.map(cl => <tr key={cl.claim_id}><td>{cl.claim_id}</td><td>{cl.claim_type}</td><td>{cl.statement}</td>
            <td className="small"><Evidence ids={cl.evidence_event_ids} messages={messages} />
              {cl.contradicting_event_ids.length > 0 && <><strong>Evidence against it:</strong><Evidence ids={cl.contradicting_event_ids} messages={messages} /></>}</td></tr>)}
        </tbody></table>
        <p className="small muted">Evidence check: {check?.valid
          ? 'passed. Code confirmed that the cited records exist and contain the names each observation uses. An inference is the AI\'s judgement, which the records support but do not prove.'
          : `problems: ${check?.problems.join('; ') || 'the check did not run'}`}</p>
        {!!check?.warnings?.length && <><h3>Check before relying on this report</h3>
          <ul>{check.warnings.map(w => <li key={w}>{w}</li>)}</ul></>}
        {!!c.code_fixes?.length && <><h3>Corrected by code</h3>
          <ul className="small">{c.code_fixes.map(f => <li key={f}>{f}</li>)}</ul></>}
        <h2>Timeline</h2>
        <table><tbody>{r.timeline.map(t => <tr key={t.event_id + t.timestamp}><td className="nowrap">{formatTime(t.timestamp)}</td><td><code>{t.event_id}</code></td><td>{t.description}</td></tr>)}</tbody></table>
        {c.threat_intel.length > 0 && <><h2>Threat intelligence</h2>
          <table><tbody>{c.threat_intel.map(t => <tr key={t.intel_id}><td><code>{t.intel_id}</code></td><td><code>{t.indicator}</code></td><td>{t.source}</td>
            <td>{t.status === 'error' ? `lookup failed (unknown): ${t.error}` : t.status.replace('_', ' ')}
              {t.vt_engines != null && `, ${t.vt_malicious}/${t.vt_engines} engines`}{t.abuse_confidence_score != null && `, abuse score ${t.abuse_confidence_score}`}
              {t.otx_pulses != null && `, ${t.otx_pulses} OTX reports`}{t.malware_family && `, ${t.malware_family}`}</td></tr>)}</tbody></table></>}
        {(c.attack_techniques ?? []).length > 0 && <><h2>MITRE ATT&amp;CK</h2>
          <ul>{c.attack_techniques!.map(t => <li key={t.technique_id}><strong>{t.technique_id} {t.name}</strong> ({t.tactic}): {t.why}</li>)}</ul></>}
        <h2>Still unknown</h2><ul>{r.unknowns.map(u => <li key={u}>{u}</li>)}</ul>
        <h2>Response</h2>
        <p><strong>Proposed:</strong> {ACTION_LABELS[r.proposed_action.action_type]} {r.proposed_action.target ?? ''}. {r.proposed_action.reason}</p>
      </>}
      {c.decision && <p><strong>Decision:</strong> {c.decision.decision.replace(/_/g, ' ')} by {c.decision.reviewer} at {formatTime(c.decision.decided_at)}: {c.decision.reason}</p>}
      {c.action_result && <p><strong>Action:</strong> {c.action_result.status}, {c.action_result.detail}</p>}
      {c.action_result?.commands && c.action_result.commands.length > 0 && <pre className="commands">{c.action_result.commands.join('\n')}</pre>}
      {c.post_action_check && <p><strong>Post-action check:</strong> {c.post_action_check.outcome.replace('_', ' ')}. {c.post_action_check.explanation}</p>}
      {c.rollback && <p><strong>Undone</strong> by {c.rollback.reviewer}: {c.rollback.reason}</p>}
      <h2>Audit trail</h2>
      <table className="small"><tbody>{audit.map((a, i) => <tr key={i}><td className="nowrap">{formatTime(a.timestamp)}</td><td>{a.stage}</td><td>{a.actor}</td><td>{a.message}</td></tr>)}</tbody></table>
      <p className="muted small">Generated by CyberTrace on {new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC. Code checked the AI's citations, not its judgement; actions ran only after human approval.</p>
    </article>
  )
}
