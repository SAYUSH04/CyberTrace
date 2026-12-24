import { useCallback, useEffect, useMemo, useState } from 'react'
import { type LiveEvent, throttle, useLiveEvents } from '../live'
import { api } from '../api'
import { AgentTrail, VERDICT_TONE, verdictLabel } from '../components/AgentTrail'
import { ApprovalPanel } from '../components/ApprovalPanel'
import { canUndo, RollbackPanel } from '../components/RollbackPanel'
import { AttackTimeline } from '../components/AttackTimeline'
import { SeverityBadge, StatusBadge, Tag } from '../components/Badge'
import { Icon } from '../components/Icons'
import { ACTION_LABELS, formatTime } from '../format'
import { ORIGIN_LABEL } from '../origin'
import type { AuditEntry, Case, NormalisedEvent } from '../types'

const DECISION_LABELS = { approve: 'approved', reject: 'rejected', escalate: 'escalated', request_more_evidence: 'more evidence requested' } as const

const CLAIM_TONE = { observation: 'info', inference: 'warn', recommendation: 'neutral' } as const
const NO_RECORD: Record<string, string> = { alienvault_otx: 'in no OTX threat report', threatfox: 'not in ThreatFox', malwarebazaar: 'not in MalwareBazaar' }
const SOURCE_LABEL: Record<string, string> = { abuseipdb: 'AbuseIPDB live', abuseipdb_stub: 'AbuseIPDB stub', virustotal: 'VirusTotal live', virustotal_stub: 'VirusTotal stub',
  alienvault_otx: 'AlienVault OTX live', threatfox: 'ThreatFox (abuse.ch) live', malwarebazaar: 'MalwareBazaar (abuse.ch) live' }
const INTEL_TONE = { found: 'bad', not_found: 'neutral', error: 'warn' } as const
const CHECK_TONE = { effective: 'good', not_effective: 'bad', inconclusive: 'warn', not_applicable: 'neutral' } as const

const IDS_SHOWN = 8 // a real password-guessing case can cite 60 events
function Ids({ ids, highlight }: { ids: string[]; highlight: (id: string) => void }) {
  const [all, setAll] = useState(false)
  const shown = all || ids.length <= IDS_SHOWN + 2 ? ids : ids.slice(0, IDS_SHOWN)
  return <>
    {shown.map(id => <button key={id} className="id" onClick={() => highlight(id)}>{id}</button>)}
    {shown.length < ids.length && <button className="id" onClick={() => setAll(true)}>+{ids.length - shown.length} more</button>}
  </>
}

function HistoryCard({ h }: { h: NonNullable<Case['history']> }) {
  const u = h.earlier_successful_logins_of_user
  const ip = h.earlier_events_from_ip
  return (
    <section className="card">
      <h2>What CyberTrace already knew {h.watching_since && <span className="muted small">watching since {formatTime(h.watching_since)}</span>}</h2>
      <ul className="plain">
        {u && <li><strong>{u.user}</strong>: {u.total} earlier successful logins{u.total > 0 && <> ({Object.entries(u.from).map(([k, n]) => `${k}: ${n}`).join(', ')})</>}</li>}
        {ip && <li><code>{ip.ip}</code>: {ip.total} earlier events</li>}
        {h.earlier_cases?.map(e => (
          <li key={e.case_id}><a href={`#/cases/${e.case_id}`}>{e.case_id}</a> on {e.date} ({e.in_common.join(', ')}): {e.rule}.
            Reviewer: {e.human_decision.replaceAll('_', ' ')}, &ldquo;{e.human_reason}&rdquo;</li>
        ))}
      </ul>
    </section>
  )
}

export function CaseDetail({ id, back }: { id: string; back: () => void }) {
  const [c, setCase] = useState<Case | null>(null)
  const [events, setEvents] = useState<NormalisedEvent[]>([])
  const [audit, setAudit] = useState<AuditEntry[]>([])
  const [error, setError] = useState<string | null>(null)
  const [focus, setFocus] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function load(updated?: Case) {
    try {
      const [fresh, ev, au] = await Promise.all([updated ?? api.getCase(id), api.getEvents(id), api.getAudit(id)])
      setCase(fresh); setEvents(ev); setAudit(au); setError(null)
    } catch (e) {
      setError((e as Error).message)
    }
  }

  useEffect(() => { load() }, [id]) // eslint-disable-line react-hooks/exhaustive-deps

  // Day 18: the page follows the case live (analysis finished, new activity, action result).
  const reload = useMemo(() => throttle(() => { load() }, 300), [id]) // eslint-disable-line react-hooks/exhaustive-deps
  useLiveEvents(useCallback((e: LiveEvent) => { if (e.case_id === id) reload() }, [id, reload]))

  function highlight(eventId: string) {
    setFocus(eventId)
    document.getElementById(`ev-${eventId}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' })
  }

  async function reanalyse() {
    setBusy(true)
    try { await load(await api.analyse(id)) } catch (e) { setError((e as Error).message) } finally { setBusy(false) }
  }

  if (error && !c) return <p className="alert bad">{error}</p>
  if (!c) return <p className="muted">Loading case...</p>
  const r = c.agent_result
  const origin = c.origin ?? 'practice'
  const verdicts = Object.fromEntries((c.agent_trace?.verdicts ?? []).map(v => [v.claim_id, v]))

  return (
    <>
      <div className="buttons"><button className="secondary" onClick={back}>{Icon.back(16)} All cases</button>
        <a className="button-link" href={`#/cases/${c.case_id}/report`}>{Icon.report(16)} Incident report (print / PDF)</a></div>
      <section className={`card case-hero sev-row sev-${r?.severity ?? c.alert.severity}`}>
        <div className="title-row">
          <h1>{c.case_id}</h1>
          <StatusBadge status={c.status} />
          <Tag tone={origin === 'real' ? 'info' : 'neutral'}>{ORIGIN_LABEL[origin]}</Tag>
          {r && <SeverityBadge severity={r.severity} />}
        </div>
        <p><strong>{c.alert.rule_name}</strong> &middot; {c.alert.description}</p>
        <p className="muted">
          Alert {c.alert.alert_id} from {c.alert.source} at {formatTime(c.alert.timestamp)} &middot; logs: {c.log_source}
          {c.agent_model && <> &middot; model: {c.agent_model}</>}
          {c.report_version > 0 && <> &middot; report version {c.report_version}</>}
        </p>
        {error && <p className="alert bad">{error}</p>}
        {c.error && <p className="alert bad">Failed: {c.error}</p>}
        {(c.status === 'FAILED' || c.status === 'RECEIVED') && (
          <button onClick={reanalyse} disabled={busy}>{busy ? 'Investigating...' : 'Run the agent again'}</button>
        )}
      </section>

      {c.status === 'NEEDS_REVIEW' && r && <ApprovalPanel c={c} onDone={updated => load(updated)} />}

      {c.decision && (
        <section className="card outcome">
          <h2>Outcome</h2>
          <ul className="plain">
            <li><Tag tone={c.decision.decision === 'approve' ? 'good' : c.decision.decision === 'escalate' ? 'warn' : 'neutral'}>{DECISION_LABELS[c.decision.decision]}</Tag> by <strong>{c.decision.reviewer}</strong> at {formatTime(c.decision.decided_at)}: {c.decision.reason}</li>
            {c.policy && <li><Tag tone={c.policy.allowed ? 'good' : 'bad'}>policy {c.policy.allowed ? 'allowed' : 'refused'}</Tag> {c.policy.reason}</li>}
            {c.action_result && (
              <li><Tag tone={c.action_result.status === 'succeeded' ? 'good' : c.action_result.status === 'recommended' ? 'warn' : 'bad'}>action {c.action_result.status}</Tag>{' '}
                {c.action_result.status !== 'recommended' && <><Tag tone={c.action_result.simulated ? 'neutral' : 'warn'}>{c.action_result.simulated ? 'simulated' : c.action_result.executed_on ? `real change on ${c.action_result.executed_on}` : 'real change in the lab'}</Tag>{' '}</>}
                {c.action_result.detail}
                {c.action_result.commands && c.action_result.commands.length > 0 && (
                  c.action_result.status === 'recommended'
                    ? <><div className="muted small">Run these yourself on {c.alert.host} (CyberTrace did not run them):</div>
                        <pre className="commands">{c.action_result.commands.join('\n')}</pre></>
                    : <details><summary>{c.action_result.executed_on ? 'Wazuh active response request' : 'Commands run on the lab server'}</summary>
                        <pre className="commands">{c.action_result.commands.join('\n')}</pre>
                      </details>
                )}</li>
            )}
            {c.post_action_check && (
              <li><Tag tone={CHECK_TONE[c.post_action_check.outcome]}>{c.post_action_check.outcome.replace('_', ' ')}</Tag> {c.post_action_check.explanation}
                {' '}<Ids ids={c.post_action_check.evidence_event_ids} highlight={highlight} />
                {c.post_action_check.evidence_events.length > 0 && (
                  <ul className="plain after-events">
                    {c.post_action_check.evidence_events.map(e => (
                      <li key={e.event_id} id={`ev-${e.event_id}`} className={focus === e.event_id ? 'focus' : ''}>
                        <code>{e.event_id}</code> {formatTime(e.timestamp)} &middot; {e.event_type} {e.outcome}
                        {e.source_ip && <> from <code>{e.source_ip}</code></>} &middot; {e.message}
                      </li>
                    ))}
                  </ul>
                )}</li>
            )}
            {c.rollback && (
              <li><Tag tone={c.rollback.result.status === 'succeeded' ? 'warn' : 'bad'}>{c.rollback.result.status === 'succeeded' ? 'undone' : 'undo failed'}</Tag>{' '}
                by <strong>{c.rollback.reviewer}</strong> at {formatTime(c.rollback.rolled_back_at)}: {c.rollback.result.detail}. Reason: {c.rollback.reason}
                {c.rollback.result.commands && c.rollback.result.commands.length > 0 && (
                  <details><summary>{c.rollback.result.executed_on ? 'Wazuh active response request' : 'Commands run on the lab server'}</summary>
                    <pre className="commands">{c.rollback.result.commands.join('\n')}</pre>
                  </details>
                )}</li>
            )}
          </ul>
          {canUndo(c) && <RollbackPanel c={c} onDone={updated => load(updated)} />}
        </section>
      )}

      {r && (
        <>
          <section className="card">
            <h2>Summary</h2>
            <p>{r.summary}</p>
            <div className="grid2">
              <div>
                <h3>Confidence: {r.confidence}</h3>
                <p>{r.confidence_reason}</p>
              </div>
              <div>
                <h3>Proposed action</h3>
                <p><strong>{ACTION_LABELS[r.proposed_action.action_type]}</strong>{r.proposed_action.target && <> on <code>{r.proposed_action.target}</code></>}
                  {' '}<Tag tone={r.proposed_action.reversible ? 'good' : 'warn'}>{r.proposed_action.reversible ? 'reversible' : 'not reversible'}</Tag></p>
                <p><em>Why:</em> {r.proposed_action.reason}</p>
                <p><em>Benefit:</em> {r.proposed_action.expected_benefit}</p>
                <p><em>Possible impact:</em> {r.proposed_action.possible_impact}</p>
              </div>
            </div>
          </section>

          <section className="card">
            <h2>Evidence check {c.evidence_check && <Tag tone={c.evidence_check.valid ? 'good' : 'bad'}>{c.evidence_check.valid ? 'passed' : 'failed'}</Tag>}</h2>
            <p className="muted">Plain code checked that every cited ID exists, timeline times match the logs, each claim only names IPs, users and hosts found in the records it cites, observations state no conclusions, failed lookups and missing log sources are listed as unknown, and the action target is backed by a claim.</p>
            {c.evidence_check?.problems.map(p => <p key={p} className="alert bad">{p}</p>)}
            {!!c.code_fixes?.length && <><p>The AI's answer had mistakes that code corrected:</p>
              <ul className="plain">{c.code_fixes.map(f => <li key={f}>{f}</li>)}</ul></>}
            {c.evidence_check?.warnings?.map(w => <p key={w} className="alert warn">Warning: {w}</p>)}
          </section>

          {c.agent_trace && <AgentTrail trace={c.agent_trace} offline={c.agent_model === 'fake'} highlight={highlight} />}

          <section className="card">
            <h2>Claims</h2>
            <table>
              <thead><tr><th>#</th><th>Type</th><th>Claim</th>{c.agent_trace && <th>Verifier</th>}<th>Supported by</th><th>Contradicted by</th></tr></thead>
              <tbody>
                {r.claims.map(cl => (
                  <tr key={cl.claim_id}>
                    <td>{cl.claim_id}{c.evidence_check?.flagged_claim_ids?.includes(cl.claim_id) && <> <Tag tone="bad">check failed</Tag></>}</td>
                    <td><Tag tone={CLAIM_TONE[cl.claim_type]}>{cl.claim_type}</Tag></td>
                    <td>{cl.statement}</td>
                    {c.agent_trace && <td>{verdicts[cl.claim_id]
                      ? <span title={verdicts[cl.claim_id].reason}><Tag tone={VERDICT_TONE[verdicts[cl.claim_id].status]}>{verdictLabel(verdicts[cl.claim_id].status)}</Tag></span>
                      : <span className="muted small">advice, not checked</span>}</td>}
                    <td><Ids ids={cl.evidence_event_ids} highlight={highlight} /></td>
                    <td><Ids ids={cl.contradicting_event_ids} highlight={highlight} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          <AttackTimeline c={c} events={events} highlight={highlight} />
          <div className="grid2">
            <section className="card">
              <h2>Timeline</h2>
              <ol className="timeline">
                {r.timeline.map(t => (
                  <li key={t.event_id + t.timestamp}>
                    <span className="muted">{formatTime(t.timestamp)}</span> <Ids ids={[t.event_id]} highlight={highlight} /> {t.description}
                  </li>
                ))}
              </ol>
            </section>
            <section className="card">
              <h2>Still unknown</h2>
              {Object.entries(c.unavailable_sources ?? {}).map(([source, why]) => (
                <p key={source} className="alert warn"><strong>{source}</strong> could not be searched: {why}</p>
              ))}
              {r.unknowns.length ? <ul>{r.unknowns.map(u => <li key={u}>{u}</li>)}</ul> : <p className="muted">Nothing listed.</p>}
              <h2>MITRE ATT&amp;CK</h2>
              <p className="muted small">
                Matched by fixed rules in code (not by the AI). A hint, not a verdict: check the events.
                {c.attack_techniques?.[0]?.attack_version && <> Names, descriptions and mitigations from MITRE ATT&amp;CK v{c.attack_techniques[0].attack_version}.</>}
              </p>
              <ul className="plain">
                {(c.attack_techniques ?? []).map(t => (
                  <li key={t.technique_id} className="technique">
                    <a href={t.url} target="_blank" rel="noreferrer"><code>{t.technique_id}</code></a> <strong>{t.name}</strong>{' '}
                    <span className="muted">({t.tactic})</span>: {t.why} <Ids ids={t.event_ids} highlight={highlight} />
                    {(t.description || (t.mitigations ?? []).length > 0) && (
                      <details>
                        <summary className="muted small">What MITRE says{t.mitigations?.length ? ` · ${t.mitigations.length} mitigation${t.mitigations.length === 1 ? '' : 's'}` : ''}</summary>
                        {t.description && <p className="small">{t.description}</p>}
                        {(t.mitigations ?? []).length > 0 && (
                          <ul className="small">
                            {t.mitigations!.map(m => (
                              <li key={`${m.id}-${m.name}`}>
                                {m.id && <a href={`https://attack.mitre.org/mitigations/${m.id}/`} target="_blank" rel="noreferrer"><code>{m.id}</code></a>} {m.name}
                                {m.how && <span className="muted">: {m.how}</span>}
                              </li>
                            ))}
                          </ul>
                        )}
                      </details>
                    )}
                  </li>
                ))}
                {!(c.attack_techniques ?? []).length && <li className="muted">No technique matched.</li>}
              </ul>
              <h2>Threat intel</h2>
              <ul className="plain">
                {c.threat_intel.map(t => (
                  <li key={t.intel_id} id={`ev-${t.intel_id}`} className={focus === t.intel_id ? 'focus' : ''}>
                    <code>{t.intel_id}</code> {t.indicator_type && t.indicator_type !== 'ip' && <span className="muted small">{t.indicator_type === 'sha256' ? 'file' : t.indicator_type} </span>}
                    <code title={t.indicator}>{t.indicator.length > 24 ? `${t.indicator.slice(0, 12)}…${t.indicator.slice(-8)}` : t.indicator}</code>{' '}
                    <Tag tone={INTEL_TONE[t.status]}>{t.status === 'error' ? 'lookup failed' : t.status.replace('_', ' ')}</Tag>{' '}
                    {t.vt_engines != null
                      ? <>{t.vt_malicious} of {t.vt_engines} engines say malicious{t.vt_suspicious ? `, ${t.vt_suspicious} suspicious` : ''}
                          {t.threat_label ? `, ${t.threat_label}` : ''}{t.file_type ? `, ${t.file_type}` : ''}{t.as_owner ? `, ${t.as_owner}` : ''}</>
                      : t.status === 'found' && t.abuse_confidence_score != null && <>score {t.abuse_confidence_score}/100, {t.total_reports} reports, {t.usage_type}{t.country ? `, ${t.country}` : ''}{t.isp ? `, ${t.isp}` : ''}</>}
                    {t.vt_engines == null && t.abuse_confidence_score == null && t.status === 'found' && <>
                      {t.otx_pulses != null && `in ${t.otx_pulses} OTX threat reports`}
                      {t.malware_family && `${t.otx_pulses != null ? ', ' : ''}malware ${t.malware_family}`}
                      {t.ioc_confidence != null && `, confidence ${t.ioc_confidence}%`}
                      {t.file_name && `, ${t.file_name}`}{t.file_type && !t.source.startsWith('virustotal') && `, ${t.file_type}`}
                      {(t.report_names ?? []).filter(Boolean).length > 0 && <span className="muted small"> ({(t.report_names ?? []).filter(Boolean).slice(0, 2).join('; ')})</span>}
                      {(t.tags ?? []).length > 0 && <span className="muted small"> tags: {(t.tags ?? []).slice(0, 5).join(', ')}</span>}
                    </>}
                    {t.status === 'not_found' && t.source in NO_RECORD && <>{NO_RECORD[t.source]}</>}
                    {t.source.startsWith('virustotal') && t.status === 'not_found' && t.vt_engines == null && <>VirusTotal has no record of it</>}{' '}
                    <span className="muted">({SOURCE_LABEL[t.source] ?? t.source})</span>
                    {t.status === 'error' && <>{t.error}: reputation unknown, not clean</>}
                  </li>
                ))}
                {c.threat_intel.length === 0 && <li className="muted">No external IPs, file hashes or domains to look up.</li>}
              </ul>
            </section>
          </div>
        </>
      )}

      {c.history && <HistoryCard h={c.history} />}

      <section className="card">
        <h2>Related log events ({events.length})</h2>
        {c.evidence_scope && <p className="muted">{c.evidence_scope.matching_events.toLocaleString()} events matched. The {c.evidence_scope.given_to_agent} most
          relevant are listed here and were given to the AI, with exact totals: {Object.entries(c.evidence_scope.counts_by_type).map(([k, n]) => `${n.toLocaleString()} ${k.replaceAll('_', ' ')}`).join(', ')}.</p>}
        <table className="events">
          <thead><tr><th>ID</th><th>Time (UTC)</th><th>Source</th><th>Type</th><th>Outcome</th><th>User</th><th>Host</th><th>Source IP</th><th>Details</th></tr></thead>
          <tbody>
            {events.map(e => (
              <tr key={e.event_id} id={`ev-${e.event_id}`} className={focus === e.event_id ? 'focus' : ''}>
                <td><code>{e.event_id}</code></td>
                <td>{formatTime(e.timestamp)}</td>
                <td>{e.source}</td>
                <td>{e.event_type}</td>
                <td>{e.outcome}</td>
                <td>{e.principal ?? '-'}</td>
                <td>{e.asset_id ?? '-'}</td>
                <td><code>{e.source_ip ?? '-'}</code></td>
                <td>{[e.process, e.destination && `to ${e.destination}`, e.message].filter(Boolean).join(' · ')}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      {c.report_history.length > 0 && (
        <section className="card">
          <h2>Earlier reports</h2>
          <p className="muted">Replaced when the reviewer asked for more evidence. Kept so you can compare.</p>
          {c.report_history.map(h => (
            <details key={h.version}>
              <summary>Version {h.version} &middot; {formatTime(h.created_at)} &middot; proposed {ACTION_LABELS[h.agent_result.proposed_action.action_type]}{h.agent_result.proposed_action.target && <> on <code>{h.agent_result.proposed_action.target}</code></>}</summary>
              <p><em>Why replaced:</em> {h.replaced_because}</p>
              <p>{h.agent_result.summary}</p>
            </details>
          ))}
        </section>
      )}

      <section className="card">
        <h2>Audit log</h2>
        <table>
          <thead><tr><th>Time (UTC)</th><th>Stage</th><th>Actor</th><th>What happened</th></tr></thead>
          <tbody>
            {audit.map((a, i) => (
              <tr key={i}><td>{formatTime(a.timestamp)}</td><td>{a.stage}</td><td>{a.actor}</td><td>{a.message}</td></tr>
            ))}
          </tbody>
        </table>
      </section>
    </>
  )
}
