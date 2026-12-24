// Phase 3: what each of the five agents did on this case (AGENT_MODE=five).
import type { ClaimStatus, FiveAgentTrace } from '../types'
import { Tag } from './Badge'

const AGENTS = [
  { key: 'triage', name: 'Triage', job: 'reads the alert, asks the questions' },
  { key: 'investigation', name: 'Investigation', job: 'finds facts in the records' },
  { key: 'correlation', name: 'Correlation', job: 'links them into a timeline' },
  { key: 'verifier', name: 'Verifier', job: 'tries to disprove each claim' },
  { key: 'reporting', name: 'Reporting', job: 'writes the report' },
]

export const VERDICT_TONE: Record<ClaimStatus, string> = {
  verified: 'good', partially_supported: 'warn', insufficient_evidence: 'warn', unsupported: 'bad', contradicted: 'bad',
}
export const verdictLabel = (s: ClaimStatus) => s.replace(/_/g, ' ')

export function AgentTrail({ trace, offline, highlight }: { trace: FiveAgentTrace; offline: boolean; highlight: (id: string) => void }) {
  const calls = trace.stages.reduce((n, s) => n + s.llm_calls, 0)
  const seconds = trace.stages.reduce((n, s) => n + s.seconds, 0)
  return (
    <section className="card">
      <h2>Five agents <span className="muted">{calls} AI calls, {seconds.toFixed(1)} s</span></h2>
      {offline && <p className="alert warn">Offline practice mode: canned answers. The Verifier's verdicts here are not real.</p>}
      <ol className="agent-trail">
        {AGENTS.map(a => {
          const runs = trace.stages.filter(s => s.agent === a.key)
          const retries = runs.reduce((n, s) => n + s.errors.length, 0)
          return (
            <li key={a.key}>
              <strong>{a.name}</strong>
              <span className="muted small">{a.job}</span>
              <span className="small">{runs.length === 1 ? 'worked once' : `worked ${runs.length} times`} &middot; {runs.reduce((n, s) => n + s.seconds, 0).toFixed(1)} s</span>
              {retries > 0 && <span className="muted small">{retries} invalid answer{retries === 1 ? '' : 's'} asked again</span>}
            </li>
          )
        })}
      </ol>
      <h3>Claims rejected before the report ({trace.rejected.length})</h3>
      {trace.rejected.length === 0
        ? <p className="muted">None. The verdict on each claim is in the Claims table below.</p>
        : <ul className="plain rejected">
            {trace.rejected.map((v, i) => (
              <li key={i}>
                <Tag tone={VERDICT_TONE[v.status]}>{verdictLabel(v.status)}</Tag>{' '}
                <span>{v.statement}</span>{' '}
                {v.evidence_event_ids.map(id => <button key={id} className="id" onClick={() => highlight(id)}>{id}</button>)}
                <div className="muted small">{v.decided_by === 'code' ? 'Code check' : 'Verifier agent'}, round {v.round}: {v.reason}</div>
              </li>
            ))}
          </ul>}
      <details>
        <summary>Questions from Triage{trace.code_fixes.length > 0 && ` and ${trace.code_fixes.length} correction${trace.code_fixes.length === 1 ? '' : 's'} made by code`}</summary>
        <ul>{trace.triage.questions.map(q => <li key={q}>{q}</li>)}</ul>
        {trace.code_fixes.length > 0 && <><h3>Corrected by code</h3><ul>{trace.code_fixes.map(f => <li key={f}>{f}</li>)}</ul></>}
      </details>
    </section>
  )
}
