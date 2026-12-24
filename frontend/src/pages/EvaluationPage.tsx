// Day 25: the evaluation numbers for the project review: hallucination, accuracy, response time.
import { useCallback, useEffect, useMemo, useState } from 'react'
import { api } from '../api'
import { duration } from '../components/MetricsBar'
import { throttle, useLiveEvents } from '../live'
import type { Accuracy, EvalRates, Evaluation, SavedRun } from '../types'

const pct = (v: number | null) => (v === null ? '-' : `${v.toFixed(v % 1 ? 1 : 0)}%`)
const frac = (a: number, b: number) => (b ? `${a} of ${b}` : 'no data yet')

function Bar({ value, tone }: { value: number | null; tone: 'good' | 'bad' }) {
  return <div className="bar"><span className={tone} style={{ width: `${value ?? 0}%` }} /></div>
}

function Big({ label, value, sub, tone, help }: { label: string; value: number | null; sub: string; tone: 'good' | 'bad'; help: string }) {
  return (
    <div className="tile" title={help}>
      <div className="muted small">{label}</div>
      <div className="value">{pct(value)}</div>
      <Bar value={value} tone={tone} />
      <div className="muted small">{sub}</div>
    </div>
  )
}

function Row({ name, r }: { name: string; r: EvalRates }) {
  return (
    <tr>
      <td><strong>{name}</strong></td>
      <td>{r.analysed}</td>
      <td>{pct(r.hallucination_rate)}</td>
      <td>{pct(r.unsupported_claim_rate)} <span className="muted small">({r.first_flagged}/{r.first_claims})</span></td>
      <td>{pct(r.final_pass_rate)}</td>
      <td>{pct(r.evidence_coverage)}</td>
      <td>{pct(r.reviewer_agreement)} <span className="muted small">({r.approved}/{r.approved + r.rejected})</span></td>
      <td>{frac(r.checks_effective, r.checks_done)}</td>
    </tr>
  )
}

function Acc({ label, a }: { label: string; a?: Accuracy }) {
  if (!a) return null
  const v = a.judged ? (100 * a.correct) / a.judged : null
  return <li><strong>{label}:</strong> {frac(a.correct, a.judged)} ({pct(v)})</li>
}

/** Phase 3: latest live run of each version. Only like-for-like rows (docs/FIVE_AGENTS.md says why). */
function Versions({ single, five }: { single: SavedRun; five: SavedRun }) {
  const a = single.summary, b = five.summary
  const acc = (x?: Accuracy) => (x ? `${frac(x.correct, x.judged)} (${pct(x.judged ? (100 * x.correct) / x.judged : null)})` : '-')
  const met = (s: SavedRun['summary']) => acc({ correct: s.expectations_met ?? 0, judged: s.runs ?? 0 })
  const rows: [string, string, string][] = [
    ['Severity', acc(a.severity_accuracy), acc(b.severity_accuracy)],
    ['Proposed action and target', acc(a.action_accuracy), acc(b.action_accuracy)],
    ['Cites all the key evidence', acc(a.key_evidence_recall), acc(b.key_evidence_recall)],
    ['All expectations met', met(a), met(b)],
    ['Ended with no report', frac(a.case_failures ?? 0, a.runs ?? 0), frac(b.case_failures ?? 0, b.runs ?? 0)],
    ['Seconds per case', String(a.avg_seconds ?? '-'), String(b.avg_seconds ?? '-')],
    ['AI calls per report', String(a.avg_llm_calls || '-'), String(b.avg_llm_calls || '-')],
  ]
  return (
    <section className="card">
      <h2>Single agent and five agents</h2>
      <table>
        <thead><tr><th>Measure</th><th>Single agent</th><th>Five agents</th></tr></thead>
        <tbody>{rows.map(([l, x, y]) => <tr key={l}><td>{l}</td><td>{x}</td><td>{y}</td></tr>)}</tbody>
      </table>
      <p className="muted small">Latest live runs: {single.file} and {five.file}.{a.runs !== b.runs && ' They have a different number of runs, so compare the percentages with care.'}</p>
    </section>
  )
}

export function EvaluationPage() {
  const [d, setD] = useState<Evaluation | null>(null)
  const [error, setError] = useState<string | null>(null)
  const load = useCallback(() => { api.evaluation().then(x => { setD(x); setError(null) }).catch(e => setError(String(e.message ?? e))) }, [])
  useEffect(() => { load() }, [load])
  const reload = useMemo(() => throttle(load, 2000), [load])
  useLiveEvents(useCallback(() => reload(), [reload]))
  if (error) return <div className="alert bad">{error}</div>
  if (!d) return <p className="muted">Loading…</p>
  const all = d.cases.all
  const run = d.saved.live ?? d.saved.canned
  const human = d.human_baseline
  const times: { key: keyof Evaluation['times_seconds']; label: string; human: number | null }[] = [
    { key: 'detect', label: 'Detect (attack → case)', human: null },
    { key: 'analyse', label: 'Analyse (case → AI report)', human: human.analyse },
    { key: 'decide', label: 'Human decision', human: null },
    { key: 'contain', label: 'Contain (attack → action done)', human: human.contain },
  ]
  return (
    <>
      <div className="page-head"><div><h1>Evaluation</h1><p className="muted">How often the AI is right, how often it makes things up, and how fast it is.</p></div>
        <span className="muted small">Updates live. For the report: <code>python scripts/evaluate.py report</code></span></div>
      <section className="card metrics eval">
        <Big label="Hallucination rate" value={all.hallucination_rate} tone="bad"
          sub={`first answers that failed the evidence check · ${frac(all.analysed - all.first_try_pass, all.analysed)}`}
          help="Share of AI first answers with at least one claim the evidence check could not back with a record" />
        <Big label="Unsupported claims" value={all.unsupported_claim_rate} tone="bad"
          sub={`claims flagged in first answers · ${frac(all.first_flagged, all.first_claims)}`}
          help="Claims flagged by the evidence check / all claims, in first answers" />
        <Big label="Passed after one retry" value={all.final_pass_rate} tone="good"
          sub={frac(all.final_pass, all.analysed)} help="Reports that pass the evidence check after the one automatic retry" />
        <Big label="Reviewer agreed" value={all.reviewer_agreement} tone="good"
          sub={`approved vs rejected · ${frac(all.approved, all.approved + all.rejected)}`}
          help="On real cases the human reviewer is the judge: how often they approved the action the AI proposed" />
        <Big label="Actions effective" value={all.effective_rate} tone="good"
          sub={`post-action check · ${frac(all.checks_effective, all.checks_done)}`}
          help="Approved actions whose post-action check found the activity stopped" />
      </section>

      <section className="card">
        <h2>By source</h2>
        <table>
          <thead><tr><th>Source</th><th>Analysed</th><th>Hallucination</th><th>Unsupported claims</th><th>Pass after retry</th>
            <th>Evidence coverage</th><th>Reviewer agreed</th><th>Effective</th></tr></thead>
          <tbody>
            <Row name="All" r={all} />
            {Object.entries(d.cases.by_source).map(([k, r]) => <Row key={k} name={k} r={r} />)}
          </tbody>
        </table>
      </section>

      <section className="card">
        <h2>Response time</h2>
        <table>
          <thead><tr><th>Step</th><th>CyberTrace (median)</th><th>Worst</th><th>Cases</th><th>Human baseline</th><th>Faster by</th></tr></thead>
          <tbody>{times.map(t => {
            const s = d.times_seconds[t.key]
            const x = t.human && s.median ? t.human / s.median : null
            return <tr key={t.key}><td>{t.label}</td><td>{duration(s.median)}</td><td>{duration(s.max)}</td><td>{s.n}</td>
              <td>{t.human ? duration(t.human) : <span className="muted">-</span>}</td>
              <td>{x ? `${x.toFixed(1)}×` : <span className="muted">-</span>}</td></tr>
          })}</tbody>
        </table>
        <p className="muted small">{human.note || 'Human baseline: not measured yet. Time a team member handling the same lab attack by hand and set HUMAN_ANALYSE_SECONDS and HUMAN_CONTAIN_SECONDS in .env.'}</p>
      </section>

      <section className="card">
        <h2>Accuracy on scenarios with a known right answer</h2>
        {run ? <ul className="plain">
          <Acc label="Severity" a={run.summary.severity_accuracy} />
          <Acc label="Proposed action and target" a={run.summary.action_accuracy} />
          <Acc label="Cites all the key evidence" a={run.summary.key_evidence_recall} />
          <li><strong>All expectations met:</strong> {frac(run.summary.expectations_met ?? 0, run.summary.runs ?? 0)} <span className="muted small">({run.file}{d.saved.live ? '' : ', canned answers, not the real model'})</span></li>
        </ul> : <p className="muted">Not run yet: <code>python scripts/evaluate.py live --repeat 3</code></p>}
        {d.saved.planted && <p><strong>Planted mistakes caught:</strong> {frac(d.saved.planted.summary.caught ?? 0, d.saved.planted.summary.planted ?? 0)}, false alarms {d.saved.planted.summary.false_alarms ?? 0} <span className="muted small">({d.saved.planted.file})</span></p>}
      </section>
      {d.saved.live && d.saved.live_five && <Versions single={d.saved.live} five={d.saved.live_five} />}
    </>
  )
}
