import type { CaseStatus, Severity } from '../types'

const STATUS_TONE: Record<CaseStatus, string> = {
  RECEIVED: 'neutral', ANALYSING: 'info', NEEDS_REVIEW: 'warn', APPROVED: 'info', REJECTED: 'neutral',
  ACTION_EXECUTED: 'info', ESCALATED: 'bad', CLOSED: 'good', FAILED: 'bad',
}

const SEVERITY_TONE: Record<Severity, string> = {
  info: 'neutral', low: 'neutral', medium: 'warn', high: 'bad', critical: 'bad', unknown: 'neutral',
}

/** One colour per severity, used by badges, row stripes and the severity chart. */
export const SEVERITY_COLOR: Record<string, string> = {
  critical: 'var(--sev-critical)', high: 'var(--sev-high)', medium: 'var(--sev-medium)',
  low: 'var(--sev-low)', info: 'var(--sev-info)', unknown: 'var(--sev-unknown)',
}

export function StatusBadge({ status }: { status: CaseStatus }) {
  return <span className={`badge status ${STATUS_TONE[status]}`}><i />{status.replace('_', ' ').toLowerCase()}</span>
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`badge sev sev-${severity} ${SEVERITY_TONE[severity]}`}>{severity}</span>
}

export function Tag({ tone, children }: { tone: string; children: React.ReactNode }) {
  return <span className={`badge ${tone}`}>{children}</span>
}
