import type { CaseStatus, Severity } from '../types'

const STATUS_TONE: Record<CaseStatus, string> = {
  RECEIVED: 'neutral', ANALYSING: 'info', NEEDS_REVIEW: 'warn', APPROVED: 'info', REJECTED: 'neutral',
  ACTION_EXECUTED: 'info', ESCALATED: 'bad', CLOSED: 'good', FAILED: 'bad',
}

const SEVERITY_TONE: Record<Severity, string> = {
  info: 'neutral', low: 'neutral', medium: 'warn', high: 'bad', critical: 'bad', unknown: 'neutral',
}

export function StatusBadge({ status }: { status: CaseStatus }) {
  return <span className={`badge ${STATUS_TONE[status]}`}>{status.replace('_', ' ')}</span>
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`badge ${SEVERITY_TONE[severity]}`}>{severity}</span>
}

export function Tag({ tone, children }: { tone: string; children: React.ReactNode }) {
  return <span className={`badge ${tone}`}>{children}</span>
}
