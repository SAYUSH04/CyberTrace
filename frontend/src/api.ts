// All calls to the backend. Paths start with /api; Vite forwards them in development.
import type { AuditEntry, Case, CaseSummary, DecisionIn, Evaluation, Health, Overview, LabDetectResult, LabStatus, Metrics, MonitorStatus, NormalisedEvent, Origin, RecentEvents, WazuhStatus, WazuhSyncResult } from './types'

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await fetch(path, init)
  } catch {
    throw new ApiError(0, 'Cannot reach the backend. Is uvicorn running on port 8000?')
  }
  if (!response.ok) {
    let detail = response.statusText
    try {
      const body = await response.json()
      detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail)
    } catch { /* not JSON */ }
    throw new ApiError(response.status, detail)
  }
  return response.json() as Promise<T>
}

const basic = (username: string, password: string) => ({ Authorization: 'Basic ' + btoa(`${username}:${password}`) })

export const api = {
  metrics: (origin: Origin | '') => request<Metrics>(`/api/metrics${origin && `?origin=${origin}`}`),
  evaluation: () => request<Evaluation>('/api/evaluation'),
  overview: (origin: Origin | '' = '') => request<Overview>(`/api/overview${origin && `?origin=${origin}`}`),
  recentEvents: () => request<RecentEvents>('/api/events/recent?limit=12'),
  health: (probe: boolean) => request<Health>(`/api/readiness?probe=${probe}`),
  rollback: (id: string, reason: string, username: string, password: string) =>
    request<Case>(`/api/cases/${id}/rollback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...basic(username, password) },
      body: JSON.stringify({ reviewer: username, reason }),
    }),
  monitorStatus: () => request<MonitorStatus>('/api/monitor'),
  monitorCheckNow: () => request<MonitorStatus & { new_case_ids: string[] }>('/api/monitor/check-now', { method: 'POST' }),
  monitorSet: (on: boolean, username: string, password: string) =>
    request<MonitorStatus>(`/api/monitor/${on ? 'start' : 'stop'}`, { method: 'POST', headers: basic(username, password) }),
  listCases: () => request<CaseSummary[]>('/api/cases'),
  getCase: (id: string) => request<Case>(`/api/cases/${id}`),
  getEvents: (id: string) => request<NormalisedEvent[]>(`/api/cases/${id}/events`),
  getAudit: (id: string) => request<AuditEntry[]>(`/api/cases/${id}/audit`),
  listScenarios: () => request<string[]>('/api/scenarios'),
  submitScenario: (name: string) => request<Case>(`/api/scenarios/${name}/submit`, { method: 'POST' }),
  labStatus: () => request<LabStatus>('/api/lab/status'),
  labDetect: () => request<LabDetectResult>('/api/lab/detect', { method: 'POST' }),
  wazuhStatus: () => request<WazuhStatus>('/api/wazuh/status'),
  wazuhSync: () => request<WazuhSyncResult>('/api/wazuh/sync', { method: 'POST' }),
  analyse: (id: string) => request<Case>(`/api/cases/${id}/analyse`, { method: 'POST' }),
  decide: (id: string, body: DecisionIn, username: string, password: string) =>
    request<Case>(`/api/cases/${id}/decision`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Basic ' + btoa(`${username}:${password}`),
      },
      body: JSON.stringify(body),
    }),
}
