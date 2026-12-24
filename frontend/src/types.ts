// Mirrors backend/app/schemas/. Keep in step when a schema changes.

export type CaseStatus =
  | 'RECEIVED' | 'ANALYSING' | 'NEEDS_REVIEW' | 'APPROVED' | 'REJECTED'
  | 'ACTION_EXECUTED' | 'ESCALATED' | 'CLOSED' | 'FAILED'

// Day 28: real = a real computer, lab = our Docker attack lab, practice = a made-up scenario
export type Origin = 'real' | 'lab' | 'practice'
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical' | 'unknown'
export type ActionType = 'block_ip' | 'disable_account' | 'isolate_host' | 'kill_process' | 'quarantine_file'
  | 'reset_password' | 'escalate_to_analyst' | 'no_action'

export interface Entities {
  users: string[]; hosts: string[]; ips: string[]; domains: string[]; processes: string[]
}

export interface Alert {
  alert_id: string; source: string; rule_name: string; description: string; timestamp: string
  severity: Severity; user: string | null; host: string | null; source_ip: string | null
  raw: Record<string, unknown>
}

export interface NormalisedEvent {
  event_id: string; timestamp: string; source: string; event_type: string
  outcome: 'success' | 'failure' | 'unknown'
  principal: string | null; asset_id: string | null; source_ip: string | null
  destination: string | null; process: string | null; message: string | null
}

export interface Claim {
  claim_id: string; statement: string; claim_type: 'observation' | 'inference' | 'recommendation'
  evidence_event_ids: string[]; contradicting_event_ids: string[]
}

export interface ProposedAction {
  action_type: ActionType; target: string | null; reason: string
  expected_benefit: string; possible_impact: string; reversible: boolean
}

export interface AgentResult {
  alert_category: string; severity: Severity; confidence: 'low' | 'medium' | 'high'
  confidence_reason: string; summary: string; affected_entities: Entities
  timeline: { timestamp: string; event_id: string; description: string }[]
  claims: Claim[]; unknowns: string[]; proposed_action: ProposedAction
}

export interface IntelResult {
  intel_id: string; indicator: string; status: 'found' | 'not_found' | 'error'; source: string
  abuse_confidence_score: number | null; total_reports: number | null
  country: string | null; usage_type: string | null; error: string | null; retrieved_at: string
  isp?: string | null; domain?: string | null; last_reported_at?: string | null
  // Day 22: VirusTotal
  indicator_type?: 'ip' | 'sha256' | 'domain'; vt_malicious?: number | null; vt_suspicious?: number | null
  vt_engines?: number | null; vt_reputation?: number | null; threat_label?: string | null
  file_type?: string | null; file_name?: string | null; as_owner?: string | null
  // Day 23: AlienVault OTX, ThreatFox, MalwareBazaar
  otx_pulses?: number | null; report_names?: string[]; malware_family?: string | null; tags?: string[]
  ioc_confidence?: number | null; first_seen?: string | null
}

// Day 16: ATT&CK technique matched by a code rule
export interface AttackTechnique {
  technique_id: string; name: string; tactic: string; url: string; event_ids: string[]; why: string
  // Day 21: from MITRE's official ATT&CK data
  description?: string; mitigations?: { id: string | null; name: string; how: string }[]; attack_version?: string | null
}

export interface EvidenceCheck {
  valid: boolean; cited_event_ids: string[]; missing_event_ids: string[]; problems: string[]; warnings: string[]; flagged_claim_ids?: string[]
}

// Phase 3: five agents (null for the single agent)
export type ClaimStatus = 'verified' | 'partially_supported' | 'unsupported' | 'contradicted' | 'insufficient_evidence'
export interface ClaimVerdict {
  claim_id: string; claim_type: Claim['claim_type']; statement: string; evidence_event_ids: string[]
  status: ClaimStatus; decided_by: string; reason: string; round: number
}
export interface FiveAgentTrace {
  triage: { alert_category: string; preliminary_severity: Severity; missing_context: string[]; questions: string[] }
  stages: { agent: string; round: number; llm_calls: number; seconds: number; errors: string[] }[]
  verdicts: ClaimVerdict[]; rejected: ClaimVerdict[]; code_fixes: string[]
}

export type DecisionType = 'approve' | 'reject' | 'request_more_evidence' | 'escalate'

export interface Decision {
  decision: DecisionType; reviewer: string; reason: string
  action_type: ActionType; target: string | null; case_id: string; decided_at: string
}

export interface ActionResult {
  action_type: ActionType; target: string | null; status: 'succeeded' | 'failed' | 'recommended'
  simulated: boolean; detail: string; executed_at: string; commands?: string[]; executed_on?: string | null
}

export interface Case {
  case_id: string; status: CaseStatus; alert: Alert; log_source: string
  related_event_ids: string[]; unavailable_sources: Record<string, string>; threat_intel: IntelResult[]
  attack_techniques?: AttackTechnique[]
  agent_result: AgentResult | null; agent_model: string | null
  evidence_check: EvidenceCheck | null; decision: Decision | null
  agent_trace?: FiveAgentTrace | null
  report_version: number; report_created_at: string | null
  policy_precheck: { allowed: boolean; reason: string } | null
  report_history: ReportVersion[]
  policy: { allowed: boolean; reason: string } | null
  action_result: ActionResult | null
  rollback?: { reviewer: string; reason: string; result: ActionResult; rolled_back_at: string } | null
  post_action_check: { outcome: 'effective' | 'not_effective' | 'inconclusive' | 'not_applicable'
    explanation: string; evidence_event_ids: string[]; evidence_events: NormalisedEvent[]; checked_at: string } | null
  error: string | null; created_at: string; updated_at: string
  evidence_scope?: { matching_events: number; given_to_agent: number; counts_by_type: Record<string, number> } | null
  history?: {
    watching_since?: string
    earlier_successful_logins_of_user?: { user: string; total: number; from: Record<string, number> }
    earlier_events_from_ip?: { ip: string; total: number; by_type: Record<string, number> }
    earlier_cases?: { case_id: string; date: string; rule: string; in_common: string[]; proposed_action: string | null
      human_decision: string; human_reason: string }[]
  } | null
  code_fixes?: string[]
  origin?: Origin
}

export interface RecentEvents {
  events: NormalisedEvent[]
  sources: Record<string, { events: number; last_event_at: string; machines: number }>
}

export interface ReportVersion {
  version: number; agent_result: AgentResult; agent_model: string | null
  evidence_check: EvidenceCheck | null; policy_precheck: { allowed: boolean; reason: string } | null
  created_at: string; replaced_because: string
}

export interface CaseSummary {
  case_id: string; status: CaseStatus; rule_name: string; severity: Severity
  user: string | null; host: string | null; source_ip: string | null
  related_events: number; created_at: string; origin: Origin
  response?: string | null; outcome?: string | null
}

export interface AuditEntry {
  timestamp: string; stage: string; actor: string; message: string; data: Record<string, unknown>
}

export interface DecisionIn {
  decision: DecisionType; reviewer: string; reason: string
  action_type: ActionType; target: string | null; report_version: number
}

// Day 14: the Docker attack lab
export interface LabStatus {
  running: boolean; error?: string; log_events?: number
  blocked_ips?: string[]; locked_accounts?: string[]; isolated?: boolean; quarantined_files?: string[]
}
export interface WazuhStatus { running: boolean; error?: string; alerts?: number; high_level_alerts?: number; min_level?: number }
export interface WazuhSyncResult { wazuh_alerts: number; case_alerts: number; new_case_ids: string[]; already_open: string[] }
export interface LabDetectResult { log_events: number; alerts_found: number; new_case_ids: string[]; already_open: string[] }

// Day 18: the live monitor (GET /api/monitor)
export interface MonitorSource { available: boolean; events?: number; alerts?: number; new_cases?: number; read_ms?: number; error?: string; unreadable?: Record<string, string> }
export interface MonitorStatus {
  running: boolean
  interval_seconds: number
  rounds: number
  cases_opened: number
  last_round_at: string | null
  analysis_queue: number
  waiting_for_quota?: number
  dashboards_connected: number
  sources: Record<string, MonitorSource>
}

// Day 19: GET /api/metrics
export interface TimeSummary { n: number; median: number | null; mean: number | null; max: number | null }
export interface Metrics {
  cases: number
  by_status: Record<string, number>
  waiting_for_review: number
  times_seconds: Record<'detect' | 'analyse' | 'decide' | 'contain', TimeSummary>
  decisions: Record<string, number>
  actions_undone: number
  post_action_checks: Record<string, number>
  reanalysed_cases: number
}

// Day 25: evaluation numbers
export interface EvalRates {
  cases: number; analysed: number; first_try_pass: number; final_pass: number; first_claims: number; first_flagged: number
  final_claims: number; final_cited_claims: number; approved: number; rejected: number; escalated: number; more_evidence: number
  actions_run: number; actions_failed: number; actions_recommended: number; checks_effective: number; checks_done: number
  first_try_pass_rate: number | null; hallucination_rate: number | null; unsupported_claim_rate: number | null
  final_pass_rate: number | null; evidence_coverage: number | null; reviewer_agreement: number | null
  action_success_rate: number | null; effective_rate: number | null
}
export interface Accuracy { correct: number; judged: number }
export interface SavedRun { file: string; summary: Record<string, unknown> & {
  severity_accuracy?: Accuracy; action_accuracy?: Accuracy; key_evidence_recall?: Accuracy
  runs?: number; answered?: number; first_try_pass?: number; expectations_met?: number
  case_failures?: number; avg_llm_calls?: number; avg_seconds?: number
  planted?: number; caught?: number; false_alarms?: number; clean_answers?: number } }
export interface Evaluation {
  cases: { all: EvalRates; by_source: Record<string, EvalRates> }
  times_seconds: Record<'detect' | 'analyse' | 'decide' | 'contain', TimeSummary>
  human_baseline: { analyse: number | null; contain: number | null; note: string }
  saved: { planted: SavedRun | null; live: SavedRun | null; live_five: SavedRun | null; canned: SavedRun | null }
}

// Day 26: overview and health
export interface Overview {
  cases: number; open: number; needs_review: number; critical_or_high: number; contained: number
  by_severity: Record<string, number>; by_status: Record<string, number>; by_source: Record<string, number>
  last_24h: { hour: string; cases: number }[]
  top_ips: [string, number][]; top_hosts: [string, number][]; top_techniques: { id: string; name: string; cases: number }[]
}
export interface HealthCheck { name: string; state: 'OK' | 'MISSING' | 'FAILED'; detail: string; group: string }
export interface Health { checks: HealthCheck[]; ok: number; missing: number; failed: number; probed: boolean }
