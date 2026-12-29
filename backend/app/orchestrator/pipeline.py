"""The case workflow after intake (stages 4-13 of the knowledge document).

    analyse_case:  RECEIVED -> ANALYSING -> NEEDS_REVIEW   (or FAILED)
    decide_case:   NEEDS_REVIEW -> REJECTED -> CLOSED
                   NEEDS_REVIEW -> APPROVED -> ACTION_EXECUTED -> CLOSED | ESCALATED
                   NEEDS_REVIEW -> ESCALATED                       (reviewer escalates)
                   NEEDS_REVIEW -> ANALYSING -> NEEDS_REVIEW        (reviewer asks for more evidence)

Each stage is a plain function that takes the case and returns the updated
case, recording every step in the audit log. In Phase 2 these functions
become LangGraph nodes. Phase 3: AGENT_MODE=five replaces the single agent call with
five agents (agents/five.py); every other stage is the same in both modes.
"""

from collections.abc import Callable
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from ..agents.five import FiveAgentRun, retry_report, run_five
from ..agents.single import AgentError, AgentInput, AgentRun, run_agent
from ..attack import map_techniques
from ..config import settings
from ..db import repository as repo
from ..evidence import check_evidence
from ..evidence.repair import repair_report, tidy_report
from ..evidence.select import select_events
from ..integrations.wazuh import WAZUH_SOURCE
from ..integrations.wazuh_ar import can_run_on, execute_laptop, undo_laptop, verify_laptop
from ..lab import LAB_SOURCE
from ..lab.actions import execute_lab, undo_lab, verify_lab
from ..llm import LLMClient, LLMError
from ..origin import REAL, STORED_SOURCES, origin_of
from ..response.actions import REAL_HOST_ACTIONS, execute_simulated, recommend_on_real_host, undo_simulated
from ..response.policy import check_policy
from ..response.verify import verify_action
from ..scenarios import load_scenario
from ..schemas import (
    ActionStatus,
    ActionType,
    Case,
    CaseStatus,
    CheckOutcome,
    Decision,
    DecisionIn,
    DecisionType,
    EvidenceCheck,
    ReportVersion,
)
from ..tools.threat_intel import SHA256_RE, is_external_ip, lookup_indicators

LLMForCase = Callable[[Case], LLMClient]


class DecisionRefused(Exception):
    """The decision is not allowed (wrong state, wrong action/target, unverified evidence)."""


# ---------- analysis ----------

def _fail(session: Session, case: Case, message: str) -> Case:
    case = case.model_copy(update={"error": message})
    return repo.update_case(session, case, CaseStatus.FAILED, message=f"Case failed: {message}")


def _external_ips(case: Case, events) -> list[str]:
    ips = [case.alert.source_ip] + [e.source_ip for e in events]
    ips += [e.destination.rsplit(":", 1)[0] for e in events if e.destination]
    return [ip for ip in ips if ip]


def _hashes_and_domains(case: Case, events) -> tuple[list[str], list[str]]:
    """Day 22: file hashes and domains in the evidence, for VirusTotal."""
    hashes, domains = [], []
    for raw in [case.alert.raw or {}, *((e.raw or {}) for e in events)]:
        for k in ("sha256", "file_hash"):
            if isinstance(raw.get(k), str):
                hashes.append(raw[k])
        if isinstance(raw.get("domain"), str):
            domains.append(raw["domain"])
    for e in events:
        hashes += SHA256_RE.findall((e.message or "").lower())
        host = (e.destination or "").rsplit(":", 1)[0]
        if host and not is_external_ip(host) and any(c.isalpha() for c in host) and "." in host:
            domains.append(host)
    return hashes, domains


def _ask_agents(llm: LLMClient, data: AgentInput, reviewer_request: str | None,
                previous: AgentRun | None = None, problems: list[str] | None = None) -> AgentRun:
    """One analysis, or the one retry (previous + problems), by the single agent or the five agents."""
    if settings.agent_mode == "five":
        if isinstance(previous, FiveAgentRun):
            return retry_report(llm, data, previous, problems, reviewer_request)
        return run_five(llm, data, reviewer_request)
    feedback = "\n".join(f"- {p}" for p in problems) if problems else None
    return run_agent(llm, data, feedback=feedback, reviewer_request=reviewer_request)


def _answered(run: AgentRun) -> str:
    if not isinstance(run, FiveAgentRun):
        return f"Agent answered after {len(run.attempts)} attempt(s)"
    names = " -> ".join(s.agent for s in run.trace.stages)
    return (f"Five agents answered after {len(run.attempts)} LLM calls ({names}); "
            f"{len(run.trace.rejected)} claim(s) rejected before the report")


def analyse_case(session: Session, case: Case, llm_for_case: LLMForCase,
                 reviewer_request: str | None = None) -> Case:
    case = repo.update_case(session, case.model_copy(update={"error": None}), CaseStatus.ANALYSING)

    # Intake records a failed log search in the audit log; without logs there is nothing to analyse.
    log_search = [a for a in repo.get_audit(session, case.case_id) if a["stage"] == "log_search"]
    if log_search and log_search[-1]["data"].get("status") == "error":
        return _fail(session, case, "the log search failed, so related events are unknown")
    events = repo.get_case_events(session, case.case_id)

    hashes, domains = _hashes_and_domains(case, events)
    intel = lookup_indicators(_external_ips(case, events), hashes, domains, case.log_source)
    repo.add_audit(session, case.case_id, "threat_intel",
                   f"Looked up {len(intel)} indicators: " +
                   (", ".join(f"{t.indicator[:20]} {t.source} {t.status.value}" for t in intel) or "none"),
                   data={"results": [t.model_dump(mode="json") for t in intel]})
    # Day 16: ATT&CK techniques by fixed rules (code, not the LLM), each tied to its events
    techniques = map_techniques(case.alert, events)
    repo.add_audit(session, case.case_id, "attack_mapping",
                   "ATT&CK: " + (", ".join(f"{t.technique_id} {t.name}" for t in techniques) or "no technique matched"),
                   data={"techniques": [t.model_dump(mode="json") for t in techniques]})
    case = repo.update_case(session, case.model_copy(update={"threat_intel": intel, "attack_techniques": techniques}))

    # After several updates a growing case can hold more events than the agent should read.
    events, _ = select_events(case.alert, events, settings.max_events_per_case)
    data = AgentInput(alert=case.alert, events=events, threat_intel=intel,
                      evidence_scope=case.evidence_scope, history=case.history,
                      unavailable_sources=case.unavailable_sources, attack_techniques=techniques)
    try:
        llm = llm_for_case(case)
        run = _ask_agents(llm, data, reviewer_request)
        llm_calls = len(run.attempts)
        check = check_evidence(run.result, case.alert, events, intel, case.unavailable_sources)
        repo.add_audit(session, case.case_id, "agent", _answered(run), actor="agent",
                       data={"model": run.model, "attempt_errors": [a.error for a in run.attempts]})
        fixes: list[str] = []

        def repair():
            fixed, done = repair_report(run.result, case.alert, events, intel, case.unavailable_sources)
            return fixed, done, check_evidence(fixed, case.alert, events, intel, case.unavailable_sources)

        if not check.valid:
            # The first answer is kept for the evaluation: it counts as failed whoever corrects it.
            first = {**check.model_dump(mode="json"), "first_answer": run.result.model_dump(mode="json")}
            fixed, done, fixed_check = repair()
            if fixed_check.valid:  # Day 28: code can put it right, so no second LLM call
                repo.add_audit(session, case.case_id, "evidence_check",
                               f"Evidence check FAILED; code corrected {len(done)} mistake(s): " + "; ".join(done),
                               data={**first, "code_fixes": done})
                run.result, fixes, check = fixed, done, fixed_check
            else:
                # Diagram: "missing IDs: retry once" with the problems fed back.
                repo.add_audit(session, case.case_id, "evidence_check",
                               "Evidence check FAILED; asking the agent once more", data=first)
                run = _ask_agents(llm, data, reviewer_request, previous=run, problems=check.problems)
                # the five-agent retry already includes the calls of its first run
                llm_calls = len(run.attempts) + (0 if isinstance(run, FiveAgentRun) else llm_calls)
                check = check_evidence(run.result, case.alert, events, intel, case.unavailable_sources)
                if not check.valid:
                    fixed, done, fixed_check = repair()
                    if fixed_check.valid:
                        run.result, fixes, check = fixed, done, fixed_check
        run.result, tidied = tidy_report(run.result, events)  # wording only: never changes whether the check passed
        fixes = [*fixes, *tidied]
    except (LLMError, AgentError) as exc:
        return _fail(session, case, f"the agent could not produce a valid answer: {exc}")
    except Exception as exc:  # found in Day 6: an unexpected error left the case stuck in ANALYSING
        return _fail(session, case, f"unexpected error in the agent stage: {type(exc).__name__}: {exc}")

    repo.add_audit(session, case.case_id, "evidence_check",
                   "Evidence check passed" if check.valid else
                   "Evidence check FAILED again: approval is blocked until the case is re-analysed",
                   data=check.model_dump(mode="json"))

    # Day 11: check policy now, so the reviewer sees a refusal before approving (it is checked again at execution).
    precheck = check_policy(run.result.proposed_action)
    repo.add_audit(session, case.case_id, "policy_precheck",
                   ("Policy would allow: " if precheck.allowed else "Policy would REFUSE: ") + precheck.reason,
                   data=precheck.model_dump(mode="json"))

    version = case.report_version + 1
    trace = run.trace if isinstance(run, FiveAgentRun) else None
    repo.add_audit(session, case.case_id, "report", f"Report version {version} ready", actor="agent",
                   data={"report_version": version, "model": run.model, "llm_calls": llm_calls,
                         "agent_mode": "five" if trace else "single",
                         "agent_trace": trace.model_dump(mode="json") if trace else None,
                         "code_fixes": fixes, "agent_result": run.result.model_dump(mode="json")})  # full report kept for traceability
    case = case.model_copy(update={"agent_result": run.result, "agent_model": run.model, "evidence_check": check,
                                   "agent_trace": trace, "code_fixes": fixes,
                                   "policy_precheck": precheck, "report_version": version,
                                   "report_created_at": datetime.now(UTC)})
    return repo.update_case(session, case, CaseStatus.NEEDS_REVIEW,
                            message=f"Report version {version} ready for human review")


# ---------- decision and response ----------

def _check_decision(case: Case, decision: DecisionIn) -> None:
    if case.status != CaseStatus.NEEDS_REVIEW:
        raise DecisionRefused(f"case is {case.status.value}, not NEEDS_REVIEW")
    if decision.report_version != case.report_version:
        raise DecisionRefused(
            f"you decided on report version {decision.report_version}, but the case now has version "
            f"{case.report_version}; reload the case and read the new report first")
    proposed = case.agent_result.proposed_action
    if not decision.matches(proposed):
        raise DecisionRefused(
            f"the decision names {decision.action_type.value} on {decision.target!r}, but the proposal is "
            f"{proposed.action_type.value} on {proposed.target!r}; a decision must name the exact action and target")
    check: EvidenceCheck | None = case.evidence_check
    if decision.decision == DecisionType.APPROVE and not (check and check.valid):
        raise DecisionRefused("the evidence check did not pass, so this report cannot be approved; reject it or re-analyse")
    if decision.decision == DecisionType.APPROVE and case.policy_precheck and not case.policy_precheck.allowed:
        raise DecisionRefused(f"policy would refuse this action ({case.policy_precheck.reason}); "
                              "reject or escalate instead")


def decide_case(session: Session, case: Case, decision_in: DecisionIn, reviewer: str,
                llm_for_case: LLMForCase | None = None) -> Case:
    _check_decision(case, decision_in)
    decision = Decision(**decision_in.model_dump(), case_id=case.case_id, decided_at=datetime.now(UTC))
    case = case.model_copy(update={"decision": decision})
    action = case.agent_result.proposed_action
    detail = f"{action.action_type.value} on {action.target}: {decision.reason}"

    if decision.decision == DecisionType.REJECT:
        case = repo.update_case(session, case, CaseStatus.REJECTED, actor=reviewer, message=f"Rejected {detail}")
        return repo.update_case(session, case, CaseStatus.CLOSED, message="Closed after rejection; no action was run")

    if decision.decision == DecisionType.ESCALATE:
        return repo.update_case(session, case, CaseStatus.ESCALATED, actor=reviewer,
                                message=f"Escalated by the reviewer; no action was run: {decision.reason}")

    if decision.decision == DecisionType.REQUEST_MORE_EVIDENCE:
        if llm_for_case is None:
            raise DecisionRefused("re-analysis is not available here")
        repo.add_audit(session, case.case_id, "decision", f"Reviewer asked for more evidence: {decision.reason}",
                       actor=reviewer, data=decision.model_dump(mode="json"))
        # The old report is kept in report_history; the agent answers again.
        old = ReportVersion(version=case.report_version, agent_result=case.agent_result, agent_model=case.agent_model,
                            evidence_check=case.evidence_check, policy_precheck=case.policy_precheck,
                            created_at=case.report_created_at or decision.decided_at,
                            replaced_because=f"{reviewer} asked for more evidence: {decision.reason}")
        case = case.model_copy(update={"agent_result": None, "evidence_check": None, "agent_trace": None,
                                       "decision": None, "policy_precheck": None, "report_history": [*case.report_history, old]})
        return analyse_case(session, case, llm_for_case, reviewer_request=decision.reason)

    case = repo.update_case(session, case, CaseStatus.APPROVED, actor=reviewer, message=f"Approved {detail}")
    return _respond(session, case)


def _respond(session: Session, case: Case) -> Case:
    action = case.agent_result.proposed_action

    policy = check_policy(action)  # re-checked right before execution
    repo.add_audit(session, case.case_id, "policy", ("Policy allows: " if policy.allowed else "Policy REFUSES: ")
                   + policy.reason, data=policy.model_dump(mode="json"))
    case = case.model_copy(update={"policy": policy})
    if not policy.allowed:
        return repo.update_case(session, case, CaseStatus.ESCALATED,
                                message="Escalated: the approved action is not permitted by policy")

    # Day 14: a real change inside the Docker lab. Day 17: Wazuh cases about the lab server too.
    lab = case.log_source == LAB_SOURCE or (case.log_source == WAZUH_SOURCE and case.alert.host == settings.lab_host)
    # Day 27: an opted-in laptop (WAZUH_AR_HOSTS): run block_ip / disable_account for real through Wazuh.
    if case.log_source == WAZUH_SOURCE and not lab and can_run_on(case.alert.host, action.action_type):
        result = execute_laptop(action, case.alert.host, case.case_id)
        repo.add_audit(session, case.case_id, "action", result.detail, data=result.model_dump(mode="json"))
        case = case.model_copy(update={"action_result": result})
        if result.status == ActionStatus.FAILED:
            return repo.update_case(session, case, CaseStatus.ESCALATED, message="Escalated: the action failed")
        case = repo.update_case(session, case, CaseStatus.ACTION_EXECUTED)
        check = verify_laptop(result, case.case_id)
        repo.add_audit(session, case.case_id, "post_action_check", f"{check.outcome.value}: {check.explanation}",
                       data=check.model_dump(mode="json"))
        case = case.model_copy(update={"post_action_check": check})
        if check.outcome != CheckOutcome.EFFECTIVE:
            return repo.update_case(session, case, CaseStatus.ESCALATED,
                                    message=f"Escalated: {case.alert.host} did not confirm the action")
        return repo.update_case(session, case, CaseStatus.CLOSED, message="Closed: the laptop confirmed the action")
    # Day 24: a Wazuh case about any other real machine: recommend only, never run anything.
    # Day 28: the same for this computer and for alerts sent by another tool.
    if origin_of(case) == REAL and action.action_type in REAL_HOST_ACTIONS:
        result = recommend_on_real_host(action, case.alert.host, case.alert.raw.get("host_os", "linux"))
        repo.add_audit(session, case.case_id, "action", result.detail, data=result.model_dump(mode="json"))
        case = case.model_copy(update={"action_result": result})
        return repo.update_case(session, case, CaseStatus.ESCALATED,
                                message=f"Escalated: the owner of {case.alert.host} must run the recommended commands")
    result = execute_lab(action) if lab else execute_simulated(action, case.log_source)
    repo.add_audit(session, case.case_id, "action", result.detail, data=result.model_dump(mode="json"))
    case = case.model_copy(update={"action_result": result})
    if result.status == ActionStatus.FAILED:
        return repo.update_case(session, case, CaseStatus.ESCALATED, message="Escalated: the action failed")
    case = repo.update_case(session, case, CaseStatus.ACTION_EXECUTED)

    if lab:
        check = verify_lab(action, result)
    else:
        # a real case only gets here with "escalate" or "no action", which change nothing
        later = [] if case.log_source in STORED_SOURCES else load_scenario(case.log_source).post_action_logs
        check = verify_action(action, later)
    repo.add_audit(session, case.case_id, "post_action_check", f"{check.outcome.value}: {check.explanation}",
                   data=check.model_dump(mode="json"))
    case = case.model_copy(update={"post_action_check": check})
    if check.outcome == CheckOutcome.NOT_EFFECTIVE:
        return repo.update_case(session, case, CaseStatus.ESCALATED,
                                message="Escalated: the action did not stop the activity")
    if action.action_type == ActionType.ESCALATE_TO_ANALYST:
        # Found in scenario E: an approved escalation used to end CLOSED, hiding that an analyst still owns it.
        return repo.update_case(session, case, CaseStatus.ESCALATED, message="Escalated to an analyst as approved")
    return repo.update_case(session, case, CaseStatus.CLOSED, message=f"Closed: post-action check {check.outcome.value}")


def rollback_case(session: Session, case: Case, reviewer: str, reason: str) -> Case:
    """Day 19: undo the case's action (e.g. the reviewer found it was a false positive).

    Only a successful, reversible action can be undone, and only once. The case stays CLOSED or
    ESCALATED; the undo, its commands and the reviewer's reason go on the case and in the audit log.
    """
    from ..schemas import REVERSIBLE_ACTIONS, ActionStatus, Rollback

    done = case.action_result
    if done is None or done.status != ActionStatus.SUCCEEDED:
        raise DecisionRefused("there is no successful action on this case to undo")
    if case.rollback is not None and case.rollback.result.status == ActionStatus.SUCCEEDED:
        raise DecisionRefused("the action was already undone")
    if done.action_type not in REVERSIBLE_ACTIONS:
        raise DecisionRefused(f"{done.action_type.value} cannot be undone (the process is gone or the old password "
                              "is not kept); the reviewer must fix this by hand")
    result = (undo_simulated(done) if done.simulated
              else undo_laptop(done, case.case_id) if done.executed_on else undo_lab(done))
    rollback = Rollback(reviewer=reviewer, reason=reason, result=result, rolled_back_at=datetime.now(UTC))
    repo.add_audit(session, case.case_id, "rollback", f"{result.detail} (reason: {reason})", actor=reviewer,
                   data=rollback.model_dump(mode="json"))
    return repo.update_case(session, case.model_copy(update={"rollback": rollback}), actor=reviewer,
                            message="Action undone" if result.status == ActionStatus.SUCCEEDED else "Undo failed")
