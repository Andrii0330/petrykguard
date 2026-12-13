from __future__ import annotations

from datetime import datetime
from typing import Literal
from pydantic import BaseModel, Field


Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
LogSource = Literal["syslog", "windows", "auth", "unknown"]


class NormalizedEvent(BaseModel):
    """Canonical representation of a parsed security log event."""

    event_id: str
    timestamp: datetime
    source: LogSource
    host: str = "unknown"
    program: str = ""
    event_code: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    user: str | None = None
    action: str = "OBSERVED"
    process_name: str | None = None
    command_line: str | None = None
    message: str
    raw_line: str
    is_noise_candidate: bool = False
    noise_reason: str | None = None
    signal_tags: list[str] = Field(default_factory=list)


class MitreMatch(BaseModel):
    """Verified MITRE ATT&CK Enterprise technique mapping."""

    technique_id: str
    technique_name: str
    tactic: str
    tactic_label: str
    url: str
    confidence: float = Field(ge=0.0, le=1.0)


class AttackNode(BaseModel):
    """Single stage inside a correlated attack tree."""

    node_id: str
    stage_order: int
    tactic: str
    tactic_label: str
    technique: MitreMatch
    title: str
    summary: str
    timestamp_start: datetime
    timestamp_end: datetime
    hosts: list[str] = Field(default_factory=list)
    users: list[str] = Field(default_factory=list)
    source_ips: list[str] = Field(default_factory=list)
    event_count: int
    evidence_event_ids: list[str] = Field(default_factory=list)
    sample_raw_logs: list[str] = Field(default_factory=list)
    parent_node_id: str | None = None
    parent_node_ids: list[str] = Field(default_factory=list)
    pivot_reason: str | None = None


class TicketDraft(BaseModel):
    """Actionable SOC incident ticket ready for escalation."""

    ticket_id: str
    title: str
    priority: Severity
    executive_summary: str
    timeframe_utc: str
    compromised_hosts: list[str] = Field(default_factory=list)
    compromised_users: list[str] = Field(default_factory=list)
    attacker_ips: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    containment_steps: list[str] = Field(default_factory=list)
    markdown: str
    language: Literal["uk", "en"] = "uk"
    enriched_by_llm: bool = False


class IncidentChain(BaseModel):
    """Correlated multi-stage security incident."""

    incident_id: str
    title: str
    priority: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str
    pivot_entities: list[str] = Field(default_factory=list)
    affected_hosts: list[str] = Field(default_factory=list)
    affected_users: list[str] = Field(default_factory=list)
    attacker_ips: list[str] = Field(default_factory=list)
    start_time: datetime
    end_time: datetime
    attack_tree: list[AttackNode] = Field(default_factory=list)
    ticket_draft: TicketDraft


class SuppressedGroup(BaseModel):
    """Summary of a collapsed/suppressed alert-fatigue noise cluster."""

    reason: str
    source: str
    count: int
    sample: str


class NoiseStats(BaseModel):
    """Alert-fatigue suppression metrics."""

    raw_events: int
    parsed_events: int
    suppressed_events: int
    high_signal_events: int
    noise_reduction_pct: float
    suppressed_groups: list[SuppressedGroup] = Field(default_factory=list)


class AnalysisResponse(BaseModel):
    """Full response from the SOC log triage pipeline."""

    analysis_id: str
    triage_duration_ms: int
    llm_mode: Literal["gemini", "openai", "deterministic"]
    noise_stats: NoiseStats
    incidents: list[IncidentChain] = Field(default_factory=list)
    parse_warnings: list[str] = Field(default_factory=list)
    window_start: datetime | None = None
    window_end: datetime | None = None
    correlation_window_minutes: int = 120


class LlmConfigOverride(BaseModel):
    """Optional per-request AI provider configuration from the web UI."""

    provider: Literal["auto", "gemini", "openai", "deterministic"] = "auto"
    api_key: str | None = None
    model: str | None = None
    base_url: str | None = None


class LlmTestResponse(BaseModel):
    ok: bool
    mode: Literal["gemini", "openai", "deterministic"]
    message: str


class AnalyzeTextRequest(BaseModel):
    """JSON payload for analyzing pasted or sample logs."""

    raw_logs: str = Field(min_length=1)
    start_time: datetime | None = None
    end_time: datetime | None = None
    scenario_name: str | None = None
    correlation_window_minutes: int = Field(default=120, ge=1, le=1440)
    language: Literal["uk", "en"] = "uk"
    enrich_tickets_with_llm: bool = True
    llm_config: LlmConfigOverride | None = None


class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str


class ChatRequest(BaseModel):
    """Analyst chatbot query grounded in an active analysis result."""

    question: str = Field(min_length=1)
    analysis: AnalysisResponse
    history: list[ChatMessage] = Field(default_factory=list)
    llm_config: LlmConfigOverride | None = None


ChatActionType = Literal[
    "set_priority",
    "isolate_hosts",
    "block_ips",
    "disable_users",
    "add_containment_steps",
    "complete_all_steps",
    "update_ticket_summary",
    "retriage_window",
    "select_incident",
]


class ChatAction(BaseModel):
    """Executable workspace mutation authorized by the SOC AI Incident Commander."""

    action_type: ChatActionType
    incident_id: str | None = None
    priority: Severity | None = None
    targets: list[str] = Field(default_factory=list)
    steps: list[str] = Field(default_factory=list)
    summary: str | None = None
    window_minutes: int | None = None
    label: str


class ChatResponse(BaseModel):
    answer: str
    mode: Literal["gemini", "openai", "deterministic"]
    fallback_reason: str | None = None
    referenced_incidents: list[str] = Field(default_factory=list)
    referenced_techniques: list[str] = Field(default_factory=list)
    actions: list[ChatAction] = Field(default_factory=list)
