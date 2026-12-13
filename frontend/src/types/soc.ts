export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export interface MitreMatch {
  technique_id: string;
  technique_name: string;
  tactic: string;
  tactic_label: string;
  url: string;
  confidence: number;
}

export interface AttackNode {
  node_id: string;
  stage_order: number;
  tactic: string;
  tactic_label: string;
  technique: MitreMatch;
  title: string;
  summary: string;
  timestamp_start: string;
  timestamp_end: string;
  hosts: string[];
  users: string[];
  source_ips: string[];
  event_count: number;
  evidence_event_ids: string[];
  sample_raw_logs: string[];
  parent_node_id: string | null;
}

export interface TicketDraft {
  ticket_id: string;
  title: string;
  priority: Severity;
  executive_summary: string;
  timeframe_utc: string;
  compromised_hosts: string[];
  compromised_users: string[];
  attacker_ips: string[];
  mitre_techniques: string[];
  containment_steps: string[];
  markdown: string;
}

export interface IncidentChain {
  incident_id: string;
  title: string;
  priority: Severity;
  confidence: number;
  summary: string;
  pivot_entities: string[];
  affected_hosts: string[];
  affected_users: string[];
  attacker_ips: string[];
  start_time: string;
  end_time: string;
  attack_tree: AttackNode[];
  ticket_draft: TicketDraft;
}

export interface SuppressedGroup {
  reason: string;
  source: string;
  count: number;
  sample: string;
}

export interface NoiseStats {
  raw_events: number;
  parsed_events: number;
  suppressed_events: number;
  high_signal_events: number;
  noise_reduction_pct: number;
  suppressed_groups: SuppressedGroup[];
}

export interface AnalysisResponse {
  analysis_id: string;
  triage_duration_ms: number;
  llm_mode: 'gemini' | 'openai' | 'deterministic';
  noise_stats: NoiseStats;
  incidents: IncidentChain[];
  parse_warnings: string[];
  window_start: string | null;
  window_end: string | null;
  correlation_window_minutes?: number;
}

export interface SampleInfo {
  id: string;
  filename: string;
  line_count: number;
  title?: string;
  description?: string;
}

export interface ChatMessage {
  role: 'user' | 'assistant';
  content: string;
}

export type LlmProvider = 'auto' | 'gemini' | 'openai' | 'deterministic';

export interface LlmConfigOverride {
  provider: LlmProvider;
  api_key?: string | null;
  model?: string | null;
  base_url?: string | null;
}

export interface LlmTestResponse {
  ok: boolean;
  mode: 'gemini' | 'openai' | 'deterministic';
  message: string;
}

export type ChatActionType =
  | 'set_priority'
  | 'isolate_hosts'
  | 'block_ips'
  | 'disable_users'
  | 'add_containment_steps'
  | 'complete_all_steps'
  | 'update_ticket_summary'
  | 'retriage_window'
  | 'select_incident';

export interface ChatAction {
  action_type: ChatActionType;
  incident_id?: string | null;
  priority?: Severity | null;
  targets: string[];
  steps: string[];
  summary?: string | null;
  window_minutes?: number | null;
  label: string;
}

export interface CommanderLedger {
  isolatedHosts: string[];
  blockedIps: string[];
  disabledUsers: string[];
  completedTickets: string[];
}

export interface ChatResponse {
  answer: string;
  mode: 'gemini' | 'openai' | 'deterministic';
  fallback_reason?: string | null;
  referenced_incidents: string[];
  referenced_techniques: string[];
  actions?: ChatAction[];
}
