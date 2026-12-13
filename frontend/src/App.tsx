import { Shield, SlidersHorizontal } from 'lucide-react';
import { useEffect, useState } from 'react';
import {
  analyzeRawLogs,
  analyzeUploadedFile,
  fetchHealth,
  fetchSampleContent,
  fetchSamples,
} from './api/socClient';
import { AiSettingsModal } from './components/AiSettingsModal';
import { AnalystChat } from './components/AnalystChat';
import { AttackTree } from './components/AttackTree';
import { KpiStrip } from './components/KpiStrip';
import { LogIngestPanel } from './components/LogIngestPanel';
import { TicketDraftPanel } from './components/TicketDraftPanel';
import type {
  AnalysisResponse,
  ChatAction,
  CommanderLedger,
  LlmConfigOverride,
} from './types/soc';
import { toUtcIso } from './utils/logIngest';

const AI_CONFIG_STORAGE_KEY = 'kness_soc_ai_config';

const EMPTY_LEDGER: CommanderLedger = {
  isolatedHosts: [],
  blockedIps: [],
  disabledUsers: [],
  completedTickets: [],
};

function loadInitialAiConfig(): LlmConfigOverride {
  try {
    const raw = sessionStorage.getItem(AI_CONFIG_STORAGE_KEY);
    if (!raw) return { provider: 'auto' };
    const parsed = JSON.parse(raw) as LlmConfigOverride;
    if (parsed && parsed.provider) return parsed;
  } catch {
    // ignore storage errors
  }
  return { provider: 'auto' };
}

function resolveEffectiveAiLabel(
  cfg: LlmConfigOverride,
  serverMode: string,
): 'gemini' | 'openai' | 'deterministic' {
  if (cfg.provider === 'deterministic') return 'deterministic';
  if (cfg.provider === 'gemini') {
    return cfg.api_key || serverMode === 'gemini' ? 'gemini' : 'deterministic';
  }
  if (cfg.provider === 'openai') {
    return cfg.api_key || serverMode === 'openai' ? 'openai' : 'deterministic';
  }
  if (cfg.api_key) {
    return (cfg.api_key.startsWith('AIza') || cfg.api_key.startsWith('AQ.')) && !cfg.base_url
      ? 'gemini'
      : 'openai';
  }
  if (serverMode === 'gemini' || serverMode === 'openai') return serverMode;
  return 'deterministic';
}

export function App() {
  const [rawLogs, setRawLogs] = useState('');
  const [startTime, setStartTime] = useState('');
  const [endTime, setEndTime] = useState('');
  const [analysis, setAnalysis] = useState<AnalysisResponse | null>(null);
  const [commanderLedger, setCommanderLedger] = useState<CommanderLedger>(EMPTY_LEDGER);
  const [selectedIncidentIdx, setSelectedIncidentIdx] = useState(0);
  const [isLoading, setIsLoading] = useState(false);
  const [sampleLoading, setSampleLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [healthInfo, setHealthInfo] = useState<{
    mitre_techniques_loaded: number;
    llm_mode: string;
  } | null>(null);
  const [llmConfig, setLlmConfig] = useState<LlmConfigOverride>(loadInitialAiConfig);
  const [aiModalOpen, setAiModalOpen] = useState(false);
  const [aiFullWidth, setAiFullWidth] = useState(true);

  const handleSaveAiConfig = (next: LlmConfigOverride) => {
    setLlmConfig(next);
    try {
      sessionStorage.setItem(AI_CONFIG_STORAGE_KEY, JSON.stringify(next));
    } catch {
      // ignore storage errors
    }
  };

  const effectiveAiMode = resolveEffectiveAiLabel(
    llmConfig,
    healthInfo?.llm_mode ?? 'deterministic',
  );

  useEffect(() => {
    fetchHealth()
      .then((h) => setHealthInfo(h))
      .catch(() => setHealthInfo(null));
  }, []);

  const handleLoadSample = async (sampleId: string) => {
    setSampleLoading(true);
    setError(null);
    try {
      const text = await fetchSampleContent(sampleId);
      setRawLogs(text);
      const res = await analyzeRawLogs({
        raw_logs: text,
        start_time: toUtcIso(startTime),
        end_time: toUtcIso(endTime),
        llm_config: llmConfig,
      });
      setAnalysis(res);
      setCommanderLedger(EMPTY_LEDGER);
      setSelectedIncidentIdx(0);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Не вдалося завантажити сценарій');
    } finally {
      setSampleLoading(false);
    }
  };

  const handleQuickStartDefaultSample = async () => {
    setSampleLoading(true);
    setError(null);
    try {
      const list = await fetchSamples();
      const targetId = list[0]?.id ?? 'kness_scada_ransomware_crisis';
      await handleLoadSample(targetId);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Не вдалося завантажити демо-сценарій');
      setSampleLoading(false);
    }
  };

  const handleAnalyzeText = async (windowOverride?: number) => {
    if (!rawLogs.trim()) return;
    setIsLoading(true);
    setError(null);
    try {
      const res = await analyzeRawLogs({
        raw_logs: rawLogs,
        start_time: toUtcIso(startTime),
        end_time: toUtcIso(endTime),
        correlation_window_minutes: windowOverride,
        llm_config: llmConfig,
      });
      setAnalysis(res);
      setCommanderLedger(EMPTY_LEDGER);
      setSelectedIncidentIdx(0);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Помилка аналізу логів');
    } finally {
      setIsLoading(false);
    }
  };

  const handleUploadFile = async (file: File) => {
    setIsLoading(true);
    setError(null);
    try {
      const textPreview = await file.text();
      setRawLogs(textPreview);
      const res = await analyzeUploadedFile({
        file,
        start_time: toUtcIso(startTime),
        end_time: toUtcIso(endTime),
        llm_config: llmConfig,
      });
      setAnalysis(res);
      setCommanderLedger(EMPTY_LEDGER);
      setSelectedIncidentIdx(0);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Помилка завантаження файлу');
    } finally {
      setIsLoading(false);
    }
  };

  const handleApplyCommanderActions = (actions: ChatAction[]) => {
    if (!actions.length) return;

    const retriageAct = actions.find(
      (a) => a.action_type === 'retriage_window' && a.window_minutes,
    );
    if (retriageAct?.window_minutes && rawLogs.trim()) {
      void handleAnalyzeText(retriageAct.window_minutes);
      return;
    }

    setCommanderLedger((prev) => {
      const isolated = new Set(prev.isolatedHosts);
      const blocked = new Set(prev.blockedIps);
      const disabled = new Set(prev.disabledUsers);
      const completed = new Set(prev.completedTickets);

      for (const act of actions) {
        if (act.action_type === 'isolate_hosts') {
          act.targets.forEach((h) => isolated.add(h));
        } else if (act.action_type === 'block_ips') {
          act.targets.forEach((ip) => blocked.add(ip));
        } else if (act.action_type === 'disable_users') {
          act.targets.forEach((u) => disabled.add(u));
        } else if (act.action_type === 'complete_all_steps' && act.incident_id) {
          completed.add(act.incident_id);
        }
      }

      return {
        isolatedHosts: Array.from(isolated),
        blockedIps: Array.from(blocked),
        disabledUsers: Array.from(disabled),
        completedTickets: Array.from(completed),
      };
    });

    setAnalysis((prev) => {
      if (!prev) return prev;
      let nextIncidents = [...prev.incidents];

      for (const act of actions) {
        if (act.action_type === 'select_incident' && act.incident_id) {
          const foundIdx = nextIncidents.findIndex((i) => i.incident_id === act.incident_id);
          if (foundIdx >= 0) setSelectedIncidentIdx(foundIdx);
        }

        if (act.action_type === 'set_priority' && act.priority) {
          const targetId = act.incident_id ?? nextIncidents[0]?.incident_id;
          nextIncidents = nextIncidents.map((inc) =>
            inc.incident_id === targetId
              ? {
                  ...inc,
                  priority: act.priority!,
                  ticket_draft: {
                    ...inc.ticket_draft,
                    priority: act.priority!,
                  },
                }
              : inc,
          );
        }

        if (act.action_type === 'add_containment_steps' && act.steps.length > 0) {
          const targetId = act.incident_id ?? nextIncidents[0]?.incident_id;
          nextIncidents = nextIncidents.map((inc) => {
            if (inc.incident_id !== targetId) return inc;
            const existing = new Set(inc.ticket_draft.containment_steps);
            const added = act.steps.filter((s) => !existing.has(s));
            if (!added.length) return inc;
            const mergedSteps = [...inc.ticket_draft.containment_steps, ...added];
            const extraMd = added.map((s, idx) => `${existing.size + idx + 1}. ${s}`).join('\n');
            return {
              ...inc,
              ticket_draft: {
                ...inc.ticket_draft,
                containment_steps: mergedSteps,
                markdown: `${inc.ticket_draft.markdown.trimEnd()}\n${extraMd}\n`,
              },
            };
          });
        }

        if (act.action_type === 'update_ticket_summary' && act.summary) {
          const targetId = act.incident_id ?? nextIncidents[0]?.incident_id;
          nextIncidents = nextIncidents.map((inc) =>
            inc.incident_id === targetId
              ? {
                  ...inc,
                  ticket_draft: {
                    ...inc.ticket_draft,
                    executive_summary: act.summary!,
                  },
                }
              : inc,
          );
        }
      }

      return { ...prev, incidents: nextIncidents };
    });
  };

  const activeIncident = analysis?.incidents[selectedIncidentIdx] ?? null;

  const incidentTabs =
    analysis && analysis.incidents.length > 1 ? (
      <div className="flex flex-wrap gap-2" role="tablist" aria-label="Виявлені інциденти">
        {analysis.incidents.map((inc, idx) => (
          <button
            key={inc.incident_id}
            type="button"
            role="tab"
            aria-selected={idx === selectedIncidentIdx}
            onClick={() => setSelectedIncidentIdx(idx)}
            className={`cursor-pointer border px-3 py-1.5 text-xs font-bold transition ${
              idx === selectedIncidentIdx
                ? 'border-amber-400 bg-amber-400 text-black'
                : 'border-neutral-700 bg-black text-neutral-300 hover:border-amber-400 hover:text-amber-300'
            }`}
          >
            <span>[{inc.incident_id}]</span> {inc.priority} ({inc.attack_tree.length} етапів)
          </button>
        ))}
      </div>
    ) : null;

  const emptyIncidentsBanner = analysis ? (
    <div className="border border-emerald-500/50 bg-neutral-950 p-6 text-sm text-neutral-200">
      <p className="font-bold text-emerald-400 uppercase">
        [OK] ЗАГРОЗЛИВИХ ЛАНЦЮЖКІВ НЕ ВИЯВЛЕНО
      </p>
      <p className="mt-2 text-xs text-neutral-300">
        У вибраному вікні всі{' '}
        <span className="border border-emerald-400/60 bg-emerald-950/40 px-1.5 py-0.5 font-bold text-emerald-300">
          {analysis.noise_stats.suppressed_events}
        </span>{' '}
        подій класифіковано та подавлено як інформаційний шум.
      </p>
    </div>
  ) : null;

  return (
    <div className="min-h-screen bg-black font-mono text-neutral-100">
      <header className="border-b-2 border-neutral-800 bg-black px-4 py-3">
        <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center border border-emerald-400 bg-emerald-400 text-black shadow-[0_0_12px_rgba(52,211,153,0.35)]">
              <Shield className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-sm font-bold tracking-wider text-white uppercase sm:text-base">
                  KNESS SOC AI Incident Assistant
                </h1>
                <span className="hidden border border-cyan-500/50 bg-cyan-950/30 px-1.5 py-0.5 text-[10px] font-bold text-cyan-300 sm:inline">
                  COMMANDER v0.3
                </span>
              </div>
              <p className="text-[11px] text-neutral-400">
                [КОРЕЛЯЦІЯ АЛЕРТІВ] :: [ПРИДУШЕННЯ ШУМУ] :: [MITRE ATT&amp;CK] :: [АКТИВНЕ РЕАГУВАННЯ AI]
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            {healthInfo ? (
              <>
                <span className="border border-emerald-500/50 bg-emerald-950/25 px-2.5 py-1 font-mono text-neutral-200">
                  MITRE:{' '}
                  <strong className="text-emerald-400">
                    {healthInfo.mitre_techniques_loaded}
                  </strong>{' '}
                  ТЕХНІК
                </span>
                <button
                  type="button"
                  onClick={() => setAiModalOpen(true)}
                  className="inline-flex cursor-pointer items-center gap-1.5 border border-cyan-400 bg-cyan-950/30 px-3 py-1 font-mono font-bold text-cyan-300 transition hover:bg-cyan-400 hover:text-black"
                  title="Налаштувати AI-провайдера та API-ключ"
                >
                  <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>[AI: {effectiveAiMode.toUpperCase()}]</span>
                </button>
              </>
            ) : (
              <span className="border border-amber-400 border-dashed bg-amber-950/20 px-2.5 py-1 font-mono text-amber-300">
                [ОЧІКУВАННЯ BACKEND API :8000]
              </span>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1600px] space-y-6 px-4 py-5">
        <LogIngestPanel
          rawLogs={rawLogs}
          onRawLogsChange={setRawLogs}
          startTime={startTime}
          endTime={endTime}
          onStartTimeChange={setStartTime}
          onEndTimeChange={setEndTime}
          onLoadSample={handleLoadSample}
          onAnalyzeText={() => handleAnalyzeText()}
          onUploadFile={handleUploadFile}
          isLoading={isLoading}
          sampleLoading={sampleLoading}
        />

        {error && (
          <div
            role="alert"
            className="border-2 border-red-500 bg-red-950/30 px-4 py-3 text-xs text-red-200"
          >
            <span className="mr-2 bg-red-500 px-1.5 py-0.5 font-bold text-black">[ПОМИЛКА]</span>
            {error}
          </div>
        )}

        {analysis ? (
          <>
            <KpiStrip analysis={analysis} />

            {aiFullWidth ? (
              <div className="space-y-6">
                <AnalystChat
                  key={analysis.analysis_id}
                  analysis={analysis}
                  llmConfig={llmConfig}
                  effectiveMode={effectiveAiMode}
                  commanderLedger={commanderLedger}
                  onExecuteActions={handleApplyCommanderActions}
                  onOpenAiSettings={() => setAiModalOpen(true)}
                  isFullWidth={true}
                  onToggleFullWidth={() => setAiFullWidth(false)}
                />

                {incidentTabs}

                {analysis.incidents.length > 0 && activeIncident ? (
                  <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-12">
                    <div className="lg:col-span-7">
                      <AttackTree incident={activeIncident} commanderLedger={commanderLedger} />
                    </div>
                    <div className="lg:col-span-5">
                      <TicketDraftPanel
                        incident={activeIncident}
                        commanderLedger={commanderLedger}
                      />
                    </div>
                  </div>
                ) : (
                  emptyIncidentsBanner
                )}
              </div>
            ) : (
              <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-12">
                <div className="order-2 space-y-5 lg:order-1 lg:col-span-5">
                  {incidentTabs}
                  {analysis.incidents.length > 0 && activeIncident ? (
                    <>
                      <AttackTree incident={activeIncident} commanderLedger={commanderLedger} />
                      <TicketDraftPanel
                        incident={activeIncident}
                        commanderLedger={commanderLedger}
                      />
                    </>
                  ) : (
                    emptyIncidentsBanner
                  )}
                </div>

                <div className="order-1 lg:sticky lg:top-4 lg:order-2 lg:col-span-7">
                  <AnalystChat
                    key={analysis.analysis_id}
                    analysis={analysis}
                    llmConfig={llmConfig}
                    effectiveMode={effectiveAiMode}
                    commanderLedger={commanderLedger}
                    onExecuteActions={handleApplyCommanderActions}
                    onOpenAiSettings={() => setAiModalOpen(true)}
                    isFullWidth={false}
                    onToggleFullWidth={() => setAiFullWidth(true)}
                  />
                </div>
              </div>
            )}
          </>
        ) : (
          <AnalystChat
            key="standby-console"
            analysis={null}
            llmConfig={llmConfig}
            effectiveMode={effectiveAiMode}
            commanderLedger={commanderLedger}
            onExecuteActions={handleApplyCommanderActions}
            onOpenAiSettings={() => setAiModalOpen(true)}
            onQuickStartSample={handleQuickStartDefaultSample}
            quickStartLoading={sampleLoading}
            isFullWidth={true}
          />
        )}
      </main>

      <AiSettingsModal
        key={aiModalOpen ? 'open' : 'closed'}
        isOpen={aiModalOpen}
        config={llmConfig}
        serverDefaultMode={healthInfo?.llm_mode ?? 'deterministic'}
        onClose={() => setAiModalOpen(false)}
        onSave={handleSaveAiConfig}
      />
    </div>
  );
}

export default App;
