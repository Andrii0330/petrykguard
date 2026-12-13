import { Shield, SlidersHorizontal } from 'lucide-react';
import { useEffect, useState } from 'react';
import {
  analyzeRawLogs,
  analyzeUploadedFile,
  fetchHealth,
  fetchSampleContent,
} from './api/socClient';
import { AiSettingsModal } from './components/AiSettingsModal';
import { AnalystChat } from './components/AnalystChat';
import { AttackTree } from './components/AttackTree';
import { KpiStrip } from './components/KpiStrip';
import { LogIngestPanel } from './components/LogIngestPanel';
import { TicketDraftPanel } from './components/TicketDraftPanel';
import type { AnalysisResponse, LlmConfigOverride } from './types/soc';
import { toUtcIso } from './utils/logIngest';

const AI_CONFIG_STORAGE_KEY = 'kness_soc_ai_config';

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
      setSelectedIncidentIdx(0);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Не вдалося завантажити сценарій');
    } finally {
      setSampleLoading(false);
    }
  };

  const handleAnalyzeText = async () => {
    if (!rawLogs.trim()) return;
    setIsLoading(true);
    setError(null);
    try {
      const res = await analyzeRawLogs({
        raw_logs: rawLogs,
        start_time: toUtcIso(startTime),
        end_time: toUtcIso(endTime),
        llm_config: llmConfig,
      });
      setAnalysis(res);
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
      setSelectedIncidentIdx(0);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Помилка завантаження файлу');
    } finally {
      setIsLoading(false);
    }
  };

  const activeIncident = analysis?.incidents[selectedIncidentIdx] ?? null;

  return (
    <div className="min-h-screen bg-[#090D16] text-slate-200">
      <header className="border-b border-slate-800 bg-[#0B111E]/95 px-4 py-3 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-sky-500/40 bg-sky-500/15">
              <Shield className="h-5 w-5 text-sky-400" aria-hidden="true" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-slate-100">
                KNESS SOC AI Incident Assistant
              </h1>
              <p className="text-xs text-slate-400">
                Кореляція алертів · Придушення шуму · MITRE ATT&amp;CK · Драфт тікета
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            {healthInfo ? (
              <>
                <span className="rounded-md border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 font-mono text-emerald-300">
                  MITRE ATT&amp;CK: {healthInfo.mitre_techniques_loaded} технік
                </span>
                <button
                  type="button"
                  onClick={() => setAiModalOpen(true)}
                  className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/80 px-2.5 py-1 font-mono text-slate-200 transition hover:border-sky-500/60 hover:bg-slate-800"
                  title="Налаштувати AI-провайдера та API-ключ"
                >
                  <SlidersHorizontal className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                  <span>AI: {effectiveAiMode}</span>
                </button>
              </>
            ) : (
              <span className="rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 font-mono text-amber-300">
                Backend API очікується на :8000
              </span>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-5 px-4 py-5">
        <LogIngestPanel
          rawLogs={rawLogs}
          onRawLogsChange={setRawLogs}
          startTime={startTime}
          endTime={endTime}
          onStartTimeChange={setStartTime}
          onEndTimeChange={setEndTime}
          onLoadSample={handleLoadSample}
          onAnalyzeText={handleAnalyzeText}
          onUploadFile={handleUploadFile}
          isLoading={isLoading}
          sampleLoading={sampleLoading}
        />

        {error && (
          <div
            role="alert"
            className="rounded-xl border border-red-500/40 bg-red-950/40 px-4 py-3 text-xs text-red-200"
          >
            {error}
          </div>
        )}

        {analysis && (
          <>
            <KpiStrip analysis={analysis} />

            {analysis.incidents.length > 0 && activeIncident ? (
              <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
                <div className="space-y-4 lg:col-span-7">
                  {analysis.incidents.length > 1 && (
                    <div className="flex flex-wrap gap-2" role="tablist" aria-label="Виявлені інциденти">
                      {analysis.incidents.map((inc, idx) => (
                        <button
                          key={inc.incident_id}
                          type="button"
                          role="tab"
                          aria-selected={idx === selectedIncidentIdx}
                          onClick={() => setSelectedIncidentIdx(idx)}
                          className={`cursor-pointer rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                            idx === selectedIncidentIdx
                              ? 'border-sky-500 bg-sky-500/15 text-sky-200'
                              : 'border-slate-800 bg-[#0F1624] text-slate-400 hover:border-slate-700 hover:text-slate-200'
                          }`}
                        >
                          <span className="font-mono font-bold">{inc.incident_id}</span> · {inc.priority} ({inc.attack_tree.length} етапи)
                        </button>
                      ))}
                    </div>
                  )}

                  <AttackTree incident={activeIncident} />
                </div>

                <div className="space-y-5 lg:col-span-5">
                  <TicketDraftPanel incident={activeIncident} />
                  <AnalystChat
                    key={analysis.analysis_id}
                    analysis={analysis}
                    llmConfig={llmConfig}
                    effectiveMode={effectiveAiMode}
                    onOpenAiSettings={() => setAiModalOpen(true)}
                  />
                </div>
              </div>
            ) : (
              <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-6 text-center text-sm text-slate-300">
                У вибраному вікні загрозливих ланцюжків не знайдено — усі{' '}
                <span className="font-mono font-semibold text-emerald-400">
                  {analysis.noise_stats.suppressed_events}
                </span>{' '}
                подій відфільтровано як шум.
              </div>
            )}
          </>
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
