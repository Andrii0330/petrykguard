import { Shield } from 'lucide-react';
import { useEffect, useState } from 'react';
import {
  analyzeRawLogs,
  analyzeUploadedFile,
  fetchHealth,
  fetchSampleContent,
} from './api/socClient';
import { AnalystChat } from './components/AnalystChat';
import { AttackTree } from './components/AttackTree';
import { KpiStrip } from './components/KpiStrip';
import { LogIngestPanel } from './components/LogIngestPanel';
import { TicketDraftPanel } from './components/TicketDraftPanel';
import type { AnalysisResponse } from './types/soc';
import { toUtcIso } from './utils/logIngest';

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
                <span className="rounded-md border border-slate-700 bg-slate-800/80 px-2.5 py-1 font-mono text-slate-300">
                  AI: {healthInfo.llm_mode}
                </span>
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
                  <AnalystChat key={analysis.analysis_id} analysis={analysis} />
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
    </div>
  );
}

export default App;
