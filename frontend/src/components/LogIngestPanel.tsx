import { Clock, FileUp, Play, Sparkles, Terminal } from 'lucide-react';
import { useRef } from 'react';

interface Props {
  rawLogs: string;
  onRawLogsChange: (val: string) => void;
  startTime: string;
  endTime: string;
  onStartTimeChange: (val: string) => void;
  onEndTimeChange: (val: string) => void;
  onLoadSample: () => void;
  onAnalyzeText: () => void;
  onUploadFile: (file: File) => void;
  isLoading: boolean;
  sampleLoading: boolean;
}

export function LogIngestPanel({
  rawLogs,
  onRawLogsChange,
  startTime,
  endTime,
  onStartTimeChange,
  onEndTimeChange,
  onLoadSample,
  onAnalyzeText,
  onUploadFile,
  isLoading,
  sampleLoading,
}: Props) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const lineCount = rawLogs.trim() ? rawLogs.trim().split('\n').length : 0;

  return (
    <section
      aria-label="Завантаження та фільтрація логів"
      className="rounded-xl border border-slate-800 bg-[#0F1624] p-4 shadow-lg"
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-sky-400" aria-hidden="true" />
          <h2 className="text-sm font-semibold tracking-wide text-slate-100 uppercase">
            Вибірка сирих логів (Syslog · Windows Event Logs · Auth)
          </h2>
          {lineCount > 0 && (
            <span className="rounded-md bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-300">
              {lineCount} рядків
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onLoadSample}
            disabled={sampleLoading || isLoading}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-1.5 text-xs font-medium text-sky-300 transition hover:bg-sky-500/20 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
            {sampleLoading ? 'Завантаження...' : 'Сценарій KNESS (256 подій)'}
          </button>

          <input
            ref={fileInputRef}
            type="file"
            accept=".log,.txt,.json,.jsonl,.xml"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) onUploadFile(file);
              e.target.value = '';
            }}
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            disabled={isLoading}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-slate-600 hover:bg-slate-800 disabled:opacity-50"
          >
            <FileUp className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
            Завантажити файл
          </button>
        </div>
      </div>

      <textarea
        value={rawLogs}
        onChange={(e) => onRawLogsChange(e.target.value)}
        placeholder="Вставте сирі логи (Syslog, Windows EVTX JSON/XML, SSH/VPN Auth) або натисніть «Сценарій KNESS»..."
        rows={6}
        aria-label="Поле сирих логів"
        className="w-full rounded-lg border border-slate-800 bg-[#090D16] p-3 font-mono text-xs leading-relaxed text-slate-200 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
      />

      <div className="mt-3 flex flex-wrap items-end justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1.5 text-xs text-slate-400">
            <Clock className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
            <span>Вікно (UTC, опційно):</span>
          </div>
          <label className="flex items-center gap-1.5 text-xs text-slate-400">
            <span>Від</span>
            <input
              type="text"
              value={startTime}
              onChange={(e) => onStartTimeChange(e.target.value)}
              placeholder="2026-12-12T08:00:00Z"
              className="w-44 rounded-md border border-slate-800 bg-[#090D16] px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
            />
          </label>
          <label className="flex items-center gap-1.5 text-xs text-slate-400">
            <span>До</span>
            <input
              type="text"
              value={endTime}
              onChange={(e) => onEndTimeChange(e.target.value)}
              placeholder="2026-12-12T10:00:00Z"
              className="w-44 rounded-md border border-slate-800 bg-[#090D16] px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
            />
          </label>
        </div>

        <button
          type="button"
          onClick={onAnalyzeText}
          disabled={isLoading || !rawLogs.trim()}
          className="inline-flex min-h-[40px] cursor-pointer items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Play className="h-4 w-4 fill-current" aria-hidden="true" />
          {isLoading ? 'Кореляція...' : 'Запустити SOC-тріаж'}
        </button>
      </div>
    </section>
  );
}
