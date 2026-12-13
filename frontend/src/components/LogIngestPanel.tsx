import { Clock, FileUp, Play, Terminal } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { fetchSamples } from '../api/socClient';
import type { SampleInfo } from '../types/soc';
import {
  formatPresetRange,
  fromUtcToLocalInput,
  validateTimeRange,
  validateUploadFile,
} from '../utils/logIngest';

interface Props {
  rawLogs: string;
  onRawLogsChange: (val: string) => void;
  startTime: string;
  endTime: string;
  onStartTimeChange: (val: string) => void;
  onEndTimeChange: (val: string) => void;
  onLoadSample: (sampleId: string) => void;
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
  const [samples, setSamples] = useState<SampleInfo[]>([]);
  const [samplesLoading, setSamplesLoading] = useState(true);
  const [sampleError, setSampleError] = useState<string | null>(null);
  const [selectedSample, setSelectedSample] = useState('');
  const [fileError, setFileError] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const lineCount = rawLogs.trim() ? rawLogs.trim().split('\n').length : 0;
  const timeRangeError = validateTimeRange(startTime, endTime);

  useEffect(() => {
    fetchSamples()
      .then((items) => {
        setSamples(items);
        if (items.length > 0) setSelectedSample(items[0].id);
      })
      .catch((err) => {
        setSampleError(err instanceof Error ? err.message : 'Не вдалося завантажити список сценаріїв');
      })
      .finally(() => setSamplesLoading(false));
  }, []);

  const handleFile = (file: File) => {
    const validation = validateUploadFile(file.name);
    if (!validation.allowed) {
      setFileError(validation.reason);
      return;
    }
    setFileError(null);
    onUploadFile(file);
  };

  const applyPreset = (preset: '1h' | '6h' | '24h' | 'clear') => {
    const range = formatPresetRange(preset);
    if (!range) {
      onStartTimeChange('');
      onEndTimeChange('');
      return;
    }
    onStartTimeChange(fromUtcToLocalInput(range.startTime));
    onEndTimeChange(fromUtcToLocalInput(range.endTime));
  };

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
          <label className="flex items-center gap-2 text-xs text-slate-400">
            <span>Сценарій</span>
            <select
              value={selectedSample}
              onChange={(e) => setSelectedSample(e.target.value)}
              disabled={samplesLoading || samples.length === 0}
              aria-label="Сценарій логів"
              className="min-w-52 rounded-lg border border-slate-700 bg-[#090D16] px-2.5 py-1.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none disabled:opacity-50"
            >
              {samples.map((sample) => (
                <option key={sample.id} value={sample.id}>
                  {sample.filename} · {sample.line_count} рядків
                </option>
              ))}
            </select>
          </label>
          <button
            type="button"
            onClick={() => selectedSample && onLoadSample(selectedSample)}
            disabled={sampleLoading || isLoading || !selectedSample}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-1.5 text-xs font-medium text-sky-300 transition hover:bg-sky-500/20 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {sampleLoading ? 'Завантаження...' : 'Завантажити сценарій'}
          </button>

          <input
            ref={fileInputRef}
            type="file"
            accept=".log,.txt,.json,.jsonl,.xml,.csv"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) handleFile(file);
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

      <div
        onDragEnter={(e) => {
          e.preventDefault();
          setDragActive(true);
        }}
        onDragOver={(e) => e.preventDefault()}
        onDragLeave={(e) => {
          e.preventDefault();
          setDragActive(false);
        }}
        onDrop={(e) => {
          e.preventDefault();
          setDragActive(false);
          const file = e.dataTransfer.files[0];
          if (file) handleFile(file);
        }}
        className={`mt-3 rounded-lg border border-dashed px-3 py-2 text-center text-xs transition ${
          dragActive
            ? 'border-sky-400 bg-sky-500/10 text-sky-200'
            : 'border-slate-700 bg-[#090D16]/60 text-slate-400'
        }`}
      >
        Перетягніть .log, .txt, .json або .xml сюди; CSV покаже пояснення без завантаження
      </div>

      {samplesLoading && (
        <p className="mt-2 text-xs text-slate-500" role="status">
          Завантаження списку сценаріїв...
        </p>
      )}
      {sampleError && (
        <p className="mt-2 text-xs text-amber-300" role="status">
          Сценарії недоступні: {sampleError}. Ручний ввід і завантаження файлу залишаються доступними.
        </p>
      )}
      {fileError && (
        <p className="mt-2 text-xs text-amber-300" role="alert">
          {fileError}
        </p>
      )}

      <div className="mt-3 flex flex-wrap items-end justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1.5 text-xs text-slate-400">
            <Clock className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
            <span>Вікно часу (локально):</span>
          </div>
          {(['1h', '6h', '24h'] as const).map((preset) => (
            <button
              key={preset}
              type="button"
              onClick={() => applyPreset(preset)}
              className="rounded-md border border-slate-700 bg-slate-800/70 px-2 py-1 text-[11px] text-slate-300 hover:border-sky-500/50 hover:text-white"
            >
              {preset}
            </button>
          ))}
          <button
            type="button"
            onClick={() => applyPreset('clear')}
            className="rounded-md border border-slate-700 bg-slate-800/70 px-2 py-1 text-[11px] text-slate-300 hover:border-slate-500 hover:text-white"
          >
            Очистити
          </button>
          <label className="flex items-center gap-1.5 text-xs text-slate-400">
            <span>Від</span>
            <input
              type="datetime-local"
              value={fromUtcToLocalInput(startTime)}
              onChange={(e) => onStartTimeChange(e.target.value)}
              aria-label="Початок часового вікна"
              className="w-44 rounded-md border border-slate-800 bg-[#090D16] px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
            />
          </label>
          <label className="flex items-center gap-1.5 text-xs text-slate-400">
            <span>До</span>
            <input
              type="datetime-local"
              value={fromUtcToLocalInput(endTime)}
              onChange={(e) => onEndTimeChange(e.target.value)}
              aria-label="Кінець часового вікна"
              className="w-44 rounded-md border border-slate-800 bg-[#090D16] px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
            />
          </label>
        </div>

        {timeRangeError && (
          <p role="alert" className="basis-full text-xs text-red-300">
            {timeRangeError}
          </p>
        )}

        <button
          type="button"
          onClick={onAnalyzeText}
          disabled={isLoading || !rawLogs.trim() || !!timeRangeError}
          className="inline-flex min-h-[40px] cursor-pointer items-center gap-2 rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Play className="h-4 w-4 fill-current" aria-hidden="true" />
          {isLoading ? 'Кореляція...' : 'Запустити SOC-тріаж'}
        </button>
      </div>
    </section>
  );
}
