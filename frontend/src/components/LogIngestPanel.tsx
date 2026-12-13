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
  const activeSampleMeta = samples.find((s) => s.id === selectedSample) ?? null;

  useEffect(() => {
    fetchSamples()
      .then((items) => {
        setSamples(items);
        if (items.length > 0) setSelectedSample(items[0].id);
      })
      .catch((err) => {
        setSampleError(
          err instanceof Error ? err.message : 'Не вдалося завантажити список сценаріїв',
        );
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
      className="border border-white/80 bg-neutral-950 p-4"
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-white/40 pb-2.5">
        <div className="flex items-center gap-2">
          <span className="bg-white px-1.5 py-0.5 text-xs font-bold text-black">[INPUT]</span>
          <Terminal className="h-4 w-4 text-white" aria-hidden="true" />
          <h2 className="text-xs font-bold tracking-wider text-white uppercase sm:text-sm">
            ВИБІРКА СИРИХ ЛОГІВ (SYSLOG · WINDOWS EVENT LOGS · AUTH)
          </h2>
          {lineCount > 0 && (
            <span className="border border-cyan-500/50 bg-cyan-950/40 px-2 py-0.5 font-mono text-xs font-bold text-cyan-300">
              {lineCount} РЯДКІВ
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-2 text-xs font-bold text-white">
            <span>СЦЕНАРІЙ:</span>
            <select
              value={selectedSample}
              onChange={(e) => setSelectedSample(e.target.value)}
              disabled={samplesLoading || samples.length === 0}
              aria-label="Сценарій логів"
              className="max-w-[440px] min-w-56 border border-white/75 bg-black px-2.5 py-1.5 text-xs font-normal text-white focus:border-white focus:outline-none disabled:opacity-50"
            >
              {samples.map((sample) => (
                <option key={sample.id} value={sample.id}>
                  {sample.title ?? sample.filename} ({sample.line_count} рядків)
                </option>
              ))}
            </select>
          </label>
          <button
            type="button"
            onClick={() => selectedSample && onLoadSample(selectedSample)}
            disabled={sampleLoading || isLoading || !selectedSample}
            className="inline-flex cursor-pointer items-center gap-1.5 border border-cyan-400 bg-cyan-950/35 px-3 py-1.5 text-xs font-bold text-cyan-300 uppercase transition hover:bg-cyan-400 hover:text-black disabled:cursor-not-allowed disabled:opacity-40"
          >
            {sampleLoading ? 'ЗАВАНТАЖЕННЯ...' : 'ЗАВАНТАЖИТИ СЦЕНАРІЙ'}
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
            className="inline-flex cursor-pointer items-center gap-1.5 border border-amber-400/80 bg-amber-950/30 px-3 py-1.5 text-xs font-bold text-amber-300 uppercase transition hover:bg-amber-400 hover:text-black disabled:opacity-40"
          >
            <FileUp className="h-3.5 w-3.5" aria-hidden="true" />
            ФАЙЛ
          </button>
        </div>
      </div>

      {activeSampleMeta?.description && (
        <div className="mb-3 border border-white/50 border-l-4 border-l-white bg-black px-3 py-2 text-xs text-white">
          <span className="mr-2 bg-white px-1.5 py-0.5 font-bold text-black">ОПИС КРИЗИ</span>
          {activeSampleMeta.description}
        </div>
      )}

      <textarea
        value={rawLogs}
        onChange={(e) => onRawLogsChange(e.target.value)}
        placeholder="> Вставте сирі логи (Syslog, Windows EVTX JSON/XML, SSH/VPN Auth) або оберіть сценарій вище..."
        rows={5}
        aria-label="Поле сирих логів"
        className="w-full border border-white/65 bg-black p-3 font-mono text-xs leading-relaxed text-white placeholder:text-neutral-400 focus:border-white focus:outline-none"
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
        className={`mt-2.5 border border-dashed px-3 py-2 text-center text-xs transition ${
          dragActive
            ? 'border-cyan-400 bg-cyan-950/30 text-cyan-200'
            : 'border-neutral-700 bg-black text-neutral-400'
        }`}
      >
        [DROPZONE] Перетягніть .log, .txt, .json або .xml сюди; CSV покаже пояснення без завантаження
      </div>

      {samplesLoading && (
        <p className="mt-2 text-xs text-neutral-500" role="status">
          &gt; Завантаження списку сценаріїв...
        </p>
      )}
      {sampleError && (
        <p className="mt-2 text-xs text-amber-300" role="status">
          [УВАГА] Сценарії недоступні: {sampleError}. Ручний ввід і завантаження файлу залишаються
          доступними.
        </p>
      )}
      {fileError && (
        <p
          className="mt-2 border border-amber-400 bg-amber-950/30 px-2.5 py-1.5 text-xs text-amber-200"
          role="alert"
        >
          [УВАГА] {fileError}
        </p>
      )}

      <div className="mt-3 flex flex-wrap items-end justify-between gap-3 border-t border-white/40 pt-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center gap-1.5 text-xs font-bold text-white">
            <Clock className="h-3.5 w-3.5 text-white" aria-hidden="true" />
            <span>ВІКНО ЧАСУ:</span>
          </div>
          {(['1h', '6h', '24h'] as const).map((preset) => (
            <button
              key={preset}
              type="button"
              onClick={() => applyPreset(preset)}
              className="cursor-pointer border border-cyan-500/50 bg-black px-2.5 py-1 text-[11px] font-bold text-cyan-300 transition hover:bg-cyan-400 hover:text-black"
            >
              [{preset}]
            </button>
          ))}
          <button
            type="button"
            onClick={() => applyPreset('clear')}
            className="cursor-pointer border border-neutral-600 bg-black px-2.5 py-1 text-[11px] font-bold text-neutral-300 transition hover:border-rose-400 hover:text-rose-300"
          >
            [СКИНУТИ]
          </button>
          <label className="flex items-center gap-1.5 text-xs text-neutral-400">
            <span>ВІД</span>
            <input
              type="datetime-local"
              value={fromUtcToLocalInput(startTime)}
              onChange={(e) => onStartTimeChange(e.target.value)}
              aria-label="Початок часового вікна"
              className="w-44 border border-neutral-700 bg-black px-2.5 py-1.5 font-mono text-xs text-neutral-100 focus:border-cyan-400 focus:outline-none"
            />
          </label>
          <label className="flex items-center gap-1.5 text-xs text-neutral-400">
            <span>ДО</span>
            <input
              type="datetime-local"
              value={fromUtcToLocalInput(endTime)}
              onChange={(e) => onEndTimeChange(e.target.value)}
              aria-label="Кінець часового вікна"
              className="w-44 border border-neutral-700 bg-black px-2.5 py-1.5 font-mono text-xs text-neutral-100 focus:border-cyan-400 focus:outline-none"
            />
          </label>
        </div>

        {timeRangeError && (
          <p role="alert" className="basis-full text-xs text-rose-400">
            [ПОМИЛКА ДІАПАЗОНУ]: {timeRangeError}
          </p>
        )}

        <button
          type="button"
          onClick={onAnalyzeText}
          disabled={isLoading || !rawLogs.trim() || !!timeRangeError}
          className="inline-flex min-h-[42px] cursor-pointer items-center gap-2 border-2 border-emerald-400 bg-emerald-400 px-5 py-2 text-xs font-bold tracking-wider text-black uppercase shadow-[0_0_16px_rgba(52,211,153,0.3)] transition hover:bg-black hover:text-emerald-300 disabled:cursor-not-allowed disabled:border-neutral-700 disabled:bg-neutral-900 disabled:text-neutral-500 disabled:shadow-none"
        >
          <Play className="h-3.5 w-3.5 fill-current" aria-hidden="true" />
          {isLoading ? 'КОРЕЛЯЦІЯ...' : 'ЗАПУСТИТИ SOC-ТРІАЖ'}
        </button>
      </div>
    </section>
  );
}
