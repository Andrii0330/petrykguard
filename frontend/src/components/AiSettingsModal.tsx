import {
  CheckCircle2,
  Eye,
  EyeOff,
  Loader2,
  RotateCcw,
  SlidersHorizontal,
  X,
  XCircle,
} from 'lucide-react';
import { useState } from 'react';
import { testAiSettings } from '../api/socClient';
import type { LlmConfigOverride, LlmProvider, LlmTestResponse } from '../types/soc';

interface Props {
  isOpen: boolean;
  config: LlmConfigOverride;
  serverDefaultMode: string;
  onClose: () => void;
  onSave: (next: LlmConfigOverride) => void;
}

const PROVIDERS: Array<{ id: LlmProvider; label: string; hint: string }> = [
  {
    id: 'auto',
    label: 'АВТО (.ENV)',
    hint: 'Використовує ключ із .env сервера або введений ключ',
  },
  { id: 'gemini', label: 'GOOGLE GEMINI', hint: 'Gemini API (gemini-3.5-flash-lite)' },
  { id: 'openai', label: 'OPENAI / СУМІСНИЙ', hint: 'OpenAI, Groq, OpenRouter, Ollama' },
  { id: 'deterministic', label: 'ТІЛЬКИ ОФЛАЙН', hint: 'Без зовнішніх AI-запитів' },
];

export function AiSettingsModal({ isOpen, config, serverDefaultMode, onClose, onSave }: Props) {
  const [draft, setDraft] = useState<LlmConfigOverride>(config);
  const [showKey, setShowKey] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<LlmTestResponse | null>(null);

  if (!isOpen) return null;

  const isOffline = draft.provider === 'deterministic';
  const showBaseUrl = draft.provider === 'openai';
  const defaultModelPlaceholder =
    draft.provider === 'openai' ? 'gpt-4o-mini' : 'gemini-3.5-flash-lite';

  const handleTest = async () => {
    setTesting(true);
    setTestResult(null);
    try {
      const res = await testAiSettings(draft);
      setTestResult(res);
    } catch (err) {
      setTestResult({
        ok: false,
        mode: 'deterministic',
        message: err instanceof Error ? err.message : 'Помилка перевірки з’єднання',
      });
    } finally {
      setTesting(false);
    }
  };

  const handleReset = () => {
    const resetCfg: LlmConfigOverride = {
      provider: 'auto',
      api_key: '',
      model: '',
      base_url: '',
    };
    setDraft(resetCfg);
    setTestResult(null);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/85 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="ai-settings-title"
    >
      <div className="terminal-ai-glow w-full max-w-lg bg-black">
        <div className="flex items-center justify-between border-b-2 border-cyan-400 bg-cyan-400 px-4 py-2.5 text-black">
          <div className="flex items-center gap-2">
            <SlidersHorizontal className="h-4 w-4 stroke-[2.5]" aria-hidden="true" />
            <h2 id="ai-settings-title" className="text-sm font-bold tracking-wider uppercase">
              CFG // НАЛАШТУВАННЯ AI-АСИСТЕНТА
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Закрити налаштування AI"
            className="cursor-pointer border border-black p-1 text-black transition hover:bg-black hover:text-cyan-300"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 p-5 text-xs">
          <div>
            <span className="mb-2 block font-bold text-cyan-300 uppercase">ПРОВАЙДЕР AI</span>
            <div className="grid grid-cols-2 gap-2">
              {PROVIDERS.map((p) => {
                const active = draft.provider === p.id;
                return (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => {
                      setDraft((prev) => ({ ...prev, provider: p.id }));
                      setTestResult(null);
                    }}
                    className={`cursor-pointer border p-2.5 text-left transition ${
                      active
                        ? 'border-cyan-400 bg-cyan-400 text-black'
                        : 'border-neutral-700 bg-neutral-950 text-neutral-200 hover:border-cyan-400'
                    }`}
                  >
                    <span className="block font-bold">{p.label}</span>
                    <span
                      className={`mt-0.5 block text-[11px] ${
                        active ? 'text-neutral-900' : 'text-neutral-400'
                      }`}
                    >
                      {p.hint}
                    </span>
                  </button>
                );
              })}
            </div>
            <p className="mt-2 text-[11px] text-neutral-400">
              Серверний режим за замовчуванням (<code className="text-neutral-200">.env</code>):{' '}
              <span className="font-bold text-emerald-400 uppercase">{serverDefaultMode}</span>
            </p>
          </div>

          {!isOffline && (
            <>
              <div>
                <label className="mb-1 block font-bold text-white uppercase" htmlFor="ai-api-key">
                  API-КЛЮЧ (ЛИШЕ В ПОТОЧНІЙ ВКЛАДЦІ)
                </label>
                <div className="relative flex items-center">
                  <input
                    id="ai-api-key"
                    type={showKey ? 'text' : 'password'}
                    value={draft.api_key ?? ''}
                    onChange={(e) => {
                      setDraft((prev) => ({ ...prev, api_key: e.target.value }));
                      setTestResult(null);
                    }}
                    placeholder={
                      draft.provider === 'auto'
                        ? 'Порожньо = ключ із .env, або вставте AIza... / sk-...'
                        : 'Вставте API-ключ (або порожньо для .env)'
                    }
                    autoComplete="off"
                    className="w-full border border-neutral-700 bg-neutral-950 py-2 pr-9 pl-3 font-mono text-xs text-white placeholder:text-neutral-500 focus:border-cyan-400 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowKey((v) => !v)}
                    aria-label={showKey ? 'Приховати ключ' : 'Показати ключ'}
                    className="absolute right-2 cursor-pointer p-1 text-neutral-400 hover:text-cyan-300"
                  >
                    {showKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                </div>
              </div>

              <div className={`grid gap-3 ${showBaseUrl ? 'sm:grid-cols-2' : 'grid-cols-1'}`}>
                <div>
                  <label className="mb-1 block font-bold text-white uppercase" htmlFor="ai-model">
                    МОДЕЛЬ (ОПЦІЙНО)
                  </label>
                  <input
                    id="ai-model"
                    type="text"
                    value={draft.model ?? ''}
                    onChange={(e) => {
                      setDraft((prev) => ({ ...prev, model: e.target.value }));
                      setTestResult(null);
                    }}
                    placeholder={defaultModelPlaceholder}
                    className="w-full border border-neutral-700 bg-neutral-950 px-3 py-2 font-mono text-xs text-white placeholder:text-neutral-500 focus:border-cyan-400 focus:outline-none"
                  />
                </div>

                {showBaseUrl && (
                  <div>
                    <label
                      className="mb-1 block font-bold text-white uppercase"
                      htmlFor="ai-base-url"
                    >
                      BASE URL (ОПЦІЙНО)
                    </label>
                    <input
                      id="ai-base-url"
                      type="text"
                      value={draft.base_url ?? ''}
                      onChange={(e) => {
                        setDraft((prev) => ({ ...prev, base_url: e.target.value }));
                        setTestResult(null);
                      }}
                      placeholder="https://api.openai.com/v1"
                      className="w-full border border-neutral-700 bg-neutral-950 px-3 py-2 font-mono text-xs text-white placeholder:text-neutral-500 focus:border-cyan-400 focus:outline-none"
                    />
                  </div>
                )}
              </div>
            </>
          )}

          {testResult && (
            <div
              role="status"
              className={`flex items-start gap-2 border px-3 py-2.5 text-xs ${
                testResult.ok
                  ? 'border-emerald-400 bg-emerald-950/30 text-emerald-200'
                  : 'border-rose-500 bg-rose-950/30 text-rose-200'
              }`}
            >
              {testResult.ok ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
              ) : (
                <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              )}
              <span>{testResult.message}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-neutral-800 pt-3">
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleTest}
                disabled={testing}
                className="inline-flex cursor-pointer items-center gap-1.5 border border-amber-400 bg-amber-950/30 px-3 py-1.5 text-xs font-bold text-amber-300 uppercase transition hover:bg-amber-400 hover:text-black disabled:opacity-40"
              >
                {testing && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                ПЕРЕВІРИТИ
              </button>

              <button
                type="button"
                onClick={handleReset}
                className="inline-flex cursor-pointer items-center gap-1 px-2.5 py-1.5 text-xs text-neutral-400 uppercase transition hover:text-rose-300"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                СКИНУТИ
              </button>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onClose}
                className="cursor-pointer border border-neutral-600 px-3 py-1.5 text-xs font-bold text-neutral-300 uppercase transition hover:border-white hover:text-white"
              >
                СКАСУВАТИ
              </button>
              <button
                type="button"
                onClick={() => {
                  onSave({
                    provider: draft.provider,
                    api_key: draft.api_key?.trim() || null,
                    model: draft.model?.trim() || null,
                    base_url: draft.base_url?.trim() || null,
                  });
                  onClose();
                }}
                className="cursor-pointer border border-emerald-400 bg-emerald-400 px-4 py-1.5 text-xs font-bold text-black uppercase transition hover:bg-black hover:text-emerald-300"
              >
                ЗБЕРЕГТИ
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
