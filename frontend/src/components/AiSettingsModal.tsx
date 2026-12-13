import { CheckCircle2, Eye, EyeOff, Loader2, RotateCcw, SlidersHorizontal, X, XCircle } from 'lucide-react';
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
  { id: 'auto', label: 'Авто (.env)', hint: 'Використовує ключ із .env сервера або введений ключ' },
  { id: 'gemini', label: 'Google Gemini', hint: 'Gemini API (gemini-3.5-flash-lite)' },
  { id: 'openai', label: 'OpenAI / Сумісний', hint: 'OpenAI, Groq, OpenRouter, Ollama' },
  { id: 'deterministic', label: 'Тільки офлайн', hint: 'Без зовнішніх AI-запитів' },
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
    const resetCfg: LlmConfigOverride = { provider: 'auto', api_key: '', model: '', base_url: '' };
    setDraft(resetCfg);
    setTestResult(null);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="ai-settings-title"
    >
      <div className="w-full max-w-lg rounded-xl border border-slate-700 bg-[#0F1624] p-5 shadow-2xl">
        <div className="mb-4 flex items-center justify-between border-b border-slate-800 pb-3">
          <div className="flex items-center gap-2">
            <SlidersHorizontal className="h-4 w-4 text-sky-400" aria-hidden="true" />
            <h2 id="ai-settings-title" className="text-sm font-semibold text-slate-100">
              Налаштування AI-асистента
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Закрити налаштування AI"
            className="cursor-pointer rounded-md p-1 text-slate-400 transition hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 text-xs">
          <div>
            <span className="mb-2 block font-semibold text-slate-300">Провайдер AI</span>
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
                    className={`cursor-pointer rounded-lg border p-2.5 text-left transition ${
                      active
                        ? 'border-sky-500 bg-sky-500/15 text-sky-100'
                        : 'border-slate-800 bg-[#090D16] text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <span className="block font-semibold">{p.label}</span>
                    <span className="mt-0.5 block text-[11px] text-slate-400">{p.hint}</span>
                  </button>
                );
              })}
            </div>
            <p className="mt-1.5 text-[11px] text-slate-400">
              Серверний режим за замовчуванням (<code className="font-mono text-slate-300">.env</code>):{' '}
              <span className="font-mono text-sky-300">{serverDefaultMode}</span>
            </p>
          </div>

          {!isOffline && (
            <>
              <div>
                <label className="mb-1 block font-semibold text-slate-300" htmlFor="ai-api-key">
                  API-ключ (зберігається лише в поточній вкладці)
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
                        ? 'Залиште порожнім для ключа з .env або вставте AIza... / sk-...'
                        : 'Вставте API-ключ (або залиште порожнім для .env)'
                    }
                    autoComplete="off"
                    className="w-full rounded-lg border border-slate-800 bg-[#090D16] py-2 pr-9 pl-3 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowKey((v) => !v)}
                    aria-label={showKey ? 'Приховати ключ' : 'Показати ключ'}
                    className="absolute right-2 cursor-pointer rounded p-1 text-slate-400 hover:text-slate-200"
                  >
                    {showKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                </div>
              </div>

              <div className={`grid gap-3 ${showBaseUrl ? 'sm:grid-cols-2' : 'grid-cols-1'}`}>
                <div>
                  <label className="mb-1 block font-semibold text-slate-300" htmlFor="ai-model">
                    Модель (опційно)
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
                    className="w-full rounded-lg border border-slate-800 bg-[#090D16] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                  />
                </div>

                {showBaseUrl && (
                  <div>
                    <label className="mb-1 block font-semibold text-slate-300" htmlFor="ai-base-url">
                      Base URL (опційно)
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
                      className="w-full rounded-lg border border-slate-800 bg-[#090D16] px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
                    />
                  </div>
                )}
              </div>
            </>
          )}

          {testResult && (
            <div
              role="status"
              className={`flex items-start gap-2 rounded-lg border px-3 py-2.5 text-xs ${
                testResult.ok
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                  : 'border-red-500/40 bg-red-950/40 text-red-200'
              }`}
            >
              {testResult.ok ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
              ) : (
                <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
              )}
              <span>{testResult.message}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-3">
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleTest}
                disabled={testing}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700 disabled:opacity-50"
              >
                {testing && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Перевірити з’єднання
              </button>

              <button
                type="button"
                onClick={handleReset}
                className="inline-flex cursor-pointer items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs text-slate-400 transition hover:bg-slate-800 hover:text-slate-200"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Скинути
              </button>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onClose}
                className="cursor-pointer rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-800"
              >
                Скасувати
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
                className="cursor-pointer rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-sky-400"
              >
                Зберегти
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
