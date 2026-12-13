import { Bot, Send, SlidersHorizontal, User } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { sendAnalystChat } from '../api/socClient';
import type { AnalysisResponse, ChatMessage, ChatResponse, LlmConfigOverride } from '../types/soc';
import { ChatMarkdown } from './ChatMarkdown';

interface Props {
  analysis: AnalysisResponse;
  llmConfig?: LlmConfigOverride;
  effectiveMode?: ChatResponse['mode'];
  onOpenAiSettings?: () => void;
}

const QUICK_PROMPTS = [
  'Які вузли скомпрометовані та які перші кроки локалізації?',
  'Чому головний інцидент має високий пріоритет?',
  'Скільки інформаційного шуму вдалося відсіяти?',
  'Які техніки MITRE ATT&CK зафіксовані в атаці?',
];

const MODE_LABELS: Record<ChatResponse['mode'], string> = {
  gemini: 'Gemini',
  openai: 'OpenAI',
  deterministic: 'Офлайн',
};

export function AnalystChat({ analysis, llmConfig, effectiveMode, onOpenAiSettings }: Props) {
  const activeAnalysisId = useRef(analysis.analysis_id);
  useEffect(() => {
    activeAnalysisId.current = analysis.analysis_id;
  }, [analysis.analysis_id]);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [responseModes, setResponseModes] = useState<
    Record<number, Pick<ChatResponse, 'mode' | 'fallback_reason'>>
  >({});
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const ask = async (questionText: string) => {
    const trimmed = questionText.trim();
    if (!trimmed || sending) return;
    setError(null);
    const nextHistory: ChatMessage[] = [...messages, { role: 'user', content: trimmed }];
    setMessages(nextHistory);
    setInput('');
    setSending(true);
    try {
      const resp = await sendAnalystChat({
        question: trimmed,
        analysis,
        history: nextHistory,
        llm_config: llmConfig ?? null,
      });
      if (activeAnalysisId.current !== analysis.analysis_id) return;
      setResponseModes((current) => ({
        ...current,
        [nextHistory.length]: {
          mode: resp.mode,
          fallback_reason: resp.fallback_reason,
        },
      }));
      setMessages([...nextHistory, { role: 'assistant', content: resp.answer }]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Помилка запиту до чат-асистента');
    } finally {
      setSending(false);
    }
  };

  return (
    <section
      aria-label="Чат-бот чергового аналітика SOC"
      className="flex flex-col rounded-xl border border-slate-800 bg-[#0F1624] p-4"
    >
      <div className="mb-3 flex items-center justify-between border-b border-slate-800 pb-2.5">
        <div className="flex items-center gap-2">
          <Bot className="h-4 w-4 text-sky-400" aria-hidden="true" />
          <h2 className="text-sm font-semibold tracking-wide text-slate-100 uppercase">
            AI-асистент аналітика SOC
          </h2>
        </div>
        <div className="flex items-center gap-2">
          <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
            Налаштовано: {MODE_LABELS[effectiveMode ?? analysis.llm_mode]}
          </span>
          {onOpenAiSettings && (
            <button
              type="button"
              onClick={onOpenAiSettings}
              aria-label="Налаштування AI"
              title="Змінити AI-провайдера або ключ"
              className="cursor-pointer rounded border border-slate-700 bg-slate-800/80 p-1 text-slate-300 transition hover:border-sky-500/50 hover:text-white"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}
        </div>
      </div>

      <div className="mb-3 flex flex-wrap gap-1.5">
        {QUICK_PROMPTS.map((q) => (
          <button
            key={q}
            type="button"
            onClick={() => ask(q)}
            disabled={sending}
            className="cursor-pointer rounded-md border border-slate-700 bg-slate-800/70 px-2.5 py-1 text-left text-[11px] text-slate-300 transition hover:border-sky-500/50 hover:text-white disabled:opacity-50"
          >
            {q}
          </button>
        ))}
      </div>

      <div className="mb-3 max-h-72 min-h-[160px] flex-1 space-y-2.5 overflow-y-auto rounded-lg border border-slate-800 bg-[#090D16] p-3">
        {messages.length === 0 ? (
          <p className="text-xs text-slate-500">
            Поставте запитання щодо скомпрометованих хостів, технік MITRE ATT&CK або кроків
            локалізації. Відповіді формуються строго на основі поточної вибірки логів.
          </p>
        ) : (
          messages.map((msg, idx) => (
            <div
              key={idx}
              className={`flex gap-2 text-xs ${
                msg.role === 'user' ? 'justify-end' : 'justify-start'
              }`}
            >
              {msg.role === 'assistant' && (
                <Bot className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
              )}
              <div className="max-w-[90%]">
                {msg.role === 'assistant' && responseModes[idx] && (
                  <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
                    <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                      {MODE_LABELS[responseModes[idx].mode]}
                    </span>
                    {responseModes[idx].fallback_reason && (
                      <p
                        role="status"
                        aria-live="polite"
                        className="text-[11px] leading-relaxed text-amber-300"
                      >
                        {responseModes[idx].fallback_reason}
                      </p>
                    )}
                  </div>
                )}
                <div
                  className={`whitespace-pre-wrap rounded-lg px-3 py-2 leading-relaxed ${
                    msg.role === 'user'
                      ? 'bg-sky-500/20 text-sky-100'
                      : 'border border-slate-800 bg-[#0F1624] text-slate-200'
                  }`}
                >
                  {msg.role === 'assistant' ? (
                    <ChatMarkdown text={msg.content} />
                  ) : (
                    msg.content
                  )}
                </div>
              </div>
              {msg.role === 'user' && (
                <User className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />
              )}
            </div>
          ))
        )}
      </div>

      {error && (
        <p role="alert" className="mb-2 text-xs text-red-400">
          {error}
        </p>
      )}

      <form
        onSubmit={(e) => {
          e.preventDefault();
          ask(input);
        }}
        className="flex gap-2"
      >
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Запитайте по інциденту..."
          aria-label="Запитання до AI-асистента SOC"
          className="flex-1 rounded-lg border border-slate-800 bg-[#090D16] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
        />
        <button
          type="submit"
          disabled={sending || !input.trim()}
          aria-label="Надіслати запитання"
          className="inline-flex min-h-[38px] min-w-[44px] cursor-pointer items-center justify-center rounded-lg bg-sky-500 px-3 text-slate-950 transition hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Send className="h-4 w-4" aria-hidden="true" />
        </button>
      </form>
    </section>
  );
}
