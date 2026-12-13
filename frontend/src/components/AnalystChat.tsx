import {
  Bot,
  Columns2,
  Maximize2,
  Play,
  Send,
  ShieldAlert,
  SlidersHorizontal,
  Terminal,
  Zap,
} from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { sendAnalystChat } from '../api/socClient';
import type {
  AnalysisResponse,
  ChatAction,
  ChatMessage,
  ChatResponse,
  CommanderLedger,
  LlmConfigOverride,
} from '../types/soc';
import { ChatMarkdown } from './ChatMarkdown';

interface Props {
  analysis: AnalysisResponse | null;
  llmConfig?: LlmConfigOverride;
  effectiveMode?: ChatResponse['mode'];
  commanderLedger?: CommanderLedger;
  onExecuteActions?: (actions: ChatAction[]) => void;
  onOpenAiSettings?: () => void;
  onQuickStartSample?: () => void;
  quickStartLoading?: boolean;
  isFullWidth?: boolean;
  onToggleFullWidth?: () => void;
}

const ANALYTICAL_PROMPTS: Array<{ text: string; keyTag: string; colorClass: string }> = [
  {
    keyTag: 'F1',
    text: 'Декодуй пейлоади з логів і покажи криміналістичну хронологію атаки',
    colorClass: 'border-cyan-500/50 text-cyan-300 hover:bg-cyan-400 hover:text-black',
  },
  {
    keyTag: 'F2',
    text: 'Оціни радіус ураження для SCADA/домену та ризики подальшого розвитку атаки',
    colorClass: 'border-amber-500/50 text-amber-300 hover:bg-amber-400 hover:text-black',
  },
  {
    keyTag: 'F3',
    text: 'Згенеруй готові CLI-скрипти (iptables, PowerShell) та SIEM/Sigma запит для полювання',
    colorClass: 'border-emerald-500/50 text-emerald-300 hover:bg-emerald-400 hover:text-black',
  },
  {
    keyTag: 'F4',
    text: 'Порівняй виявлені інциденти, техніки MITRE ATT&CK і статистику відсіяного шуму',
    colorClass: 'border-neutral-500 text-neutral-200 hover:bg-white hover:text-black',
  },
];

const COMMANDER_DIRECTIVES: Array<{ label: string; command: string; colorClass: string }> = [
  {
    label: '⚡ АВТО-ЛОКАЛІЗАЦІЯ (ІЗОЛЯЦІЯ ХОСТІВ + БЛОК IP + IAM)',
    command:
      'Виконай повну авто-локалізацію: ізолюй уражені хости, заблокуй атакуючі IP на периметрі, заблокуй облікові записи та додай заходи у тікет.',
    colorClass:
      'border-rose-500 bg-rose-950/40 text-rose-200 hover:bg-rose-500 hover:text-black font-bold',
  },
  {
    label: '⚡ ЕСКАЛАЦІЯ P1/CRITICAL + ОНОВИТИ ТІКЕТ ДЛЯ CERT-UA',
    command:
      'Підвищ пріоритет до CRITICAL, онови тікет для ескалації в CERT-UA та додай криміналістичні кроки збору доказів.',
    colorClass:
      'border-amber-400 bg-amber-950/40 text-amber-200 hover:bg-amber-400 hover:text-black font-bold',
  },
  {
    label: '⚡ ЗАКРИТИ ЧЕКЛІСТ ЛОКАЛІЗАЦІЇ В ТІКЕТІ',
    command: 'Познач усі кроки локалізації в тікеті виконаними та дай підсумковий статус.',
    colorClass:
      'border-emerald-400 bg-emerald-950/40 text-emerald-200 hover:bg-emerald-400 hover:text-black font-bold',
  },
];

const MODE_LABELS: Record<ChatResponse['mode'], string> = {
  gemini: 'GEMINI-L3',
  openai: 'OPENAI-L3',
  deterministic: 'OFFLINE-COMMANDER',
};

const MODE_BADGE_STYLES: Record<ChatResponse['mode'], string> = {
  gemini: 'border-emerald-400 bg-emerald-950/60 text-emerald-300',
  openai: 'border-cyan-400 bg-cyan-950/60 text-cyan-300',
  deterministic: 'border-amber-400 bg-amber-950/60 text-amber-300',
};

export function AnalystChat({
  analysis,
  llmConfig,
  effectiveMode,
  commanderLedger,
  onExecuteActions,
  onOpenAiSettings,
  onQuickStartSample,
  quickStartLoading = false,
  isFullWidth = true,
  onToggleFullWidth,
}: Props) {
  const activeAnalysisId = useRef(analysis?.analysis_id ?? null);
  const viewportRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    activeAnalysisId.current = analysis?.analysis_id ?? null;
  }, [analysis?.analysis_id]);

  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [responseMeta, setResponseMeta] = useState<
    Record<
      number,
      {
        mode: ChatResponse['mode'];
        fallback_reason?: string | null;
        actions: ChatAction[];
      }
    >
  >({});
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (viewportRef.current) {
      viewportRef.current.scrollTop = viewportRef.current.scrollHeight;
    }
  }, [messages, sending]);

  const ask = async (questionText: string) => {
    if (!analysis) return;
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
      const executed = resp.actions ?? [];
      setResponseMeta((current) => ({
        ...current,
        [nextHistory.length]: {
          mode: resp.mode,
          fallback_reason: resp.fallback_reason,
          actions: executed,
        },
      }));
      setMessages([...nextHistory, { role: 'assistant', content: resp.answer }]);
      if (executed.length > 0 && onExecuteActions) {
        onExecuteActions(executed);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Помилка запиту до чат-асистента');
    } finally {
      setSending(false);
    }
  };

  const modeKey = effectiveMode ?? analysis?.llm_mode ?? 'deterministic';
  const topIncident = analysis?.incidents[0] ?? null;
  const isolatedCount = commanderLedger?.isolatedHosts.length ?? 0;
  const blockedCount = commanderLedger?.blockedIps.length ?? 0;
  const lockedCount = commanderLedger?.disabledUsers.length ?? 0;

  return (
    <section
      aria-label="Чат-бот чергового аналітика SOC"
      className="terminal-ai-glow relative flex flex-col bg-black"
    >
      {/* Highlighted Phosphor Cyan CRT Titlebar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b-2 border-cyan-400 bg-cyan-400 px-4 py-3 text-black">
        <div className="flex flex-wrap items-center gap-2.5">
          <Terminal className="h-5 w-5 shrink-0 stroke-[2.5]" aria-hidden="true" />
          <h2 className="text-sm font-bold tracking-wider uppercase sm:text-base">
            TTY-01 // AI INCIDENT COMMANDER (SOC L3)
          </h2>
          <span
            className={`border border-black px-2 py-0.5 text-[11px] font-bold uppercase ${
              analysis ? 'bg-black text-emerald-400' : 'bg-black text-amber-300'
            }`}
          >
            {analysis ? '● COMMAND AUTHORITY: ACTIVE' : '◌ STANDBY'}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="border border-black bg-black px-2.5 py-0.5 text-[11px] font-bold text-cyan-300">
            ENGINE: {MODE_LABELS[modeKey]}
          </span>
          {onToggleFullWidth && (
            <button
              type="button"
              onClick={onToggleFullWidth}
              title={isFullWidth ? 'Показати поруч із деревом атаки' : 'Розгорнути на всю ширину'}
              className="inline-flex cursor-pointer items-center gap-1 border border-black bg-black px-2.5 py-0.5 text-[11px] font-bold text-amber-300 transition hover:bg-neutral-900"
            >
              {isFullWidth ? (
                <>
                  <Columns2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span className="hidden sm:inline">ПОРУЧ</span>
                </>
              ) : (
                <>
                  <Maximize2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span className="hidden sm:inline">ШИРОКЕ ВІКНО</span>
                </>
              )}
            </button>
          )}
          {onOpenAiSettings && (
            <button
              type="button"
              onClick={onOpenAiSettings}
              aria-label="Налаштування AI"
              title="Змінити AI-провайдера або ключ"
              className="inline-flex cursor-pointer items-center gap-1 border border-black bg-white px-2.5 py-0.5 text-[11px] font-bold text-black transition hover:bg-black hover:text-cyan-300"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
              <span>AI CFG</span>
            </button>
          )}
        </div>
      </div>

      {/* Color-highlighted live telemetry & active response ledger bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-neutral-800 bg-neutral-950 px-4 py-2 text-xs">
        {analysis ? (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span className="text-neutral-400">
              SESSION: <strong className="text-cyan-300">{analysis.analysis_id}</strong>
            </span>
            <span className="text-neutral-400">
              ПОДІЙ: <strong className="text-cyan-400">{analysis.noise_stats.raw_events}</strong>
            </span>
            <span className="text-neutral-400">
              ШУМ: <strong className="text-emerald-400">{analysis.noise_stats.noise_reduction_pct}%</strong>
            </span>
            <span className="text-neutral-400">
              ІНЦИДЕНТІВ: <strong className="text-rose-400">{analysis.incidents.length}</strong>
            </span>
            {analysis.correlation_window_minutes && (
              <span className="text-neutral-400">
                ВІКНО: <strong className="text-amber-300">{analysis.correlation_window_minutes} хв</strong>
              </span>
            )}
            {(isolatedCount > 0 || blockedCount > 0 || lockedCount > 0) && (
              <span className="inline-flex items-center gap-1.5 border border-emerald-400 bg-emerald-950/50 px-2 py-0.5 font-bold text-emerald-300">
                <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                АКТИВНИЙ ЗАХИСТ: {isolatedCount} ХОСТІВ · {blockedCount} IP · {lockedCount} IAM
              </span>
            )}
          </div>
        ) : (
          <span className="text-amber-300">SESSION: ОЧІКУВАННЯ ЗАВАНТАЖЕННЯ КРИЗОВОЇ ТЕЛЕМЕТРІЇ</span>
        )}
        <span className="text-[11px] font-bold text-emerald-400">AUTHORITY=INCIDENT_COMMANDER</span>
      </div>

      {/* Direct Commander Actions + Analytical Macros */}
      {analysis && (
        <div className="space-y-3 border-b border-neutral-800 bg-black px-4 py-3">
          <div>
            <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-bold tracking-wider text-rose-300 uppercase">
              <Zap className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
              <span>Оперативні накази AI-Командиру (змінюють стан інциденту й тікета наживо):</span>
            </div>
            <div
              className={`grid grid-cols-1 gap-2 ${
                isFullWidth ? 'lg:grid-cols-3' : 'sm:grid-cols-1'
              }`}
            >
              {COMMANDER_DIRECTIVES.map((dir) => (
                <button
                  key={dir.label}
                  type="button"
                  onClick={() => ask(dir.command)}
                  disabled={sending}
                  className={`cursor-pointer border px-3 py-2 text-left text-xs transition disabled:cursor-not-allowed disabled:opacity-40 ${dir.colorClass}`}
                >
                  {dir.label}
                </button>
              ))}
            </div>
          </div>

          <div>
            <div className="mb-1.5 text-[11px] font-bold tracking-wider text-neutral-400 uppercase">
              &gt; Поглиблена аналітика, декодування пейлоадів та CLI/SIEM-плейбуки:
            </div>
            <div
              className={`grid grid-cols-1 gap-2 ${
                isFullWidth ? 'md:grid-cols-2 xl:grid-cols-4' : 'sm:grid-cols-2'
              }`}
            >
              {ANALYTICAL_PROMPTS.map((item) => (
                <button
                  key={item.text}
                  type="button"
                  onClick={() => ask(item.text)}
                  disabled={sending}
                  className={`cursor-pointer border bg-neutral-950 px-3 py-2 text-left text-xs transition disabled:cursor-not-allowed disabled:opacity-40 ${item.colorClass}`}
                >
                  <span className="mr-1.5 font-bold">[{item.keyTag}]</span>
                  {item.text}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Large Prominent Terminal Viewport */}
      <div
        ref={viewportRef}
        className="min-h-[460px] flex-1 space-y-4 overflow-y-auto bg-black p-5 sm:min-h-[540px] lg:max-h-[760px]"
      >
        {!analysis ? (
          <div className="flex h-full min-h-[420px] flex-col justify-between border border-dashed border-cyan-500/40 bg-neutral-950/60 p-6">
            <div className="space-y-3 text-xs leading-relaxed text-neutral-200 sm:text-sm">
              <p className="font-bold text-cyan-300">
                KNESS SOC AI INCIDENT COMMANDER // ГОТОВИЙ ДО КЕРУВАННЯ ІНЦИДЕНТАМИ{' '}
                <span className="terminal-cursor text-emerald-400" />
              </p>
              <p className="text-neutral-300">
                &gt; AI-асистент тепер має повноваження{' '}
                <span className="font-bold text-emerald-400">Incident Commander (L3)</span>: він
                вільно аналізує атаку, декодує Base64 PowerShell-пейлоади, пише готові{' '}
                <span className="text-cyan-300">PowerShell / iptables / Sigma</span> скрипти та{' '}
                <span className="font-bold text-amber-300">
                  наживо керує станом інциденту й тікета
                </span>{' '}
                (ізоляція вузлів, блокування IP, зміна пріоритету, ескалація в CERT-UA, зміна вікна
                кореляції).
              </p>
              <p className="text-neutral-400">
                &gt; Додано реальні кризові сценарії KNESS:{' '}
                <span className="border border-rose-500/50 bg-rose-950/40 px-1.5 py-0.5 text-rose-300">
                  SCADA/BESS Ransomware
                </span>{' '}
                <span className="border border-amber-500/50 bg-amber-950/40 px-1.5 py-0.5 text-amber-300">
                  AD Kerberoasting + Витік 89 МБ СЕС
                </span>{' '}
                <span className="border border-cyan-500/50 bg-cyan-950/40 px-1.5 py-0.5 text-cyan-300">
                  Подвійний удар (Linux Bastion + ERP)
                </span>
                .
              </p>
            </div>

            {onQuickStartSample && (
              <div className="mt-6 border-t border-neutral-800 pt-4">
                <button
                  type="button"
                  onClick={onQuickStartSample}
                  disabled={quickStartLoading}
                  className="inline-flex cursor-pointer items-center gap-2 border-2 border-emerald-400 bg-emerald-400 px-5 py-2.5 text-xs font-bold tracking-wider text-black uppercase shadow-[0_0_18px_rgba(52,211,153,0.3)] transition hover:bg-black hover:text-emerald-300 disabled:cursor-not-allowed disabled:opacity-50 sm:text-sm"
                >
                  <Play className="h-4 w-4 fill-current" aria-hidden="true" />
                  {quickStartLoading
                    ? 'ЗАВАНТАЖЕННЯ КРИЗОВОГО СЦЕНАРІЮ...'
                    : 'ЗАПУСТИТИ КРИЗОВИЙ СЦЕНАРІЙ BESS/SCADA ТА АКТИВУВАТИ AI'}
                </button>
              </div>
            )}
          </div>
        ) : messages.length === 0 ? (
          <div className="space-y-4 border border-dashed border-cyan-500/40 bg-neutral-950/60 p-5 text-xs leading-relaxed sm:text-sm">
            <p className="font-bold text-emerald-400">
              &gt; КРИЗОВУ ТЕЛЕМЕТРІЮ СКОРЕЛЬОВАНО ({analysis.analysis_id}). AI COMMANDER ГОТОВИЙ ДО
              ДІЙ <span className="terminal-cursor" />
            </p>

            {topIncident && (
              <div className="grid grid-cols-1 gap-3 border border-neutral-800 bg-black p-4 md:grid-cols-3">
                <div>
                  <span className="block text-[11px] font-bold text-neutral-400 uppercase">
                    УРАЖЕНІ ВУЗЛИ ({topIncident.affected_hosts.length})
                  </span>
                  <p className="mt-1 font-bold text-cyan-300">
                    {topIncident.affected_hosts.join(', ') || '—'}
                  </p>
                </div>
                <div>
                  <span className="block text-[11px] font-bold text-neutral-400 uppercase">
                    ОБЛІКОВІ ЗАПИСИ ({topIncident.affected_users.length})
                  </span>
                  <p className="mt-1 font-bold text-amber-300">
                    {topIncident.affected_users.join(', ') || '—'}
                  </p>
                </div>
                <div>
                  <span className="block text-[11px] font-bold text-neutral-400 uppercase">
                    АТАКУЮЧІ IP / IOC ({topIncident.attacker_ips.length})
                  </span>
                  <p className="mt-1 font-bold text-rose-400">
                    {topIncident.attacker_ips.join(', ') || '—'}
                  </p>
                </div>
              </div>
            )}

            <p className="text-neutral-300">
              Ви можете як ставити довільні аналітичні запитання (про пейлоади, ризики SCADA/AD,
              скрипти блокування, Sigma-правила), так і{' '}
              <strong className="text-amber-300">віддавати прямі накази</strong>: наприклад,{' '}
              <code className="border border-neutral-700 bg-black px-1.5 py-0.5 text-cyan-300">
                Ізолюй уражені хости та заблокуй IP
              </code>
              ,{' '}
              <code className="border border-neutral-700 bg-black px-1.5 py-0.5 text-amber-300">
                Зміни пріоритет на MEDIUM
              </code>{' '}
              або{' '}
              <code className="border border-neutral-700 bg-black px-1.5 py-0.5 text-emerald-300">
                Перезапусти кореляцію з вікном 30 хв
              </code>
              .
            </p>
          </div>
        ) : (
          messages.map((msg, idx) => (
            <div key={idx} className="space-y-1.5 text-xs sm:text-sm">
              {msg.role === 'user' ? (
                <div className="border border-cyan-500/40 bg-cyan-950/15 px-4 py-3">
                  <div className="mb-1 flex items-center justify-between text-[11px] font-bold text-cyan-400">
                    <span>commander@kness-soc:~$</span>
                    <span>[ДИРЕКТИВА / ЗАПИТ]</span>
                  </div>
                  <div className="whitespace-pre-wrap font-semibold text-white">{msg.content}</div>
                </div>
              ) : (
                <div className="border-l-4 border-emerald-400 bg-neutral-950/95 py-3.5 pr-4 pl-4 ring-1 ring-neutral-800">
                  <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2 border-b border-neutral-800 pb-2">
                    <div className="flex items-center gap-2 text-xs font-bold text-emerald-400">
                      <Bot className="h-4 w-4" aria-hidden="true" />
                      <span>SOC-AI-COMMANDER // ВІДПОВІДЬ</span>
                    </div>
                    {responseMeta[idx] && (
                      <span
                        className={`border px-2 py-0.5 text-[10px] font-bold uppercase ${MODE_BADGE_STYLES[responseMeta[idx].mode]}`}
                      >
                        {MODE_LABELS[responseMeta[idx].mode]}
                      </span>
                    )}
                  </div>

                  {responseMeta[idx]?.actions && responseMeta[idx].actions.length > 0 && (
                    <div className="mb-3 space-y-1 border border-emerald-400/70 bg-emerald-950/30 p-3 text-xs">
                      <div className="flex items-center gap-1.5 font-bold text-emerald-300 uppercase">
                        <Zap className="h-3.5 w-3.5 text-amber-300" aria-hidden="true" />
                        <span>ВИКОНАНО НАЖИВО В КОНСОЛІ SOC:</span>
                      </div>
                      {responseMeta[idx].actions.map((act, aIdx) => (
                        <div key={aIdx} className="flex items-center gap-2 text-emerald-100">
                          <span className="border border-emerald-400/60 bg-black px-1.5 py-0.5 font-mono text-[10px] font-bold text-emerald-300 uppercase">
                            {act.action_type}
                          </span>
                          <span>{act.label}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  {responseMeta[idx]?.fallback_reason && (
                    <p
                      role="status"
                      aria-live="polite"
                      className="mb-2.5 border border-dashed border-amber-500/60 bg-amber-950/20 px-3 py-2 text-xs leading-relaxed text-amber-300"
                    >
                      [FALLBACK]: {responseMeta[idx].fallback_reason}
                    </p>
                  )}

                  <div className="leading-relaxed text-neutral-100">
                    <ChatMarkdown text={msg.content} />
                  </div>
                </div>
              )}
            </div>
          ))
        )}

        {sending && (
          <div className="border border-cyan-400/60 bg-cyan-950/20 px-4 py-3 text-xs font-bold text-cyan-300 sm:text-sm">
            &gt; ВИКОНУЄТЬСЯ ОПЕРАТИВНИЙ АНАЛІЗ ТА ДИРЕКТИВИ AI COMMANDER...{' '}
            <span className="terminal-cursor" />
          </div>
        )}
      </div>

      {error && (
        <div
          role="alert"
          className="border-t border-red-500 bg-red-950/30 px-4 py-2.5 text-xs text-red-200"
        >
          <span className="mr-2 bg-red-500 px-1.5 py-0.5 font-bold text-black">[ERR]</span>
          {error}
        </div>
      )}

      {/* Prominent Command Prompt Input */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          ask(input);
        }}
        className="flex items-stretch border-t-2 border-cyan-400 bg-black"
      >
        <span
          aria-hidden="true"
          className="hidden items-center border-r border-neutral-800 bg-neutral-950 px-3.5 text-xs font-bold text-emerald-400 sm:inline-flex"
        >
          commander@kness:~$
        </span>
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          disabled={!analysis || sending}
          placeholder={
            analysis
              ? 'Запитайте вільно або накажіть: «Ізолюй хости та заблокуй IP», «Декодуй пейлоад», «Онови тікет»...'
              : 'Спочатку завантажте кризовий сценарій для активації консолі...'
          }
          aria-label="Запитання до AI-асистента SOC"
          className="flex-1 bg-black px-4 py-4 text-xs text-white placeholder:text-neutral-500 focus:outline-none disabled:cursor-not-allowed disabled:opacity-50 sm:text-sm"
        />
        <button
          type="submit"
          disabled={!analysis || sending || !input.trim()}
          aria-label="Надіслати запитання"
          className="inline-flex min-h-[50px] min-w-[68px] cursor-pointer items-center justify-center gap-2 border-l-2 border-cyan-400 bg-cyan-400 px-5 text-xs font-bold tracking-wider text-black uppercase transition hover:border-emerald-400 hover:bg-emerald-400 disabled:cursor-not-allowed disabled:border-neutral-800 disabled:bg-neutral-900 disabled:text-neutral-600 sm:text-sm"
        >
          <Send className="h-4 w-4" aria-hidden="true" />
          <span className="hidden sm:inline">EXEC</span>
        </button>
      </form>
    </section>
  );
}
