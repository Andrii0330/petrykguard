import {
  Bot,
  Columns2,
  Maximize2,
  Play,
  Send,
  ShieldAlert,
  SlidersHorizontal,
  Terminal,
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
    colorClass: 'border-white/70 text-white hover:bg-cyan-400 hover:border-cyan-400 hover:text-black',
  },
  {
    keyTag: 'F2',
    text: 'Оціни радіус ураження для SCADA/домену та ризики подальшого розвитку атаки',
    colorClass: 'border-white/70 text-white hover:bg-amber-400 hover:border-amber-400 hover:text-black',
  },
  {
    keyTag: 'F3',
    text: 'Згенеруй готові CLI-скрипти (iptables, PowerShell) та SIEM/Sigma запит для полювання',
    colorClass: 'border-white/70 text-white hover:bg-emerald-400 hover:border-emerald-400 hover:text-black',
  },
  {
    keyTag: 'F4',
    text: 'Порівняй виявлені інциденти, техніки MITRE ATT&CK і статистику відсіяного шуму',
    colorClass: 'border-white/70 text-white hover:bg-white hover:text-black',
  },
];

const COMMANDER_DIRECTIVES: Array<{ label: string; command: string; colorClass: string }> = [
  {
    label: '[CMD-01] АВТО-ЛОКАЛІЗАЦІЯ (ІЗОЛЯЦІЯ ХОСТІВ + БЛОК IP + IAM)',
    command:
      'Виконай повну авто-локалізацію: ізолюй уражені хости, заблокуй атакуючі IP на периметрі, заблокуй облікові записи та додай заходи у тікет.',
    colorClass:
      'border-rose-400 bg-rose-950/35 text-white hover:bg-rose-500 hover:text-black font-bold',
  },
  {
    label: '[CMD-02] ЕСКАЛАЦІЯ P1/CRITICAL + ОНОВИТИ ТІКЕТ ДЛЯ CERT-UA',
    command:
      'Підвищ пріоритет до CRITICAL, онови тікет для ескалації в CERT-UA та додай криміналістичні кроки збору доказів.',
    colorClass:
      'border-amber-400 bg-amber-950/35 text-white hover:bg-amber-400 hover:text-black font-bold',
  },
  {
    label: '[CMD-03] ЗАКРИТИ ЧЕКЛІСТ ЛОКАЛІЗАЦІЇ В ТІКЕТІ',
    command: 'Познач усі кроки локалізації в тікеті виконаними та дай підсумковий статус.',
    colorClass:
      'border-emerald-400 bg-emerald-950/35 text-white hover:bg-emerald-400 hover:text-black font-bold',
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
  deterministic: 'border-white bg-white text-black',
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
      {/* Stark White Retro-Terminal Titlebar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b-2 border-white bg-white px-4 py-3 text-black">
        <div className="flex flex-wrap items-center gap-2.5">
          <Terminal className="h-5 w-5 shrink-0 stroke-[2.5]" aria-hidden="true" />
          <h2 className="text-sm font-bold tracking-wider uppercase sm:text-base">
            TTY-01 // AI INCIDENT COMMANDER (SOC L3)
          </h2>
          <span
            className={`border border-black px-2 py-0.5 text-[11px] font-bold uppercase ${
              analysis ? 'bg-black text-emerald-400' : 'bg-black text-white'
            }`}
          >
            {analysis ? '[ONLINE // AUTHORITY ACTIVE]' : '[STANDBY]'}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="border border-black bg-black px-2.5 py-0.5 text-[11px] font-bold text-white">
            ENGINE: {MODE_LABELS[modeKey]}
          </span>
          {onToggleFullWidth && (
            <button
              type="button"
              onClick={onToggleFullWidth}
              title={isFullWidth ? 'Показати поруч із деревом атаки' : 'Розгорнути на всю ширину'}
              className="inline-flex cursor-pointer items-center gap-1 border border-black bg-white px-2.5 py-0.5 text-[11px] font-bold text-black transition hover:bg-black hover:text-white"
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
              className="inline-flex cursor-pointer items-center gap-1 border border-black bg-black px-2.5 py-0.5 text-[11px] font-bold text-white transition hover:bg-neutral-800"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
              <span>AI CFG</span>
            </button>
          )}
        </div>
      </div>

      {/* High-contrast white telemetry bar with colorful numbers */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/50 bg-neutral-950 px-4 py-2 text-xs">
        {analysis ? (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-white">
            <span>
              SESSION: <strong className="text-cyan-300">{analysis.analysis_id}</strong>
            </span>
            <span>
              ПОДІЙ: <strong className="text-cyan-400">{analysis.noise_stats.raw_events}</strong>
            </span>
            <span>
              ШУМ:{' '}
              <strong className="text-emerald-400">
                {analysis.noise_stats.noise_reduction_pct}%
              </strong>
            </span>
            <span>
              ІНЦИДЕНТІВ: <strong className="text-rose-400">{analysis.incidents.length}</strong>
            </span>
            {analysis.correlation_window_minutes && (
              <span>
                ВІКНО:{' '}
                <strong className="text-amber-300">{analysis.correlation_window_minutes} хв</strong>
              </span>
            )}
            {(isolatedCount > 0 || blockedCount > 0 || lockedCount > 0) && (
              <span className="inline-flex items-center gap-1.5 border border-white bg-white px-2 py-0.5 font-bold text-black">
                <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                ЗАХИСТ: {isolatedCount} ХОСТІВ · {blockedCount} IP · {lockedCount} IAM
              </span>
            )}
          </div>
        ) : (
          <span className="font-bold text-white">
            SESSION: ОЧІКУВАННЯ ЗАВАНТАЖЕННЯ КРИЗОВОЇ ТЕЛЕМЕТРІЇ
          </span>
        )}
        <span className="text-[11px] font-bold text-white">[AUTHORITY=COMMANDER]</span>
      </div>

      {/* Direct Commander Actions + Analytical Macros */}
      {analysis && (
        <div className="space-y-3 border-b border-white/50 bg-black px-4 py-3">
          <div>
            <div className="mb-1.5 text-[11px] font-bold tracking-wider text-white uppercase">
              &gt; Оперативні накази AI-Командиру (змінюють стан інциденту й тікета наживо):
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
            <div className="mb-1.5 text-[11px] font-bold tracking-wider text-white uppercase">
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
                  className={`cursor-pointer border bg-black px-3 py-2 text-left text-xs transition disabled:cursor-not-allowed disabled:opacity-40 ${item.colorClass}`}
                >
                  <span className="mr-1.5 bg-white px-1 py-0.5 font-bold text-black">
                    {item.keyTag}
                  </span>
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
          <div className="flex h-full min-h-[420px] flex-col justify-between border border-white/75 bg-neutral-950/70 p-6">
            <div className="space-y-3 text-xs leading-relaxed text-white sm:text-sm">
              <p className="font-bold text-white">
                KNESS SOC AI INCIDENT COMMANDER // ГОТОВИЙ ДО КЕРУВАННЯ ІНЦИДЕНТАМИ{' '}
                <span className="terminal-cursor text-white" />
              </p>
              <p className="text-neutral-100">
                &gt; AI-асистент працює з повноваженнями{' '}
                <span className="bg-white px-1.5 py-0.5 font-bold text-black">
                  INCIDENT COMMANDER (L3)
                </span>
                : вільно аналізує атаку, декодує Base64 PowerShell-пейлоади, генерує готові{' '}
                <span className="font-bold text-cyan-300">PowerShell / iptables / Sigma</span>{' '}
                скрипти та{' '}
                <span className="underline decoration-white underline-offset-4">
                  наживо керує станом інциденту й тікета
                </span>
                .
              </p>
              <p className="text-neutral-200">
                &gt; Доступні реальні кризові сценарії KNESS:{' '}
                <span className="border border-rose-400 bg-rose-950/40 px-1.5 py-0.5 text-rose-200">
                  [P1/SCADA] Ransomware на BESS
                </span>{' '}
                <span className="border border-amber-400 bg-amber-950/40 px-1.5 py-0.5 text-amber-200">
                  [P1/AD-EXFIL] Kerberoasting + Витік 89 МБ СЕС
                </span>{' '}
                <span className="border border-cyan-400 bg-cyan-950/40 px-1.5 py-0.5 text-cyan-200">
                  [DUAL-FRONT] Подвійний удар (Bastion + ERP)
                </span>
                .
              </p>
            </div>

            {onQuickStartSample && (
              <div className="mt-6 border-t border-white/40 pt-4">
                <button
                  type="button"
                  onClick={onQuickStartSample}
                  disabled={quickStartLoading}
                  className="inline-flex cursor-pointer items-center gap-2 border-2 border-white bg-white px-5 py-2.5 text-xs font-bold tracking-wider text-black uppercase shadow-[0_0_20px_rgba(255,255,255,0.3)] transition hover:bg-emerald-400 hover:border-emerald-400 disabled:cursor-not-allowed disabled:opacity-50 sm:text-sm"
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
          <div className="space-y-4 border border-white/75 bg-neutral-950/70 p-5 text-xs leading-relaxed text-white sm:text-sm">
            <p className="font-bold text-white">
              &gt; КРИЗОВУ ТЕЛЕМЕТРІЮ СКОРЕЛЬОВАНО ({analysis.analysis_id}). AI COMMANDER ГОТОВИЙ ДО
              ДІЙ <span className="terminal-cursor" />
            </p>

            {topIncident && (
              <div className="grid grid-cols-1 gap-3 border border-white/60 bg-black p-4 md:grid-cols-3">
                <div>
                  <span className="block text-[11px] font-bold text-white uppercase">
                    УРАЖЕНІ ВУЗЛИ ({topIncident.affected_hosts.length})
                  </span>
                  <p className="mt-1 font-bold text-cyan-300">
                    {topIncident.affected_hosts.join(', ') || '—'}
                  </p>
                </div>
                <div>
                  <span className="block text-[11px] font-bold text-white uppercase">
                    ОБЛІКОВІ ЗАПИСИ ({topIncident.affected_users.length})
                  </span>
                  <p className="mt-1 font-bold text-amber-300">
                    {topIncident.affected_users.join(', ') || '—'}
                  </p>
                </div>
                <div>
                  <span className="block text-[11px] font-bold text-white uppercase">
                    АТАКУЮЧІ IP / IOC ({topIncident.attacker_ips.length})
                  </span>
                  <p className="mt-1 font-bold text-rose-400">
                    {topIncident.attacker_ips.join(', ') || '—'}
                  </p>
                </div>
              </div>
            )}

            <p className="text-neutral-100">
              Ставте будь-які аналітичні запитання або віддавайте прямі накази:{' '}
              <code className="border border-white/60 bg-black px-1.5 py-0.5 text-white">
                Ізолюй уражені хости та заблокуй IP
              </code>
              ,{' '}
              <code className="border border-white/60 bg-black px-1.5 py-0.5 text-white">
                Зміни пріоритет на MEDIUM
              </code>{' '}
              або{' '}
              <code className="border border-white/60 bg-black px-1.5 py-0.5 text-white">
                Перезапусти кореляцію з вікном 30 хв
              </code>
              .
            </p>
          </div>
        ) : (
          messages.map((msg, idx) => (
            <div key={idx} className="space-y-1.5 text-xs sm:text-sm">
              {msg.role === 'user' ? (
                <div className="border border-white bg-white/10 px-4 py-3">
                  <div className="mb-1 flex items-center justify-between text-[11px] font-bold text-white">
                    <span>commander@kness-soc:~$</span>
                    <span className="bg-white px-1.5 py-0.5 text-[10px] text-black">
                      ДИРЕКТИВА / ЗАПИТ
                    </span>
                  </div>
                  <div className="whitespace-pre-wrap font-semibold text-white">{msg.content}</div>
                </div>
              ) : (
                <div className="border border-white/80 border-l-4 border-l-white bg-neutral-950 py-3.5 pr-4 pl-4">
                  <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2 border-b border-white/30 pb-2">
                    <div className="flex items-center gap-2 text-xs font-bold text-white">
                      <Bot className="h-4 w-4 text-white" aria-hidden="true" />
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
                    <div className="mb-3 space-y-1.5 border border-white bg-black p-3 text-xs">
                      <div className="font-bold text-emerald-400 uppercase">
                        [EXEC] ВИКОНАНО НАЖИВО В КОНСОЛІ SOC:
                      </div>
                      {responseMeta[idx].actions.map((act, aIdx) => (
                        <div key={aIdx} className="flex items-center gap-2 text-white">
                          <span className="bg-white px-1.5 py-0.5 font-mono text-[10px] font-bold text-black uppercase">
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
                      className="mb-2.5 border border-dashed border-white/70 bg-black px-3 py-2 text-xs leading-relaxed text-amber-200"
                    >
                      [FALLBACK]: {responseMeta[idx].fallback_reason}
                    </p>
                  )}

                  <div className="leading-relaxed text-white">
                    <ChatMarkdown text={msg.content} />
                  </div>
                </div>
              )}
            </div>
          ))
        )}

        {sending && (
          <div className="border border-white bg-neutral-950 px-4 py-3 text-xs font-bold text-white sm:text-sm">
            &gt; ВИКОНУЄТЬСЯ ОПЕРАТИВНИЙ АНАЛІЗ ТА ДИРЕКТИВИ AI COMMANDER...{' '}
            <span className="terminal-cursor" />
          </div>
        )}
      </div>

      {error && (
        <div
          role="alert"
          className="border-t border-white bg-red-950/40 px-4 py-2.5 text-xs text-white"
        >
          <span className="mr-2 bg-red-500 px-1.5 py-0.5 font-bold text-black">[ERR]</span>
          {error}
        </div>
      )}

      {/* Stark White Command Prompt Input */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          ask(input);
        }}
        className="flex items-stretch border-t-2 border-white bg-black"
      >
        <span
          aria-hidden="true"
          className="hidden items-center border-r-2 border-white bg-white px-3.5 text-xs font-bold text-black sm:inline-flex"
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
          className="flex-1 bg-black px-4 py-4 text-xs text-white placeholder:text-neutral-400 focus:outline-none disabled:cursor-not-allowed disabled:opacity-50 sm:text-sm"
        />
        <button
          type="submit"
          disabled={!analysis || sending || !input.trim()}
          aria-label="Надіслати запитання"
          className="inline-flex min-h-[50px] min-w-[68px] cursor-pointer items-center justify-center gap-2 border-l-2 border-white bg-emerald-400 px-5 text-xs font-bold tracking-wider text-black uppercase transition hover:bg-white disabled:cursor-not-allowed disabled:bg-neutral-900 disabled:text-neutral-500 sm:text-sm"
        >
          <Send className="h-4 w-4" aria-hidden="true" />
          <span className="hidden sm:inline">EXEC</span>
        </button>
      </form>
    </section>
  );
}
