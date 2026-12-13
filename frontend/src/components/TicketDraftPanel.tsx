import { Check, ClipboardCopy, Download, FileText, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import type { CommanderLedger, IncidentChain } from '../types/soc';
import { buildTicketMarkdownWithChecklist } from '../utils/ticketExport';

interface Props {
  incident: IncidentChain;
  commanderLedger?: CommanderLedger;
}

export function TicketDraftPanel({ incident, commanderLedger }: Props) {
  const [copied, setCopied] = useState(false);
  const [checklistState, setChecklistState] = useState<{
    ticketId: string;
    checked: Set<number>;
  } | null>(null);
  const ticket = incident.ticket_draft;
  const aiCompletedAll = commanderLedger?.completedTickets.includes(incident.incident_id) ?? false;
  const checkedSteps = aiCompletedAll
    ? new Set<number>(ticket.containment_steps.map((_, idx) => idx))
    : checklistState?.ticketId === ticket.ticket_id
      ? checklistState.checked
      : new Set<number>();

  const ticketMarkdown = () =>
    buildTicketMarkdownWithChecklist(
      ticket.markdown,
      ticket.containment_steps,
      checkedSteps,
    );

  const handleCopyMarkdown = async () => {
    await navigator.clipboard.writeText(ticketMarkdown());
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleDownloadMarkdown = () => {
    const blob = new Blob([ticketMarkdown()], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${ticket.ticket_id}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadJson = () => {
    const blob = new Blob([JSON.stringify(incident, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${ticket.ticket_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="Драфт інцидент-тікета"
      className="border border-white/80 bg-neutral-950 p-4"
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-white/40 pb-3">
        <div className="flex items-center gap-2">
          <span className="bg-white px-1.5 py-0.5 text-xs font-bold text-black">[TICKET]</span>
          <FileText className="h-4 w-4 text-white" aria-hidden="true" />
          <h2 className="text-xs font-bold tracking-wider text-white uppercase sm:text-sm">
            ДРАФТ ІНЦИДЕНТ-ТІКЕТА · <span className="text-amber-300">{ticket.ticket_id}</span>
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleCopyMarkdown}
            className="inline-flex cursor-pointer items-center gap-1.5 border border-emerald-500/60 bg-emerald-950/30 px-2.5 py-1.5 text-xs font-bold text-emerald-300 transition hover:bg-emerald-400 hover:text-black"
          >
            {copied ? (
              <Check className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <ClipboardCopy className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            {copied ? 'СКОПІЙОВАНО' : 'COPY .MD'}
          </button>

          <button
            type="button"
            onClick={handleDownloadMarkdown}
            className="inline-flex cursor-pointer items-center gap-1.5 border border-cyan-500/60 bg-cyan-950/30 px-2.5 py-1.5 text-xs font-bold text-cyan-300 transition hover:bg-cyan-400 hover:text-black"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            DOWNLOAD .MD
          </button>

          <button
            type="button"
            onClick={handleDownloadJson}
            className="inline-flex cursor-pointer items-center gap-1.5 border border-amber-500/60 bg-amber-950/30 px-2.5 py-1.5 text-xs font-bold text-amber-300 transition hover:bg-amber-400 hover:text-black"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            JSON
          </button>
        </div>
      </div>

      <div className="space-y-3 text-xs">
        <p className="leading-relaxed text-neutral-100">{ticket.executive_summary}</p>

        <div className="grid grid-cols-1 gap-2 border border-white/50 bg-black p-3 sm:grid-cols-3">
          <div>
            <span className="block text-[11px] font-bold text-white uppercase">
              СКОМПРОМЕТОВАНІ ВУЗЛИ
            </span>
            <p className="mt-1 font-mono font-bold text-cyan-300">
              {ticket.compromised_hosts.join(', ') || '—'}
            </p>
          </div>
          <div>
            <span className="block text-[11px] font-bold text-white uppercase">
              ОБЛІКОВІ ЗАПИСИ
            </span>
            <p className="mt-1 font-mono font-bold text-amber-300">
              {ticket.compromised_users.join(', ') || '—'}
            </p>
          </div>
          <div>
            <span className="block text-[11px] font-bold text-white uppercase">
              АТАКУЮЧІ IP
            </span>
            <p className="mt-1 font-mono font-bold text-rose-400">
              {ticket.attacker_ips.join(', ') || '—'}
            </p>
          </div>
        </div>

        <div>
          <div className="mb-2 flex items-center gap-1.5 text-xs font-bold text-white uppercase">
            <ShieldCheck className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            <span>ПЛАН ЛОКАЛІЗАЦІЇ ДЛЯ ЧЕРГОВОГО АДМІНІСТРАТОРА</span>
          </div>
          <ol className="space-y-1.5">
            {ticket.containment_steps.map((step, idx) => (
              <li
                key={idx}
                className="flex items-start gap-2.5 border border-white/40 bg-black px-3 py-2 text-white"
              >
                <input
                  type="checkbox"
                  checked={checkedSteps.has(idx)}
                  onChange={(e) => {
                    setChecklistState((current) => {
                      const next = new Set(
                        current?.ticketId === ticket.ticket_id ? current.checked : [],
                      );
                      if (e.target.checked) next.add(idx);
                      else next.delete(idx);
                      return { ticketId: ticket.ticket_id, checked: next };
                    });
                  }}
                  aria-label={`Позначити виконаним крок ${idx + 1}: ${step}`}
                  className="mt-0.5 h-4 w-4 shrink-0 accent-emerald-400"
                />
                <span className={checkedSteps.has(idx) ? 'text-neutral-500 line-through' : ''}>
                  {step}
                </span>
              </li>
            ))}
          </ol>
        </div>
      </div>
    </section>
  );
}
