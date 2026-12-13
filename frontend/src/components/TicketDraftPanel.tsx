import { Check, ClipboardCopy, Download, FileText, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import type { IncidentChain } from '../types/soc';
import { buildTicketMarkdownWithChecklist } from '../utils/ticketExport';

interface Props {
  incident: IncidentChain;
}

export function TicketDraftPanel({ incident }: Props) {
  const [copied, setCopied] = useState(false);
  const [checklistState, setChecklistState] = useState<{
    ticketId: string;
    checked: Set<number>;
  } | null>(null);
  const ticket = incident.ticket_draft;
  const checkedSteps =
    checklistState?.ticketId === ticket.ticket_id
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
      className="rounded-xl border border-slate-800 bg-[#0F1624] p-4"
    >
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <div className="flex items-center gap-2">
          <FileText className="h-4 w-4 text-amber-400" aria-hidden="true" />
          <h2 className="text-sm font-semibold tracking-wide text-slate-100 uppercase">
            Драфт інцидент-тікета · {ticket.ticket_id}
          </h2>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleCopyMarkdown}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700"
          >
            {copied ? (
              <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
            ) : (
              <ClipboardCopy className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
            )}
            {copied ? 'Скопійовано' : 'Copy Markdown'}
          </button>

          <button
            type="button"
            onClick={handleDownloadMarkdown}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700"
          >
            <Download className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
            Download .md
          </button>

          <button
            type="button"
            onClick={handleDownloadJson}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700"
          >
            <Download className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
            JSON
          </button>
        </div>
      </div>

      <div className="space-y-3 text-xs">
        <p className="leading-relaxed text-slate-300">{ticket.executive_summary}</p>

        <div className="grid grid-cols-1 gap-2 rounded-lg border border-slate-800 bg-[#0B111E] p-3 sm:grid-cols-3">
          <div>
            <span className="block text-[11px] font-semibold text-slate-400 uppercase">
              Скомпрометовані вузли
            </span>
            <p className="mt-1 font-mono text-slate-100">
              {ticket.compromised_hosts.join(', ') || '—'}
            </p>
          </div>
          <div>
            <span className="block text-[11px] font-semibold text-slate-400 uppercase">
              Облікові записи
            </span>
            <p className="mt-1 font-mono text-amber-300">
              {ticket.compromised_users.join(', ') || '—'}
            </p>
          </div>
          <div>
            <span className="block text-[11px] font-semibold text-slate-400 uppercase">
              Атакуючі IP
            </span>
            <p className="mt-1 font-mono text-red-300">
              {ticket.attacker_ips.join(', ') || '—'}
            </p>
          </div>
        </div>

        <div>
          <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-emerald-300">
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            <span>План локалізації для чергового адміністратора</span>
          </div>
          <ol className="space-y-1.5">
            {ticket.containment_steps.map((step, idx) => (
              <li
                key={idx}
                className="flex items-start gap-2 rounded-lg border border-slate-800/80 bg-[#0B111E] px-3 py-2 text-slate-200"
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
                  className="mt-0.5 h-4 w-4 shrink-0 accent-sky-500"
                />
                <span className={checkedSteps.has(idx) ? 'text-slate-400 line-through' : ''}>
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
