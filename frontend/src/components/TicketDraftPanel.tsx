import { Check, ClipboardCopy, Download, FileText, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import type { IncidentChain } from '../types/soc';

interface Props {
  incident: IncidentChain;
}

export function TicketDraftPanel({ incident }: Props) {
  const [copied, setCopied] = useState(false);
  const ticket = incident.ticket_draft;

  const handleCopyMarkdown = async () => {
    await navigator.clipboard.writeText(ticket.markdown);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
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
                className="flex gap-2 rounded-lg border border-slate-800/80 bg-[#0B111E] px-3 py-2 text-slate-200"
              >
                <span className="font-mono font-bold text-sky-400">{idx + 1}.</span>
                <span>{step}</span>
              </li>
            ))}
          </ol>
        </div>
      </div>
    </section>
  );
}
