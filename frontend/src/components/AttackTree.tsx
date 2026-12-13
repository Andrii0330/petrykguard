import { ChevronDown, ChevronRight, ExternalLink, GitBranch, Globe, Server, User } from 'lucide-react';
import { useState } from 'react';
import type { IncidentChain, Severity } from '../types/soc';

interface Props {
  incident: IncidentChain;
}

const PRIORITY_STYLES: Record<Severity, string> = {
  CRITICAL: 'border-red-500/50 bg-red-500/15 text-red-300',
  HIGH: 'border-amber-500/50 bg-amber-500/15 text-amber-300',
  MEDIUM: 'border-sky-500/50 bg-sky-500/15 text-sky-300',
  LOW: 'border-slate-600 bg-slate-800 text-slate-300',
  INFO: 'border-slate-700 bg-slate-800/60 text-slate-400',
};

export function AttackTree({ incident }: Props) {
  const [expandedNodes, setExpandedNodes] = useState<Record<string, boolean>>({});

  const toggleNode = (id: string) => {
    setExpandedNodes((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <section
      aria-label="Дерево атаки MITRE ATT&CK"
      className="rounded-xl border border-slate-800 bg-[#0F1624] p-4"
    >
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`rounded-md border px-2 py-0.5 font-mono text-xs font-bold ${PRIORITY_STYLES[incident.priority]}`}
            >
              {incident.priority}
            </span>
            <span className="font-mono text-xs text-slate-400">{incident.incident_id}</span>
            <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-300">
              Впевненість: {Math.round(incident.confidence * 100)}%
            </span>
          </div>
          <h3 className="mt-1.5 text-base font-semibold text-slate-100">{incident.title}</h3>
          <p className="mt-1 text-xs leading-relaxed text-slate-300">{incident.summary}</p>
        </div>
      </div>

      <div className="relative space-y-3 pl-4 before:absolute before:top-2 before:bottom-2 before:left-1.5 before:w-px before:bg-slate-700">
        {incident.attack_tree.map((node) => {
          const isOpen = !!expandedNodes[node.node_id];
          const timeSpan =
            node.timestamp_start === node.timestamp_end
              ? new Date(node.timestamp_start).toISOString().slice(11, 19) + 'Z'
              : `${new Date(node.timestamp_start).toISOString().slice(11, 19)}Z → ${new Date(node.timestamp_end).toISOString().slice(11, 19)}Z`;

          return (
            <div key={node.node_id} className="relative">
              <span
                aria-hidden="true"
                className="absolute top-4 -left-[14px] h-2.5 w-2.5 rounded-full border-2 border-[#0F1624] bg-sky-400"
              />

              <div className="rounded-lg border border-slate-800 bg-[#0B111E] p-3 transition hover:border-slate-700">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1 rounded bg-sky-500/15 px-2 py-0.5 text-xs font-semibold text-sky-300">
                      <GitBranch className="h-3 w-3" aria-hidden="true" />
                      {node.stage_order}. {node.tactic_label}
                    </span>
                    <a
                      href={node.technique.url}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 rounded border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 font-mono text-xs font-medium text-amber-300 hover:bg-amber-500/20"
                    >
                      {node.technique.technique_id} · {node.technique.technique_name}
                      <ExternalLink className="h-3 w-3" aria-hidden="true" />
                    </a>
                  </div>

                  <span className="font-mono text-xs text-slate-400">{timeSpan}</span>
                </div>

                <p className="mt-2 text-sm font-medium text-slate-100">{node.title}</p>
                <p className="mt-0.5 text-xs text-slate-300">{node.summary}</p>

                <div className="mt-2.5 flex flex-wrap items-center gap-2 text-xs">
                  {node.hosts.map((h) => (
                    <span
                      key={h}
                      className="inline-flex items-center gap-1 rounded bg-slate-800/90 px-2 py-0.5 font-mono text-slate-200"
                    >
                      <Server className="h-3 w-3 text-slate-400" aria-hidden="true" />
                      {h}
                    </span>
                  ))}
                  {node.users.map((u) => (
                    <span
                      key={u}
                      className="inline-flex items-center gap-1 rounded bg-slate-800/90 px-2 py-0.5 font-mono text-slate-200"
                    >
                      <User className="h-3 w-3 text-slate-400" aria-hidden="true" />
                      {u}
                    </span>
                  ))}
                  {node.source_ips.map((ip) => (
                    <span
                      key={ip}
                      className="inline-flex items-center gap-1 rounded bg-red-950/60 px-2 py-0.5 font-mono text-red-200"
                    >
                      <Globe className="h-3 w-3 text-red-400" aria-hidden="true" />
                      {ip}
                    </span>
                  ))}

                  <button
                    type="button"
                    onClick={() => toggleNode(node.node_id)}
                    className="ml-auto inline-flex cursor-pointer items-center gap-1 rounded px-2 py-1 text-xs font-medium text-sky-300 hover:bg-slate-800"
                  >
                    {isOpen ? (
                      <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    Сирі логи ({node.event_count})
                  </button>
                </div>

                {isOpen && (
                  <pre className="mt-2 overflow-x-auto rounded-md border border-slate-800 bg-[#060910] p-2.5 font-mono text-[11px] leading-relaxed text-slate-300">
                    {node.sample_raw_logs.join('\n')}
                  </pre>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}
