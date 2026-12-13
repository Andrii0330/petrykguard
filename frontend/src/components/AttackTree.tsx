import {
  ChevronDown,
  ChevronRight,
  ExternalLink,
  GitBranch,
  Globe,
  Server,
  User,
} from 'lucide-react';
import { useState } from 'react';
import type { CommanderLedger, IncidentChain, Severity } from '../types/soc';

interface Props {
  incident: IncidentChain;
  commanderLedger?: CommanderLedger;
}

const PRIORITY_STYLES: Record<Severity, string> = {
  CRITICAL: 'border-red-500 bg-red-500 text-black font-bold',
  HIGH: 'border-amber-400 bg-amber-950/60 text-amber-300 font-bold',
  MEDIUM: 'border-cyan-400 bg-cyan-950/60 text-cyan-300 font-bold',
  LOW: 'border-neutral-500 bg-black text-neutral-300',
  INFO: 'border-neutral-700 bg-black text-neutral-400',
};

export function AttackTree({ incident, commanderLedger }: Props) {
  const isolatedSet = new Set(commanderLedger?.isolatedHosts ?? []);
  const blockedSet = new Set(commanderLedger?.blockedIps ?? []);
  const lockedSet = new Set(commanderLedger?.disabledUsers ?? []);
  const [expandedNodes, setExpandedNodes] = useState<Record<string, boolean>>({});

  const toggleNode = (id: string) => {
    setExpandedNodes((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <section
      aria-label="Дерево атаки MITRE ATT&CK"
      className="border border-white/80 bg-neutral-950 p-4"
    >
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3 border-b border-white/40 pb-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="bg-white px-1.5 py-0.5 text-xs font-bold text-black">[KILL-CHAIN]</span>
            <span
              className={`border px-2 py-0.5 font-mono text-xs ${PRIORITY_STYLES[incident.priority]}`}
            >
              [{incident.priority}]
            </span>
            <span className="font-mono text-xs font-bold text-white">
              {incident.incident_id}
            </span>
            <span className="border border-white/60 bg-black px-2 py-0.5 font-mono text-xs text-white">
              ВПЕВНЕНІСТЬ:{' '}
              <strong className="text-emerald-400">{Math.round(incident.confidence * 100)}%</strong>
            </span>
          </div>
          <h3 className="mt-2 text-sm font-bold text-white sm:text-base">{incident.title}</h3>
          <p className="mt-1 text-xs leading-relaxed text-neutral-100">{incident.summary}</p>
        </div>
      </div>

      <div className="relative space-y-3 pl-5 before:absolute before:top-2 before:bottom-2 before:left-1.5 before:w-px before:bg-white/60">
        {incident.attack_tree.map((node) => {
          const isOpen = !!expandedNodes[node.node_id];
          const timeSpan =
            node.timestamp_start === node.timestamp_end
              ? new Date(node.timestamp_start).toISOString().slice(11, 19) + 'Z'
              : `${new Date(node.timestamp_start).toISOString().slice(11, 19)}Z -> ${new Date(node.timestamp_end).toISOString().slice(11, 19)}Z`;

          return (
            <div key={node.node_id} className="relative">
              <span
                aria-hidden="true"
                className="absolute top-4 -left-[18px] h-2.5 w-2.5 border border-white bg-white"
              />

              <div className="border border-white/50 bg-black p-3 transition hover:border-white">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1 border border-cyan-500/45 bg-cyan-950/35 px-2 py-0.5 text-xs font-bold text-cyan-300">
                      <GitBranch className="h-3 w-3" aria-hidden="true" />
                      {node.stage_order}. {node.tactic_label}
                    </span>
                    <a
                      href={node.technique.url}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 border border-amber-400/70 bg-amber-950/35 px-2 py-0.5 font-mono text-xs font-bold text-amber-300 transition hover:bg-amber-400 hover:text-black"
                    >
                      {node.technique.technique_id} · {node.technique.technique_name}
                      <ExternalLink className="h-3 w-3" aria-hidden="true" />
                    </a>
                  </div>

                  <span className="font-mono text-xs text-amber-200/80">{timeSpan}</span>
                </div>

                <p className="mt-2 text-sm font-bold text-white">{node.title}</p>
                <p className="mt-0.5 text-xs text-neutral-300">{node.summary}</p>

                <div className="mt-2.5 flex flex-wrap items-center gap-2 text-xs">
                  {node.hosts.map((h) => (
                    <span
                      key={h}
                      className="inline-flex items-center gap-1 border border-cyan-500/40 bg-cyan-950/25 px-2 py-0.5 font-mono text-cyan-200"
                    >
                      <Server className="h-3 w-3 text-cyan-400" aria-hidden="true" />
                      {h}
                      {isolatedSet.has(h) && (
                        <strong className="ml-1 bg-emerald-400 px-1 text-[10px] text-black">
                          ISOLATED
                        </strong>
                      )}
                    </span>
                  ))}
                  {node.users.map((u) => (
                    <span
                      key={u}
                      className="inline-flex items-center gap-1 border border-amber-500/40 bg-amber-950/25 px-2 py-0.5 font-mono text-amber-200"
                    >
                      <User className="h-3 w-3 text-amber-400" aria-hidden="true" />
                      {u}
                      {lockedSet.has(u) && (
                        <strong className="ml-1 bg-amber-400 px-1 text-[10px] text-black">
                          LOCKED
                        </strong>
                      )}
                    </span>
                  ))}
                  {node.source_ips.map((ip) => (
                    <span
                      key={ip}
                      className="inline-flex items-center gap-1 border border-rose-500/50 bg-rose-950/35 px-2 py-0.5 font-mono font-bold text-rose-300"
                    >
                      <Globe className="h-3 w-3 text-rose-400" aria-hidden="true" />
                      {ip}
                      {blockedSet.has(ip) && (
                        <strong className="ml-1 bg-emerald-400 px-1 text-[10px] text-black">
                          BLOCKED
                        </strong>
                      )}
                    </span>
                  ))}

                  <button
                    type="button"
                    onClick={() => toggleNode(node.node_id)}
                    className="ml-auto inline-flex cursor-pointer items-center gap-1 border border-emerald-500/50 bg-emerald-950/20 px-2.5 py-1 text-xs font-bold text-emerald-300 transition hover:bg-emerald-400 hover:text-black"
                  >
                    {isOpen ? (
                      <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                    ) : (
                      <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    СИРІ ЛОГИ ({node.event_count})
                  </button>
                </div>

                {isOpen && (
                  <pre className="mt-2 overflow-x-auto border border-neutral-700 bg-neutral-950 p-2.5 font-mono text-[11px] leading-relaxed text-emerald-200">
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
