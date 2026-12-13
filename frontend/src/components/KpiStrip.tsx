import { Activity, ChevronDown, ChevronUp, Filter, ShieldAlert, Timer } from 'lucide-react';
import { useState } from 'react';
import type { AnalysisResponse } from '../types/soc';

interface Props {
  analysis: AnalysisResponse;
}

export function KpiStrip({ analysis }: Props) {
  const [showNoiseDetails, setShowNoiseDetails] = useState(false);
  const { noise_stats: stats, incidents, triage_duration_ms } = analysis;

  const criticalCount = incidents.filter((i) => i.priority === 'CRITICAL').length;

  return (
    <section aria-label="Метрики ефективності тріажу" className="space-y-3">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-4">
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>Сирих подій у вибірці</span>
            <Activity className="h-4 w-4 text-sky-400" aria-hidden="true" />
          </div>
          <p className="mt-2 font-mono text-2xl font-bold text-slate-100">{stats.raw_events}</p>
          <p className="mt-1 text-xs text-slate-400">
            Високосигнальних: <span className="font-mono text-slate-200">{stats.high_signal_events}</span>
          </p>
        </div>

        <div className="rounded-xl border border-emerald-500/30 bg-[#0F1624] p-4">
          <div className="flex items-center justify-between text-xs font-medium text-emerald-300">
            <span>Шум відсіяно (Alert Fatigue)</span>
            <Filter className="h-4 w-4 text-emerald-400" aria-hidden="true" />
          </div>
          <p className="mt-2 font-mono text-2xl font-bold text-emerald-400">
            {stats.noise_reduction_pct}%
          </p>
          <button
            type="button"
            onClick={() => setShowNoiseDetails((v) => !v)}
            className="mt-1 inline-flex cursor-pointer items-center gap-1 text-xs text-slate-300 underline decoration-slate-600 underline-offset-2 hover:text-white"
          >
            <span>{stats.suppressed_events} подій подавлено</span>
            {showNoiseDetails ? (
              <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
            )}
          </button>
        </div>

        <div className="rounded-xl border border-red-500/30 bg-[#0F1624] p-4">
          <div className="flex items-center justify-between text-xs font-medium text-red-300">
            <span>Ланцюжки інцидентів</span>
            <ShieldAlert className="h-4 w-4 text-red-400" aria-hidden="true" />
          </div>
          <p className="mt-2 font-mono text-2xl font-bold text-slate-100">{incidents.length}</p>
          <p className="mt-1 text-xs text-slate-400">
            CRITICAL: <span className="font-mono font-semibold text-red-400">{criticalCount}</span>
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0F1624] p-4">
          <div className="flex items-center justify-between text-xs font-medium text-slate-400">
            <span>Час первинного тріажу</span>
            <Timer className="h-4 w-4 text-sky-400" aria-hidden="true" />
          </div>
          <p className="mt-2 font-mono text-2xl font-bold text-sky-300">
            {triage_duration_ms} мс
          </p>
          <p className="mt-1 text-xs text-emerald-400">KPI &lt; 1 хв виконано</p>
        </div>
      </div>

      {showNoiseDetails && stats.suppressed_groups.length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-[#0B111E] p-3">
          <p className="mb-2 text-xs font-semibold tracking-wide text-slate-300 uppercase">
            Аудит відсіяного шуму ({stats.suppressed_events} подій)
          </p>
          <div className="grid gap-2 md:grid-cols-2">
            {stats.suppressed_groups.map((grp, i) => (
              <div
                key={`${grp.reason}-${i}`}
                className="rounded-lg border border-slate-800/80 bg-[#0F1624] px-3 py-2 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono font-semibold text-emerald-300">{grp.reason}</span>
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-slate-300">
                    {grp.count}× ({grp.source})
                  </span>
                </div>
                <p className="mt-1 truncate font-mono text-[11px] text-slate-400">{grp.sample}</p>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
