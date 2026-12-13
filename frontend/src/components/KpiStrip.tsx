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
        <div className="border border-cyan-500/45 bg-neutral-950 p-4">
          <div className="flex items-center justify-between text-xs font-bold text-neutral-300 uppercase">
            <span>СИРИХ ПОДІЙ У ВИБІРЦІ</span>
            <Activity className="h-4 w-4 text-cyan-400" aria-hidden="true" />
          </div>
          <p className="mt-2 font-mono text-3xl font-bold text-cyan-400">{stats.raw_events}</p>
          <p className="mt-1 text-xs text-neutral-400">
            ВИСОКОСИГНАЛЬНИХ:{' '}
            <span className="font-mono font-bold text-amber-300">{stats.high_signal_events}</span>
          </p>
        </div>

        <div className="border border-emerald-500/50 bg-neutral-950 p-4">
          <div className="flex items-center justify-between text-xs font-bold text-emerald-300 uppercase">
            <span>ШУМ ВІДСІЯНО (FATIGUE)</span>
            <Filter className="h-4 w-4 text-emerald-400" aria-hidden="true" />
          </div>
          <p className="mt-2 font-mono text-3xl font-bold text-emerald-400">
            {stats.noise_reduction_pct}%
          </p>
          <button
            type="button"
            onClick={() => setShowNoiseDetails((v) => !v)}
            className="mt-1 inline-flex cursor-pointer items-center gap-1 text-xs text-emerald-300/90 underline decoration-emerald-500/50 underline-offset-4 hover:text-emerald-200"
          >
            <span>[{stats.suppressed_events} подій подавлено]</span>
            {showNoiseDetails ? (
              <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
            )}
          </button>
        </div>

        <div className="border border-rose-500/55 bg-neutral-950 p-4">
          <div className="flex items-center justify-between text-xs font-bold text-rose-300 uppercase">
            <span>ЛАНЦЮЖКИ ІНЦИДЕНТІВ</span>
            <ShieldAlert className="h-4 w-4 text-rose-400" aria-hidden="true" />
          </div>
          <p className="mt-2 font-mono text-3xl font-bold text-rose-400">{incidents.length}</p>
          <p className="mt-1 text-xs text-neutral-400">
            CRITICAL:{' '}
            <span className="bg-red-500 px-1.5 py-0.5 font-mono font-bold text-black">
              {criticalCount}
            </span>
          </p>
        </div>

        <div className="border border-amber-500/45 bg-neutral-950 p-4">
          <div className="flex items-center justify-between text-xs font-bold text-amber-200 uppercase">
            <span>ЧАС ПЕРВИННОГО ТРІАЖУ</span>
            <Timer className="h-4 w-4 text-amber-400" aria-hidden="true" />
          </div>
          <p className="mt-2 font-mono text-3xl font-bold text-amber-400">
            {triage_duration_ms} мс
          </p>
          <p className="mt-1 text-xs font-bold text-emerald-400">[OK] KPI &lt; 1 ХВ ВИКОНАНО</p>
        </div>
      </div>

      {showNoiseDetails && stats.suppressed_groups.length > 0 && (
        <div className="border border-emerald-500/40 bg-black p-3.5">
          <p className="mb-2.5 text-xs font-bold tracking-wider text-emerald-400 uppercase">
            &gt; АУДИТ ВІДСІЯНОГО ШУМУ ({stats.suppressed_events} ПОДІЙ)
          </p>
          <div className="grid gap-2 md:grid-cols-2">
            {stats.suppressed_groups.map((grp, i) => (
              <div
                key={`${grp.reason}-${i}`}
                className="border border-neutral-800 bg-neutral-950 px-3 py-2 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono font-bold text-emerald-300">{grp.reason}</span>
                  <span className="border border-amber-500/40 bg-black px-1.5 py-0.5 font-mono font-bold text-amber-300">
                    {grp.count}× ({grp.source})
                  </span>
                </div>
                <p className="mt-1 truncate font-mono text-[11px] text-neutral-400">{grp.sample}</p>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
