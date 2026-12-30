import { CheckCircle2, Loader2, Play, RotateCcw, ShieldCheck, X } from 'lucide-react';
import type { LiveDefenceStep, ThreatIncident } from '../types/security';

export interface AttackScenarioOption {
  index: number;
  label: string;
  vectorSummary: string;
}

export const ATTACK_SCENARIOS: AttackScenarioOption[] = [
  {
    index: 0,
    label: 'Mass Customer PII Exfiltration (AitM + rclone)',
    vectorSummary: 'Stolen Entra ID session attempting 48,200 TFN & driver licence export',
  },
  {
    index: 1,
    label: 'Zero-Day API Scraping (Medicare & Claims)',
    vectorSummary: 'Rotating residential proxy swarm enumerating 19,450 customer records',
  },
  {
    index: 2,
    label: 'Ransomware LotL PowerShell & LSASS Dump',
    vectorSummary: 'In-memory comsvcs.dll credential dump & lateral movement probe',
  },
];

interface LiveDefencePanelProps {
  isOpen: boolean;
  businessName: string;
  selectedScenarioIdx: number;
  onSelectScenario: (idx: number) => void;
  running: boolean;
  completed: boolean;
  stages: LiveDefenceStep[];
  activeIncident: ThreatIncident | null;
  siemPayloadPreview: string | null;
  onStartDemo: () => void;
  onClose: () => void;
}

export function LiveDefencePanel({
  isOpen,
  businessName,
  selectedScenarioIdx,
  onSelectScenario,
  running,
  completed,
  stages,
  activeIncident,
  siemPayloadPreview,
  onStartDemo,
  onClose,
}: LiveDefencePanelProps) {
  if (!isOpen) return null;

  return (
    <section
      aria-label="Live Threat Defence Demonstration"
      className="mb-6 bg-[#111827] border border-sky-500/35 rounded-lg p-5 space-y-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h2 className="text-base font-display font-semibold text-white flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-sky-400 shrink-0" aria-hidden="true" />
            <span>Live Autonomous Threat Defence — {businessName}</span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time demonstration of AI anomaly detection, inline customer PII blocking, endpoint isolation, and SIEM alerting
          </p>
        </div>

        <button
          type="button"
          onClick={onClose}
          className="p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-sky-400"
          aria-label="Close live defence demonstration"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="flex-1 min-w-0">
          <label htmlFor="live-defence-scenario" className="block text-xs font-medium text-slate-300 mb-1.5">
            Attack Vector Scenario
          </label>
          <select
            id="live-defence-scenario"
            value={selectedScenarioIdx}
            disabled={running}
            onChange={(e) => onSelectScenario(Number(e.target.value))}
            className="w-full bg-[#0B111B] border border-slate-700 rounded-md px-3 py-2 text-xs text-slate-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-sky-400"
          >
            {ATTACK_SCENARIOS.map((sc) => (
              <option key={sc.index} value={sc.index}>
                {sc.label} — {sc.vectorSummary}
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          onClick={onStartDemo}
          disabled={running}
          className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-md text-xs font-semibold bg-sky-500 hover:bg-sky-400 disabled:opacity-60 text-slate-950 transition-colors whitespace-nowrap shrink-0"
        >
          {running ? (
            <>
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              <span>Defending in Real Time...</span>
            </>
          ) : completed ? (
            <>
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Replay Live Defence</span>
            </>
          ) : (
            <>
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Run Live Defence Sequence</span>
            </>
          )}
        </button>
      </div>

      {stages.length > 0 && (
        <div className="grid grid-cols-1 lg:grid-cols-5 gap-3">
          {stages.map((st) => {
            const isDone = st.status === 'completed';
            const isActive = st.status === 'active';
            return (
              <div
                key={st.stage}
                className={`rounded-md border p-3.5 text-xs transition-colors ${
                  isDone
                    ? 'bg-emerald-500/10 border-emerald-500/30'
                    : isActive
                      ? 'bg-sky-500/10 border-sky-400/50'
                      : 'bg-[#0B111B] border-slate-800 opacity-65'
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-1.5">
                  <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                    Stage {st.stage}
                  </span>
                  {isDone ? (
                    <span className="inline-flex items-center gap-1 text-[11px] font-mono text-emerald-400 tabular-nums">
                      <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{st.elapsedMs} ms</span>
                    </span>
                  ) : isActive ? (
                    <Loader2 className="h-3.5 w-3.5 text-sky-400 animate-spin" aria-hidden="true" />
                  ) : (
                    <span className="text-[11px] font-mono text-slate-500">Queued</span>
                  )}
                </div>
                <p className="font-semibold text-slate-100 leading-snug">{st.label}</p>
                <p className="text-slate-300 mt-1.5 leading-relaxed">{st.detail}</p>
              </div>
            );
          })}
        </div>
      )}

      {completed && activeIncident && (
        <div className="bg-[#0B111B] border border-emerald-500/30 rounded-md p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4 text-xs">
          <div className="space-y-1">
            <p className="font-semibold text-emerald-400">
              Threat Neutralized in 1.49 Seconds — Zero Customer Data Lost
            </p>
            <p className="text-slate-300">
              {activeIncident.id} ({activeIncident.endpointHostname}) contained automatically;{' '}
              {activeIncident.customerRecordsAtRisk.toLocaleString()} customer records protected and host isolated.
            </p>
          </div>
          {siemPayloadPreview && (
            <div className="font-mono text-[11px] text-sky-300 bg-[#111827] border border-slate-800 rounded px-3 py-2 max-w-md truncate">
              SIEM OCSF Dispatched: {siemPayloadPreview.replace(/\s+/g, ' ').slice(0, 92)}...
            </div>
          )}
        </div>
      )}
    </section>
  );
}
