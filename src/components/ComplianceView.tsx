import { useState } from 'react';
import { Bot, Download, FileCheck2, Loader2 } from 'lucide-react';
import type { ComplianceFrameworkScore } from '../types/security';

interface ComplianceViewProps {
  frameworks: ComplianceFrameworkScore[];
  subsidiaryLabel: string;
  totalEndpoints: number;
  isolatedEndpoints: number;
  activeIncidents: number;
  recordsProtected: number;
  onExportCsv: () => void;
  onExportJson: () => void;
}

export function ComplianceView({
  frameworks,
  subsidiaryLabel,
  totalEndpoints,
  isolatedEndpoints,
  activeIncidents,
  recordsProtected,
  onExportCsv,
  onExportJson,
}: ComplianceViewProps) {
  const [briefLoading, setBriefLoading] = useState(false);
  const [briefError, setBriefError] = useState<string | null>(null);
  const [executiveBrief, setExecutiveBrief] = useState<string | null>(null);

  async function handleGenerateBrief() {
    setBriefLoading(true);
    setBriefError(null);
    try {
      const complianceSummary = frameworks
        .map((f) => `${f.framework}: ${f.readinessPercent}% (${f.maturityLabel})`)
        .join('; ');
      const response = await fetch('/api/ai/executive-brief', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          subsidiaryName: subsidiaryLabel,
          totalEndpoints,
          isolatedEndpoints,
          activeIncidents,
          recordsProtected,
          complianceSummary,
        }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error ?? 'Failed to generate AI executive brief.');
      }
      setExecutiveBrief(data.brief as string);
    } catch (err) {
      setBriefError(err instanceof Error ? err.message : 'Unable to generate executive brief.');
    } finally {
      setBriefLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-white">Australian Regulatory Compliance & Board Reporting</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Live control telemetry scored continuously for {subsidiaryLabel}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={onExportCsv}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md text-xs font-medium bg-[#151E2E] hover:bg-slate-800 text-slate-100 border border-slate-700 transition-colors"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Download CSV</span>
          </button>
          <button
            type="button"
            onClick={onExportJson}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md text-xs font-medium bg-[#151E2E] hover:bg-slate-800 text-slate-100 border border-slate-700 transition-colors"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Export JSON</span>
          </button>
          <button
            type="button"
            onClick={handleGenerateBrief}
            disabled={briefLoading}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md text-xs font-semibold bg-sky-500 hover:bg-sky-400 disabled:opacity-60 text-slate-950 transition-colors"
          >
            {briefLoading ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <Bot className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span>{briefLoading ? 'Drafting Brief...' : 'Generate AI Board Brief'}</span>
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {frameworks.map((fw) => (
          <article key={fw.id} className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-3">
            <div className="flex items-start justify-between gap-4">
              <div className="min-w-0">
                <h3 className="text-base font-semibold text-white flex items-center gap-2">
                  <FileCheck2 className="h-4 w-4 text-sky-400 shrink-0" aria-hidden="true" />
                  <span>{fw.framework}</span>
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">{fw.authority}</p>
              </div>
              <div className="text-right font-mono tabular-nums shrink-0">
                <div className="text-xl font-bold text-white">{fw.readinessPercent}%</div>
                <div
                  className={`text-xs whitespace-nowrap ${
                    fw.readinessPercent >= 85 ? 'text-emerald-400' : 'text-amber-400'
                  }`}
                >
                  {fw.maturityLabel}
                </div>
              </div>
            </div>

            <div className="h-2 bg-slate-800 rounded-full overflow-hidden">
              <div
                className={`h-full ${fw.readinessPercent >= 85 ? 'bg-emerald-400' : 'bg-amber-400'}`}
                style={{ width: `${fw.readinessPercent}%` }}
              />
            </div>

            <div className="flex items-center justify-between text-xs text-slate-300 pt-1">
              <span>{fw.keyFinding}</span>
              <span className="font-mono text-slate-400 tabular-nums shrink-0 ml-3">
                {fw.controlsPassing}/{fw.controlsTotal} controls
              </span>
            </div>
          </article>
        ))}
      </div>

      {briefError && (
        <div className="p-4 rounded-md bg-red-500/10 border border-red-500/30 text-xs text-red-300">
          {briefError}
        </div>
      )}

      {executiveBrief && (
        <section className="bg-[#111827] border border-slate-800 rounded-lg p-6 space-y-3">
          <h3 className="text-base font-semibold text-sky-400">
            Executive Risk & Audit Committee Brief ({subsidiaryLabel})
          </h3>
          <div className="text-sm text-slate-200 leading-relaxed whitespace-pre-line">
            {executiveBrief}
          </div>
        </section>
      )}
    </div>
  );
}
