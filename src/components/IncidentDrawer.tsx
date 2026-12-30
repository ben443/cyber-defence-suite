import { useEffect, useState } from 'react';
import { Bot, CheckCircle2, Loader2, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import type { AiThreatAnalysis, Subsidiary, ThreatIncident } from '../types/security';
import { IncidentStatusLabel, SeverityLabel } from './SeverityLabel';

interface IncidentDrawerProps {
  incident: ThreatIncident | null;
  subsidiaries: Subsidiary[];
  onClose: () => void;
  onContainIncident: (incidentId: string) => void;
  onResolveIncident: (incidentId: string) => void;
}

export function IncidentDrawer({
  incident,
  subsidiaries,
  onClose,
  onContainIncident,
  onResolveIncident,
}: IncidentDrawerProps) {
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [aiAnalysis, setAiAnalysis] = useState<AiThreatAnalysis | null>(null);

  useEffect(() => {
    setAiAnalysis(null);
    setAiError(null);
    setAiLoading(false);
  }, [incident?.id]);

  if (!incident) return null;

  const subName = subsidiaries.find((s) => s.id === incident.subsidiaryId)?.name ?? incident.subsidiaryId;

  async function handleRunAiTriage() {
    if (!incident) return;
    setAiLoading(true);
    setAiError(null);
    try {
      const response = await fetch('/api/ai/analyze-threat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ incident, subsidiaryName: subName }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error ?? 'Unable to complete AI forensic triage.');
      }
      setAiAnalysis(data.analysis as AiThreatAnalysis);
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'Network error running AI triage.');
    } finally {
      setAiLoading(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true" aria-labelledby="drawer-title">
      <div className="fixed inset-0 bg-black/70" onClick={onClose} aria-hidden="true" />
      <div className="relative z-10 w-full max-w-2xl bg-[#0E1523] border-l border-slate-800 h-full overflow-y-auto flex flex-col">
        <div className="px-6 py-5 border-b border-slate-800 flex items-start justify-between gap-4 sticky top-0 bg-[#0E1523] z-10">
          <div>
            <div className="flex flex-wrap items-center gap-3 text-xs mb-1.5">
              <span className="font-mono text-slate-400">{incident.id}</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <SeverityLabel severity={incident.severity} />
              <span className="text-slate-600" aria-hidden="true">·</span>
              <IncidentStatusLabel status={incident.status} />
            </div>
            <h2 id="drawer-title" className="text-lg font-display font-semibold text-white leading-snug">
              {incident.title}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-2 rounded-md text-slate-400 hover:text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-sky-400"
            aria-label="Close incident forensic panel"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        <div className="p-6 space-y-6 flex-1">
          <div className="flex flex-wrap items-center gap-3">
            {(incident.status === 'Active' || incident.status === 'Investigating') && (
              <button
                type="button"
                onClick={() => onContainIncident(incident.id)}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-semibold bg-red-500 hover:bg-red-400 text-white transition-colors"
              >
                <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                <span>Contain Threat & Isolate Host</span>
              </button>
            )}
            {incident.status === 'Contained' && (
              <button
                type="button"
                onClick={() => onResolveIncident(incident.id)}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white transition-colors"
              >
                <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                <span>Mark Incident Resolved</span>
              </button>
            )}
            <button
              type="button"
              onClick={handleRunAiTriage}
              disabled={aiLoading}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-semibold bg-sky-500 hover:bg-sky-400 disabled:opacity-60 text-slate-950 transition-colors"
            >
              {aiLoading ? (
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              ) : (
                <Bot className="h-4 w-4" aria-hidden="true" />
              )}
              <span>{aiLoading ? 'Running AI Forensics...' : 'Run AI Forensic Triage'}</span>
            </button>
          </div>

          <section className="space-y-2">
            <h3 className="text-xs font-semibold text-slate-400">Incident Summary & Automated Response</h3>
            <p className="text-sm text-slate-200 leading-relaxed">{incident.summary}</p>
            <p className="text-xs text-emerald-400 pt-1">
              <ShieldCheck className="h-3.5 w-3.5 inline mr-1.5" aria-hidden="true" />
              {incident.automatedActionTaken}
            </p>
          </section>

          <section className="grid grid-cols-2 gap-4 py-4 border-y border-slate-800 text-xs">
            <div>
              <p className="text-slate-400">Australian Entity</p>
              <p className="text-slate-100 font-medium mt-0.5">{subName}</p>
            </div>
            <div>
              <p className="text-slate-400">Target Endpoint</p>
              <p className="text-slate-100 font-mono mt-0.5">
                {incident.endpointHostname} ({incident.destinationIp})
              </p>
            </div>
            <div>
              <p className="text-slate-400">Source IP & Advisory</p>
              <p className="text-slate-100 font-mono mt-0.5">
                {incident.sourceIp} · {incident.acscAdvisoryRef}
              </p>
            </div>
            <div>
              <p className="text-slate-400">MITRE ATT&CK Mapping</p>
              <p className="text-slate-100 font-mono mt-0.5">
                {incident.mitreTactic} ({incident.mitreTechniqueId})
              </p>
            </div>
            <div>
              <p className="text-slate-400">Customer Records At Risk</p>
              <p className="text-amber-400 font-mono font-semibold mt-0.5 tabular-nums">
                {incident.customerRecordsAtRisk.toLocaleString()} records
              </p>
            </div>
            <div>
              <p className="text-slate-400">PII Categories Targeted</p>
              <p className="text-slate-100 mt-0.5">{incident.piiTypesTargeted.join(', ')}</p>
            </div>
          </section>

          <section className="space-y-2">
            <h3 className="text-xs font-semibold text-slate-400">Observed Indicators of Compromise</h3>
            <ul className="space-y-1.5 font-mono text-xs text-slate-300 bg-[#111827] border border-slate-800 rounded-md p-3.5">
              {incident.iocs.map((ioc) => (
                <li key={ioc} className="break-all">
                  {ioc}
                </li>
              ))}
            </ul>
          </section>

          {aiError && (
            <div className="p-4 rounded-md bg-red-500/10 border border-red-500/30 text-xs text-red-300">
              AI Forensic Triage Error: {aiError}
            </div>
          )}

          {aiAnalysis && (
            <section className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
              <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-3">
                <h3 className="text-sm font-semibold text-sky-400">AI Forensic Triage Report</h3>
                <span className="font-mono text-xs text-slate-300 tabular-nums">
                  Confidence {aiAnalysis.confidenceScore}% · {aiAnalysis.severityAssessment}
                </span>
              </div>

              <div className="space-y-3 text-xs leading-relaxed">
                <div>
                  <p className="text-slate-400 font-medium">Classification & MITRE Context</p>
                  <p className="text-slate-100 mt-0.5">
                    {aiAnalysis.threatClassification} — {aiAnalysis.mitreMapping}
                  </p>
                </div>
                <div>
                  <p className="text-slate-400 font-medium">Customer Data Exposure Assessment</p>
                  <p className="text-amber-300 mt-0.5">{aiAnalysis.customerDataExposureRisk}</p>
                </div>
                <div>
                  <p className="text-slate-400 font-medium">Attack Vector Breakdown</p>
                  <p className="text-slate-200 mt-0.5">{aiAnalysis.attackVectorBreakdown}</p>
                </div>
                <div>
                  <p className="text-slate-400 font-medium">Recommended Containment Steps</p>
                  <ul className="list-disc list-inside text-slate-200 mt-1 space-y-1">
                    {aiAnalysis.recommendedAutomatedActions.map((act) => (
                      <li key={act}>{act}</li>
                    ))}
                  </ul>
                </div>
                <div>
                  <p className="text-slate-400 font-medium">SIEM Correlation Query (Splunk / Sentinel)</p>
                  <pre className="mt-1 p-3 rounded bg-[#0B111B] border border-slate-800 text-sky-300 font-mono text-[11px] overflow-x-auto">
                    {aiAnalysis.siemCorrelationQuery}
                  </pre>
                </div>
              </div>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
