import { useState } from 'react';
import { CheckCircle2, Play, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { DlpPolicy, PiiInterceptionEvent } from '../types/security';
import { evaluatePiiExfiltration, type PiiEvaluationResult } from '../utils/securityEngine';

interface DlpPiiViewProps {
  policies: DlpPolicy[];
  interceptionEvents: PiiInterceptionEvent[];
  onTogglePolicy: (policyId: string) => void;
  onUpdateThreshold: (policyId: string, threshold: number) => void;
  onRecordInterception: (event: PiiInterceptionEvent) => void;
}

const SAMPLE_PII_PAYLOAD =
  '{"batch":"retail_export","records":[{"name":"Callum Byrne","tfn":"847 291 044","bsb":"062-000","mobile":"+61 412 889 301"},{"name":"Tahlia Vance","medicare":"2951 84729 1","tfn":"391 842 710"}]}';

export function DlpPiiView({
  policies,
  interceptionEvents,
  onTogglePolicy,
  onUpdateThreshold,
  onRecordInterception,
}: DlpPiiViewProps) {
  const [testPayload, setTestPayload] = useState(SAMPLE_PII_PAYLOAD);
  const [declaredRecords, setDeclaredRecords] = useState(42);
  const [unapprovedEgress, setUnapprovedEgress] = useState(true);
  const [lastEvaluation, setLastEvaluation] = useState<PiiEvaluationResult | null>(null);

  const totalBlocked24h = policies.reduce((acc, p) => acc + p.blockedCount24h, 0);
  const totalRecordsShielded = interceptionEvents
    .filter((e) => e.outcome !== 'Allowed (Audit)')
    .reduce((acc, e) => acc + e.recordsIntercepted, 0);

  function handleRunDlpTest(e: React.FormEvent) {
    e.preventDefault();
    const result = evaluatePiiExfiltration(testPayload, declaredRecords, unapprovedEgress, policies);
    setLastEvaluation(result);

    if (result.blocked) {
      onRecordInterception({
        id: `pii-${Date.now().toString().slice(-4)}`,
        timestampIso: new Date().toISOString(),
        subsidiaryId: 'pacific-banking',
        sourceHost: 'SYD-DLP-PROBE-01',
        destinationTarget: unapprovedEgress ? 'unverified-external-bucket.io' : 'syd-internal-vault.au',
        protocol: 'HTTPS Egress Inspection',
        piiClassification:
          result.detectedTypes.length > 0 ? result.detectedTypes.join(' · ') : 'Bulk Customer PII',
        recordsIntercepted: result.estimatedRecords,
        matchedPolicyId: result.matchedRuleIds[0] ?? 'dlp-bulk-crm',
        outcome: 'Blocked',
        inspectionLatencyMs: 2.4,
      });
    }
  }

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
          <p className="text-xs font-medium text-slate-400">Customer PII Records Protected</p>
          <p className="mt-2 text-2xl font-display font-bold text-emerald-400 tabular-nums">
            {totalRecordsShielded.toLocaleString()}
          </p>
          <p className="mt-1 text-xs text-slate-400">TFN, Medicare, BSB & CRM bulk exports halted</p>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
          <p className="text-xs font-medium text-slate-400">Active Egress Guardrails</p>
          <p className="mt-2 text-2xl font-display font-bold text-white tabular-nums">
            {policies.filter((p) => p.enabled).length} / {policies.length}
          </p>
          <p className="mt-1 text-xs text-slate-400">Inline inspection latency 2.8 ms avg</p>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
          <p className="text-xs font-medium text-slate-400">Exfiltration Attempts Stopped (24h)</p>
          <p className="mt-2 text-2xl font-display font-bold text-sky-400 tabular-nums">
            {totalBlocked24h}
          </p>
          <p className="mt-1 text-xs text-slate-400">Aligned to Privacy Act 1988 & NDB Scheme</p>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-5 gap-6 items-start">
        {/* DLP Policy Matrix */}
        <section className="xl:col-span-3 bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800">
            <h2 className="text-base font-semibold text-white">Australian Customer PII Guardrails</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Toggle real-time inline inspection rules and record thresholds across corporate egress points
            </p>
          </div>
          <div className="divide-y divide-slate-800">
            {policies.map((policy) => (
              <div key={policy.id} className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2.5">
                    <h3 className="text-sm font-medium text-slate-100">{policy.name}</h3>
                  </div>
                  <p className="text-xs text-slate-400 mt-1 leading-relaxed">{policy.description}</p>
                  <p className="text-xs text-slate-500 mt-1.5 tabular-nums">
                    {policy.regulation} · Action: {policy.action} · {policy.blockedCount24h} blocked (24h)
                  </p>
                </div>

                <div className="flex items-center gap-4 shrink-0">
                  <div>
                    <label htmlFor={`threshold-${policy.id}`} className="sr-only">
                      Record threshold for {policy.name}
                    </label>
                    <select
                      id={`threshold-${policy.id}`}
                      value={policy.thresholdRecords}
                      onChange={(e) => onUpdateThreshold(policy.id, Number(e.target.value))}
                      className="bg-[#0E1523] border border-slate-700 rounded px-2.5 py-1.5 text-xs font-mono text-slate-200 tabular-nums focus-visible:outline-2 focus-visible:outline-sky-400"
                    >
                      <option value={1}>&gt;= 1 record</option>
                      <option value={3}>&gt;= 3 records</option>
                      <option value={10}>&gt;= 10 records</option>
                      <option value={25}>&gt;= 25 records</option>
                    </select>
                  </div>

                  <button
                    type="button"
                    role="switch"
                    aria-checked={policy.enabled}
                    aria-label={`Toggle ${policy.name}`}
                    onClick={() => onTogglePolicy(policy.id)}
                    className={`px-3 py-1.5 rounded text-xs font-medium transition-colors whitespace-nowrap ${
                      policy.enabled
                        ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 hover:bg-emerald-500/25'
                        : 'bg-slate-800 text-slate-400 border border-slate-700 hover:text-slate-200'
                    }`}
                  >
                    {policy.enabled ? 'Enforcing' : 'Paused'}
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Live Egress DLP Payload Tester */}
        <section className="xl:col-span-2 bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
          <div>
            <h2 className="text-base font-semibold text-white">Inline PII Egress Inspector</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Test outbound payloads against active Australian TFN, Medicare, and BSB detection rules
            </p>
          </div>

          <form onSubmit={handleRunDlpTest} className="space-y-4">
            <div>
              <label htmlFor="dlp-payload-input" className="block text-xs font-medium text-slate-300 mb-1.5">
                Outbound Payload Sample
              </label>
              <textarea
                id="dlp-payload-input"
                rows={4}
                value={testPayload}
                onChange={(e) => setTestPayload(e.target.value)}
                className="w-full bg-[#0B111B] border border-slate-800 rounded-md p-3 text-xs font-mono text-slate-200 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="dlp-record-count" className="block text-xs font-medium text-slate-300 mb-1">
                  Declared Batch Size
                </label>
                <input
                  id="dlp-record-count"
                  type="number"
                  min={1}
                  max={500000}
                  value={declaredRecords}
                  onChange={(e) => setDeclaredRecords(Number(e.target.value) || 1)}
                  className="w-full bg-[#0B111B] border border-slate-800 rounded-md px-3 py-2 text-xs font-mono text-slate-200 tabular-nums focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
                />
              </div>

              <div className="flex items-end pb-1">
                <label className="inline-flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={unapprovedEgress}
                    onChange={(e) => setUnapprovedEgress(e.target.checked)}
                    className="rounded border-slate-700 bg-[#0B111B] text-sky-500 focus:ring-sky-400"
                  />
                  <span>Offshore / Unapproved Target</span>
                </label>
              </div>
            </div>

            <button
              type="submit"
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-md text-xs font-semibold bg-sky-500 hover:bg-sky-400 text-slate-950 transition-colors"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Run Inline DLP Inspection</span>
            </button>
          </form>

          {lastEvaluation && (
            <div
              className={`p-4 rounded-md border text-xs space-y-1.5 ${
                lastEvaluation.blocked
                  ? 'bg-red-500/10 border-red-500/30 text-red-200'
                  : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
              }`}
            >
              <div className="flex items-center gap-2 font-semibold">
                {lastEvaluation.blocked ? (
                  <ShieldAlert className="h-4 w-4 text-red-400 shrink-0" aria-hidden="true" />
                ) : (
                  <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" aria-hidden="true" />
                )}
                <span>
                  {lastEvaluation.blocked
                    ? 'Exfiltration Blocked & Logged'
                    : 'Payload Permitted Under Policy'}
                </span>
              </div>
              <p className="leading-relaxed opacity-90">{lastEvaluation.reason}</p>
            </div>
          )}
        </section>
      </div>

      {/* Interception Log */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800">
          <h2 className="text-base font-semibold text-white">Customer PII Exfiltration Interception Log</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-xs font-medium text-slate-400">
                <th className="py-3 px-5">Source Host</th>
                <th className="py-3 px-4">Destination</th>
                <th className="py-3 px-4">PII Classification</th>
                <th className="py-3 px-4 text-right">Records</th>
                <th className="py-3 px-4 text-right">Latency</th>
                <th className="py-3 px-5">Outcome</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {interceptionEvents.map((ev) => (
                <tr key={ev.id} className="hover:bg-slate-800/35 transition-colors">
                  <td className="py-3 px-5 font-mono text-xs text-slate-100">{ev.sourceHost}</td>
                  <td className="py-3 px-4 text-xs text-slate-300">
                    <div>{ev.destinationTarget}</div>
                    <div className="text-slate-500 font-mono">{ev.protocol}</div>
                  </td>
                  <td className="py-3 px-4 text-xs text-slate-200">{ev.piiClassification}</td>
                  <td className="py-3 px-4 text-right font-mono text-xs tabular-nums text-amber-400 font-semibold">
                    {ev.recordsIntercepted.toLocaleString()}
                  </td>
                  <td className="py-3 px-4 text-right font-mono text-xs tabular-nums text-slate-400">
                    {ev.inspectionLatencyMs} ms
                  </td>
                  <td className="py-3 px-5">
                    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400">
                      <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{ev.outcome}</span>
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
