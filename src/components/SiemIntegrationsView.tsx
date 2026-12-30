import { useState } from 'react';
import { CheckCircle2, Loader2, Send, Webhook } from 'lucide-react';
import type { SeverityLevel, SiemConnector, SiemFormat, ThreatIncident } from '../types/security';

interface SiemIntegrationsViewProps {
  connectors: SiemConnector[];
  latestIncident: ThreatIncident;
  onUpdateConnector: (id: string, patch: Partial<SiemConnector>) => void;
}

export function SiemIntegrationsView({
  connectors,
  latestIncident,
  onUpdateConnector,
}: SiemIntegrationsViewProps) {
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<{
    vendor: string;
    format: SiemFormat;
    latencyMs: number;
    payload: string;
  } | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  async function handleSendTestEvent(connector: SiemConnector) {
    setTestingId(connector.id);
    setTestError(null);
    try {
      const response = await fetch('/api/siem/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          connectorId: connector.id,
          vendor: connector.vendor,
          format: connector.format,
          endpointUrl: connector.endpointUrl,
          incident: latestIncident,
        }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error ?? 'Failed to verify SIEM delivery.');
      }
      setTestResult({
        vendor: connector.vendor,
        format: connector.format,
        latencyMs: data.deliveryLatencyMs,
        payload: data.formattedPayload,
      });
      onUpdateConnector(connector.id, {
        lastAckIso: data.acknowledgedAtIso,
        lastTestPayload: data.formattedPayload,
      });
    } catch (err) {
      setTestError(err instanceof Error ? err.message : 'SIEM test request failed.');
    } finally {
      setTestingId(null);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-white">Enterprise SIEM & Log Pipeline Integrations</h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Stream normalized OCSF, CEF, and LEEF security telemetry into existing Australian SOC SIEM infrastructure
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {connectors.map((conn) => (
          <article key={conn.id} className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                  <Webhook className="h-4 w-4 text-sky-400 shrink-0" aria-hidden="true" />
                  <span>{conn.vendor}</span>
                </h3>
                <p className="text-xs font-mono text-slate-400 mt-1 tabular-nums">
                  {conn.status === 'Connected' ? `${conn.eventsPerSecond.toLocaleString()} EPS live` : 'Ingestion paused'} · {conn.format}
                </p>
              </div>

              <button
                type="button"
                role="switch"
                aria-checked={conn.status === 'Connected'}
                aria-label={`Toggle ${conn.vendor} stream`}
                onClick={() =>
                  onUpdateConnector(conn.id, {
                    status: conn.status === 'Connected' ? 'Paused' : 'Connected',
                    eventsPerSecond: conn.status === 'Connected' ? 0 : 750,
                  })
                }
                className={`px-3 py-1.5 rounded text-xs font-medium whitespace-nowrap ${
                  conn.status === 'Connected'
                    ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                    : 'bg-slate-800 text-slate-400 border border-slate-700'
                }`}
              >
                {conn.status === 'Connected' ? 'Connected' : 'Paused'}
              </button>
            </div>

            <div>
              <label htmlFor={`url-${conn.id}`} className="block text-xs font-medium text-slate-400 mb-1">
                Collector / Webhook Endpoint
              </label>
              <input
                id={`url-${conn.id}`}
                type="url"
                value={conn.endpointUrl}
                onChange={(e) => onUpdateConnector(conn.id, { endpointUrl: e.target.value })}
                className="w-full bg-[#0B111B] border border-slate-800 rounded-md px-3 py-2 text-xs font-mono text-slate-200 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor={`format-${conn.id}`} className="block text-xs font-medium text-slate-400 mb-1">
                  Event Schema
                </label>
                <select
                  id={`format-${conn.id}`}
                  value={conn.format}
                  onChange={(e) => onUpdateConnector(conn.id, { format: e.target.value as SiemFormat })}
                  className="w-full bg-[#0B111B] border border-slate-800 rounded-md px-3 py-2 text-xs text-slate-200"
                >
                  <option value="OCSF">OCSF v1.1 JSON</option>
                  <option value="CEF">ArcSight CEF</option>
                  <option value="LEEF">QRadar LEEF 2.0</option>
                </select>
              </div>

              <div>
                <label htmlFor={`sev-${conn.id}`} className="block text-xs font-medium text-slate-400 mb-1">
                  Minimum Severity
                </label>
                <select
                  id={`sev-${conn.id}`}
                  value={conn.minSeverity}
                  onChange={(e) =>
                    onUpdateConnector(conn.id, { minSeverity: e.target.value as SeverityLevel })
                  }
                  className="w-full bg-[#0B111B] border border-slate-800 rounded-md px-3 py-2 text-xs text-slate-200"
                >
                  <option value="Critical">Critical Only</option>
                  <option value="High">High & Critical</option>
                  <option value="Medium">Medium & Above</option>
                  <option value="Low">All Telemetry</option>
                </select>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800">
              <div className="flex items-center gap-4 text-xs text-slate-300">
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={conn.forwardDlpEvents}
                    onChange={(e) => onUpdateConnector(conn.id, { forwardDlpEvents: e.target.checked })}
                    className="rounded border-slate-700 bg-[#0B111B] text-sky-500"
                  />
                  <span>DLP Blocks</span>
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={conn.forwardAiAnomalies}
                    onChange={(e) => onUpdateConnector(conn.id, { forwardAiAnomalies: e.target.checked })}
                    className="rounded border-slate-700 bg-[#0B111B] text-sky-500"
                  />
                  <span>AI Anomalies</span>
                </label>
              </div>

              <button
                type="button"
                onClick={() => handleSendTestEvent(conn)}
                disabled={testingId === conn.id}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-semibold bg-sky-500 hover:bg-sky-400 disabled:opacity-60 text-slate-950 transition-colors"
              >
                {testingId === conn.id ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Send className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                <span>Send Test Event</span>
              </button>
            </div>
          </article>
        ))}
      </div>

      {testError && (
        <div className="p-4 rounded-md bg-red-500/10 border border-red-500/30 text-xs text-red-300">
          {testError}
        </div>
      )}

      {testResult && (
        <section className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-3">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-emerald-400">
              <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
              <span>
                Delivered {testResult.format} Test Event to {testResult.vendor}
              </span>
            </div>
            <span className="text-xs font-mono text-slate-400 tabular-nums">
              ACK in {testResult.latencyMs} ms
            </span>
          </div>
          <pre className="p-4 rounded bg-[#0B111B] border border-slate-800 text-xs font-mono text-sky-300 whitespace-pre-wrap break-all overflow-x-auto">
            {testResult.payload}
          </pre>
        </section>
      )}
    </div>
  );
}
