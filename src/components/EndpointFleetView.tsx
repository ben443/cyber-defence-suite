import { useMemo, useState } from 'react';
import { Bot, Loader2, Lock, Search, Unlock } from 'lucide-react';
import type { AustralianRegion, EndpointNode, EndpointStatus, Subsidiary } from '../types/security';
import { EndpointStatusLabel } from './SeverityLabel';

interface EndpointFleetViewProps {
  endpoints: EndpointNode[];
  subsidiaries: Subsidiary[];
  onToggleIsolate: (endpointId: string) => void;
}

interface LogAnomalyResult {
  anomalyScore: number;
  verdict: string;
  piiExfiltrationRisk: string;
  mitreTechnique: string;
  reasoning: string;
  containmentAction: string;
}

const SAMPLE_LOGS = [
  {
    label: 'Suspicious PowerShell LSASS Dump',
    text: '2026-12-13T18:02:11Z host=SYD-CRM-VAULT-01 proc=powershell.exe parent=winword.exe cmd="powershell -nop -w hidden -enc SQBFAFgA" child="rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 644 C:\\ProgramData\\lsass.dmp full" egress_mb=418 dst=185.220.101.47',
  },
  {
    label: 'Bulk Medicare GraphQL Scrape',
    text: '2026-12-13T18:08:40Z host=MEL-HL7-GW-04 method=POST path=/graphql op=ExportClaimBatch rate=420req/sec src_asn=AS212238 response_fields="medicareNumber,dob,clinicalNotes" records_queried=31800',
  },
  {
    label: 'Nominal Baseline Heartbeat',
    text: '2026-12-13T18:10:15Z host=BNE-BGP-CORE-07 proc=systemd-journald cpu=11% egress_mb=1.2 signed=true auth_context=normal_business_hours',
  },
];

export function EndpointFleetView({ endpoints, subsidiaries, onToggleIsolate }: EndpointFleetViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [regionFilter, setRegionFilter] = useState<'All' | AustralianRegion>('All');
  const [statusFilter, setStatusFilter] = useState<'All' | EndpointStatus>('All');

  const [selectedHost, setSelectedHost] = useState(endpoints[0]?.hostname ?? 'SYD-CRM-VAULT-01');
  const [rawLog, setRawLog] = useState(SAMPLE_LOGS[0].text);
  const [scanLoading, setScanLoading] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<LogAnomalyResult | null>(null);

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return endpoints.filter((ep) => {
      if (regionFilter !== 'All' && ep.region !== regionFilter) return false;
      if (statusFilter !== 'All' && ep.status !== statusFilter) return false;
      if (!q) return true;
      return (
        ep.hostname.toLowerCase().includes(q) ||
        ep.ipAddress.toLowerCase().includes(q) ||
        ep.department.toLowerCase().includes(q) ||
        ep.os.toLowerCase().includes(q)
      );
    });
  }, [endpoints, searchQuery, regionFilter, statusFilter]);

  const getSubName = (id: EndpointNode['subsidiaryId']) =>
    subsidiaries.find((s) => s.id === id)?.name ?? id;

  async function handleRunAiLogScan(e: React.FormEvent) {
    e.preventDefault();
    setScanLoading(true);
    setScanError(null);
    try {
      const response = await fetch('/api/ai/analyze-log', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hostname: selectedHost, rawLog }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error ?? 'AI behavioral anomaly scan failed.');
      }
      setScanResult(data.result as LogAnomalyResult);
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Unable to reach AI anomaly scanner.');
    } finally {
      setScanLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-white">AI-Secured Endpoint Fleet</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Continuous behavioral baseline scoring and instant kernel-level network isolation
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative">
            <label htmlFor="endpoint-search" className="sr-only">
              Search endpoints by hostname, IP, or OS
            </label>
            <Search
              className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              id="endpoint-search"
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search host, IP, OS..."
              className="bg-[#111827] border border-slate-800 rounded-md pl-9 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 w-56 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
            />
          </div>

          <label htmlFor="region-select" className="sr-only">
            Filter by Australian region
          </label>
          <select
            id="region-select"
            value={regionFilter}
            onChange={(e) => setRegionFilter(e.target.value as 'All' | AustralianRegion)}
            className="bg-[#111827] border border-slate-800 rounded-md px-3 py-2 text-xs text-slate-200 focus-visible:outline-2 focus-visible:outline-sky-400"
          >
            <option value="All">All Regions</option>
            <option value="SYD">SYD (Sydney)</option>
            <option value="MEL">MEL (Melbourne)</option>
            <option value="BNE">BNE (Brisbane)</option>
            <option value="PER">PER (Perth)</option>
            <option value="CBR">CBR (Canberra)</option>
            <option value="ADL">ADL (Adelaide)</option>
          </select>

          <div className="flex items-center gap-1 p-1 bg-[#111827] border border-slate-800 rounded-md" role="group" aria-label="Filter by endpoint status">
            {(['All', 'Protected', 'Monitoring', 'Isolated'] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  statusFilter === st
                    ? 'bg-slate-800 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {st}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Endpoint Table */}
      <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-xs font-medium text-slate-400">
                <th className="py-3 px-4">Endpoint & OS</th>
                <th className="py-3 px-4">Entity & Dept</th>
                <th className="py-3 px-4">Region / IP</th>
                <th className="py-3 px-4">AI Behavioral Score</th>
                <th className="py-3 px-4">Drivers</th>
                <th className="py-3 px-4">State</th>
                <th className="py-3 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filtered.map((ep) => {
                const barColor =
                  ep.anomalyScore >= 70
                    ? 'bg-red-500'
                    : ep.anomalyScore >= 35
                      ? 'bg-amber-400'
                      : 'bg-emerald-400';

                return (
                  <tr key={ep.id} className="hover:bg-slate-800/35 transition-colors">
                    <td className="py-3.5 px-4">
                      <div className="font-mono text-xs font-semibold text-slate-100">{ep.hostname}</div>
                      <div className="text-xs text-slate-400 mt-0.5">{ep.os}</div>
                    </td>
                    <td className="py-3.5 px-4">
                      <div className="text-xs text-slate-200">{getSubName(ep.subsidiaryId)}</div>
                      <div className="text-xs text-slate-400">{ep.department}</div>
                    </td>
                    <td className="py-3.5 px-4 font-mono text-xs text-slate-300 tabular-nums">
                      <div>{ep.region}</div>
                      <div className="text-slate-500">{ep.ipAddress}</div>
                    </td>
                    <td className="py-3.5 px-4 min-w-[140px]">
                      <div className="flex items-center gap-2 font-mono text-xs tabular-nums">
                        <span className="text-slate-100 font-semibold w-7">{ep.anomalyScore}</span>
                        <div className="flex-1 h-1.5 bg-slate-800 rounded-full overflow-hidden">
                          <div
                            className={`h-full ${barColor}`}
                            style={{ width: `${ep.anomalyScore}%` }}
                          />
                        </div>
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{ep.riskLevel} Risk</div>
                    </td>
                    <td className="py-3.5 px-4 text-xs text-slate-400 max-w-[240px]">
                      {ep.anomalyDrivers[0]}
                    </td>
                    <td className="py-3.5 px-4">
                      <EndpointStatusLabel status={ep.status} />
                    </td>
                    <td className="py-3.5 px-4 text-right">
                      <button
                        type="button"
                        onClick={() => onToggleIsolate(ep.id)}
                        className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium transition-colors whitespace-nowrap ${
                          ep.status === 'Isolated'
                            ? 'bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30'
                            : 'bg-red-500/15 hover:bg-red-500/25 text-red-300 border border-red-500/30'
                        }`}
                      >
                        {ep.status === 'Isolated' ? (
                          <>
                            <Unlock className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Release Host</span>
                          </>
                        ) : (
                          <>
                            <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Isolate Host</span>
                          </>
                        )}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Gemini AI Endpoint Behavioral Log Analyzer */}
      <section className="bg-[#111827] border border-slate-800 rounded-lg p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div>
            <h3 className="text-base font-semibold text-white">AI Endpoint Behavioral Log Analyzer</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Inspect suspicious process trees, PowerShell commands, or API bursts for LotL & PII theft signatures
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {SAMPLE_LOGS.map((sample) => (
              <button
                key={sample.label}
                type="button"
                onClick={() => setRawLog(sample.text)}
                className="px-2.5 py-1.5 rounded text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 transition-colors"
              >
                Load: {sample.label}
              </button>
            ))}
          </div>
        </div>

        <form onSubmit={handleRunAiLogScan} className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          <div className="lg:col-span-2 space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label htmlFor="ai-scan-host" className="block text-xs font-medium text-slate-400 mb-1">
                  Target Endpoint
                </label>
                <select
                  id="ai-scan-host"
                  value={selectedHost}
                  onChange={(e) => setSelectedHost(e.target.value)}
                  className="w-full bg-[#0B111B] border border-slate-800 rounded-md px-3 py-2 text-xs font-mono text-slate-200"
                >
                  {endpoints.map((ep) => (
                    <option key={ep.id} value={ep.hostname}>
                      {ep.hostname}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div>
              <label htmlFor="ai-scan-log" className="block text-xs font-medium text-slate-400 mb-1">
                Endpoint Telemetry / Process Event
              </label>
              <textarea
                id="ai-scan-log"
                rows={4}
                value={rawLog}
                onChange={(e) => setRawLog(e.target.value)}
                className="w-full bg-[#0B111B] border border-slate-800 rounded-md p-3 text-xs font-mono text-slate-200 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
              />
            </div>

            <button
              type="submit"
              disabled={scanLoading}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-semibold bg-sky-500 hover:bg-sky-400 disabled:opacity-60 text-slate-950 transition-colors"
            >
              {scanLoading ? (
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              ) : (
                <Bot className="h-4 w-4" aria-hidden="true" />
              )}
              <span>{scanLoading ? 'Scanning Telemetry...' : 'Run AI Anomaly Scan'}</span>
            </button>
          </div>

          <div className="bg-[#0B111B] border border-slate-800 rounded-md p-4 text-xs">
            {scanError ? (
              <p className="text-red-300">{scanError}</p>
            ) : scanResult ? (
              <div className="space-y-2.5">
                <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                  <span className="font-semibold text-sky-400">{scanResult.verdict}</span>
                  <span className="font-mono font-semibold text-white tabular-nums">
                    Score {scanResult.anomalyScore}/100
                  </span>
                </div>
                <p className="text-slate-300 leading-relaxed">{scanResult.reasoning}</p>
                <p className="text-amber-300">PII Risk: {scanResult.piiExfiltrationRisk}</p>
                <p className="font-mono text-slate-400">MITRE: {scanResult.mitreTechnique}</p>
                <p className="text-emerald-400 font-medium">Action: {scanResult.containmentAction}</p>
              </div>
            ) : (
              <div className="text-slate-400 h-full flex flex-col justify-center">
                <p className="font-medium text-slate-300">Ready for AI Behavioral Inspection</p>
                <p className="mt-1 leading-relaxed">
                  Select a telemetry sample or paste raw process logs and run the AI scan to evaluate anomaly probability and customer PII exposure.
                </p>
              </div>
            )}
          </div>
        </form>
      </section>
    </div>
  );
}
