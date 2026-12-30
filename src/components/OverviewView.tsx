import { ArrowRight, ShieldCheck } from 'lucide-react';
import type {
  EndpointNode,
  HourlyTelemetryPoint,
  PiiInterceptionEvent,
  SiemConnector,
  Subsidiary,
  ThreatIncident,
} from '../types/security';
import { IncidentStatusLabel, SeverityLabel } from './SeverityLabel';
import { TelemetryChart } from './TelemetryChart';
import type { NavSection } from './AppShell';

interface OverviewViewProps {
  incidents: ThreatIncident[];
  endpoints: EndpointNode[];
  piiEvents: PiiInterceptionEvent[];
  siemConnectors: SiemConnector[];
  subsidiaries: Subsidiary[];
  telemetryHistory: HourlyTelemetryPoint[];
  onInspectIncident: (incident: ThreatIncident) => void;
  onContainIncident: (incidentId: string) => void;
  onNavigate: (section: NavSection) => void;
}

export function OverviewView({
  incidents,
  endpoints,
  piiEvents,
  siemConnectors,
  subsidiaries,
  telemetryHistory,
  onInspectIncident,
  onContainIncident,
  onNavigate,
}: OverviewViewProps) {
  const activeIncidents = incidents.filter((i) => i.status === 'Active' || i.status === 'Investigating');
  const isolatedCount = endpoints.filter((e) => e.status === 'Isolated').length;
  const totalMonitoredFleet = subsidiaries.reduce((acc, s) => acc + s.endpointCount, 0);
  const totalPiiProtected = piiEvents
    .filter((p) => p.outcome !== 'Allowed (Audit)')
    .reduce((acc, p) => acc + p.recordsIntercepted, 0);
  const totalSiemEps = siemConnectors
    .filter((c) => c.status === 'Connected')
    .reduce((acc, c) => acc + c.eventsPerSecond, 0);

  return (
    <div className="space-y-6">
      {/* KPI Strip: Flat 4-column summary with hairline dividers */}
      <section aria-label="Enterprise Security Posture Summary" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
          <p className="text-xs font-medium text-slate-400">Protected Australian Endpoints</p>
          <p className="mt-2 text-2xl font-display font-bold text-white tabular-nums">
            {totalMonitoredFleet.toLocaleString()}
          </p>
          <p className="mt-1.5 text-xs text-slate-400 tabular-nums">
            {endpoints.length} critical nodes tracked · {isolatedCount} isolated
          </p>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
          <p className="text-xs font-medium text-slate-400">Active & Investigating Threats</p>
          <p
            className={`mt-2 text-2xl font-display font-bold tabular-nums ${
              activeIncidents.length > 0 ? 'text-amber-400' : 'text-emerald-400'
            }`}
          >
            {activeIncidents.length}
          </p>
          <p className="mt-1.5 text-xs text-slate-400 tabular-nums">
            {incidents.filter((i) => i.status === 'Contained').length} contained · 1.4s mean SOAR time
          </p>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
          <p className="text-xs font-medium text-slate-400">Customer PII Records Shielded</p>
          <p className="mt-2 text-2xl font-display font-bold text-emerald-400 tabular-nums">
            {totalPiiProtected.toLocaleString()}
          </p>
          <p className="mt-1.5 text-xs text-slate-400 tabular-nums">
            TFN, Medicare & BSB blocked inline
          </p>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-5">
          <p className="text-xs font-medium text-slate-400">SIEM Streaming Throughput</p>
          <p className="mt-2 text-2xl font-display font-bold text-sky-400 tabular-nums">
            {totalSiemEps.toLocaleString()} EPS
          </p>
          <p className="mt-1.5 text-xs text-slate-400 tabular-nums">
            {siemConnectors.filter((c) => c.status === 'Connected').length} of {siemConnectors.length} connectors live
          </p>
        </div>
      </section>

      {/* Main 2-Column Command Workspace */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6 items-start">
        <div className="xl:col-span-2 space-y-6">
          <TelemetryChart data={telemetryHistory} />

          {/* Subsidiary Posture Table */}
          <section className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between gap-4">
              <div>
                <h2 className="text-base font-semibold text-slate-100">
                  Australian Enterprise Fleet Coverage
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Sovereign telemetry across Sydney, Melbourne, Perth, and Brisbane operating groups
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('compliance')}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-400 hover:text-sky-300 whitespace-nowrap shrink-0"
              >
                <span>Regulatory Posture</span>
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-slate-800 text-xs font-medium text-slate-400">
                    <th className="py-3 px-4">Australian Entity</th>
                    <th className="py-3 px-3">HQ / Region</th>
                    <th className="py-3 px-3 text-right">Endpoints</th>
                    <th className="py-3 px-3 text-right">Active</th>
                    <th className="py-3 px-4">Compliance Mandate</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {subsidiaries.map((sub) => {
                    const subActive = incidents.filter(
                      (i) =>
                        i.subsidiaryId === sub.id &&
                        (i.status === 'Active' || i.status === 'Investigating')
                    ).length;
                    return (
                      <tr key={sub.id} className="hover:bg-slate-800/35 transition-colors">
                        <td className="py-3 px-4">
                          <div className="font-medium text-slate-100 whitespace-nowrap">{sub.name}</div>
                          <div className="text-xs text-slate-400">{sub.sector}</div>
                        </td>
                        <td className="py-3 px-3 text-xs text-slate-300 whitespace-nowrap">
                          {sub.headquarters}
                        </td>
                        <td className="py-3 px-3 text-right font-mono text-xs text-slate-200 tabular-nums">
                          {sub.endpointCount.toLocaleString()}
                        </td>
                        <td className="py-3 px-3 text-right font-mono text-xs tabular-nums">
                          <span className={subActive > 0 ? 'text-amber-400 font-semibold' : 'text-emerald-400'}>
                            {subActive}
                          </span>
                        </td>
                        <td className="py-3 px-4 text-xs text-slate-300">
                          {sub.complianceTarget}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </div>

        {/* Right Column: Live Threat Intelligence & Containment Queue */}
        <section
          aria-label="Live Threat Intelligence Stream"
          className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden"
        >
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Live Threat Stream</h2>
              <p className="text-xs text-slate-400 mt-0.5">ACSC & AI behavioral detections</p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('threats')}
              className="text-xs font-medium text-sky-400 hover:text-sky-300 whitespace-nowrap shrink-0"
            >
              View All
            </button>
          </div>

          <div className="divide-y divide-slate-800">
            {incidents.slice(0, 5).map((inc) => (
              <div key={inc.id} className="p-4 hover:bg-slate-800/30 transition-colors">
                <div className="flex items-center justify-between gap-2 text-xs mb-1.5">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <SeverityLabel severity={inc.severity} />
                    <span className="text-slate-500 font-mono tabular-nums">{inc.id}</span>
                  </div>
                  <IncidentStatusLabel status={inc.status} />
                </div>

                <button
                  type="button"
                  onClick={() => onInspectIncident(inc)}
                  className="text-left w-full group focus-visible:outline-2 focus-visible:outline-sky-400 rounded"
                >
                  <h3 className="text-sm font-medium text-slate-100 group-hover:text-sky-300 transition-colors leading-snug">
                    {inc.title}
                  </h3>
                </button>

                <p className="mt-1.5 text-xs text-slate-400 tabular-nums">
                  {inc.endpointHostname} · {inc.mitreTechniqueId} ·{' '}
                  {inc.customerRecordsAtRisk > 0
                    ? `${inc.customerRecordsAtRisk.toLocaleString()} PII records`
                    : 'OT / Infra telemetry'}
                </p>

                <div className="mt-3 flex items-center justify-between gap-2">
                  <button
                    type="button"
                    onClick={() => onInspectIncident(inc)}
                    className="text-xs font-medium text-slate-300 hover:text-white underline underline-offset-4"
                  >
                    Inspect Forensics
                  </button>
                  {(inc.status === 'Active' || inc.status === 'Investigating') ? (
                    <button
                      type="button"
                      onClick={() => onContainIncident(inc.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium bg-red-500/15 hover:bg-red-500/25 text-red-300 border border-red-500/30 transition-colors whitespace-nowrap"
                    >
                      <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>Contain & Isolate</span>
                    </button>
                  ) : (
                    <span className="text-xs text-slate-500">Automated response verified</span>
                  )}
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
