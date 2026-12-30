import { useMemo, useState } from 'react';
import { Search, ShieldCheck } from 'lucide-react';
import type { IncidentStatus, SeverityLevel, Subsidiary, ThreatIncident } from '../types/security';
import { IncidentStatusLabel, SeverityLabel } from './SeverityLabel';

interface ThreatIntelViewProps {
  incidents: ThreatIncident[];
  subsidiaries: Subsidiary[];
  onInspectIncident: (incident: ThreatIncident) => void;
  onContainIncident: (incidentId: string) => void;
}

export function ThreatIntelView({
  incidents,
  subsidiaries,
  onInspectIncident,
  onContainIncident,
}: ThreatIntelViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'All' | SeverityLevel>('All');
  const [statusFilter, setStatusFilter] = useState<'All' | IncidentStatus>('All');

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return incidents.filter((inc) => {
      if (severityFilter !== 'All' && inc.severity !== severityFilter) return false;
      if (statusFilter !== 'All' && inc.status !== statusFilter) return false;
      if (!q) return true;
      return (
        inc.title.toLowerCase().includes(q) ||
        inc.id.toLowerCase().includes(q) ||
        inc.endpointHostname.toLowerCase().includes(q) ||
        inc.mitreTechniqueId.toLowerCase().includes(q) ||
        inc.acscAdvisoryRef.toLowerCase().includes(q)
      );
    });
  }, [incidents, searchQuery, severityFilter, statusFilter]);

  const getSubName = (id: ThreatIncident['subsidiaryId']) =>
    subsidiaries.find((s) => s.id === id)?.name ?? id;

  return (
    <div className="space-y-5">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-white">Real-Time Threat Intelligence & ACSC Feed</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            AI-correlated complex intrusions, credential replay, and zero-day scraping across Australian entities
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative">
            <label htmlFor="threat-search" className="sr-only">
              Search incidents, MITRE ID, or host
            </label>
            <Search
              className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              id="threat-search"
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search host, MITRE ID, ACSC..."
              className="bg-[#111827] border border-slate-800 rounded-md pl-9 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 w-64 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
            />
          </div>

          <div className="flex items-center gap-1 p-1 bg-[#111827] border border-slate-800 rounded-md" role="group" aria-label="Filter by severity">
            {(['All', 'Critical', 'High', 'Medium'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  severityFilter === sev
                    ? 'bg-slate-800 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-1 p-1 bg-[#111827] border border-slate-800 rounded-md" role="group" aria-label="Filter by status">
            {(['All', 'Active', 'Investigating', 'Contained'] as const).map((st) => (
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

      {filtered.length === 0 ? (
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-10 text-center">
          <p className="text-sm font-medium text-slate-200">No threat detections match your active filters.</p>
          <p className="text-xs text-slate-400 mt-1">
            Adjust severity or search terms to inspect historical and live incidents.
          </p>
          <button
            type="button"
            onClick={() => {
              setSearchQuery('');
              setSeverityFilter('All');
              setStatusFilter('All');
            }}
            className="mt-4 px-4 py-2 rounded-md text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-100"
          >
            Reset Filters
          </button>
        </div>
      ) : (
        <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-800 text-xs font-medium text-slate-400">
                  <th className="py-3 px-4">Incident</th>
                  <th className="py-3 px-4">Severity</th>
                  <th className="py-3 px-4">Entity & Host</th>
                  <th className="py-3 px-4">MITRE / ACSC</th>
                  <th className="py-3 px-4 text-right">PII At Risk</th>
                  <th className="py-3 px-4 text-right">AI Conf.</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {filtered.map((inc) => (
                  <tr key={inc.id} className="hover:bg-slate-800/35 transition-colors">
                    <td className="py-3.5 px-4 max-w-xs">
                      <button
                        type="button"
                        onClick={() => onInspectIncident(inc)}
                        className="text-left font-medium text-slate-100 hover:text-sky-300 transition-colors"
                      >
                        {inc.title}
                      </button>
                      <div className="text-xs text-slate-400 font-mono mt-0.5">
                        {inc.id} · {inc.category}
                      </div>
                    </td>
                    <td className="py-3.5 px-4">
                      <SeverityLabel severity={inc.severity} />
                    </td>
                    <td className="py-3.5 px-4">
                      <div className="text-xs font-medium text-slate-200">{getSubName(inc.subsidiaryId)}</div>
                      <div className="text-xs font-mono text-slate-400">{inc.endpointHostname}</div>
                    </td>
                    <td className="py-3.5 px-4 text-xs">
                      <div className="font-mono text-slate-200">{inc.mitreTechniqueId}</div>
                      <div className="text-slate-400">{inc.acscAdvisoryRef}</div>
                    </td>
                    <td className="py-3.5 px-4 text-right font-mono text-xs tabular-nums text-slate-200">
                      {inc.customerRecordsAtRisk.toLocaleString()}
                    </td>
                    <td className="py-3.5 px-4 text-right font-mono text-xs tabular-nums text-sky-400">
                      {inc.aiConfidence}%
                    </td>
                    <td className="py-3.5 px-4">
                      <IncidentStatusLabel status={inc.status} />
                    </td>
                    <td className="py-3.5 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onInspectIncident(inc)}
                          className="px-2.5 py-1.5 rounded text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 transition-colors"
                        >
                          Forensics
                        </button>
                        {(inc.status === 'Active' || inc.status === 'Investigating') && (
                          <button
                            type="button"
                            onClick={() => onContainIncident(inc.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded text-xs font-medium text-red-300 bg-red-500/15 hover:bg-red-500/25 border border-red-500/30 transition-colors"
                          >
                            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Contain</span>
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
