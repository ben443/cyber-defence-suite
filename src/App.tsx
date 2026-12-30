import { useEffect, useMemo, useRef, useState } from 'react';
import { CheckCircle2, ShieldAlert, X } from 'lucide-react';
import { AppShell, type NavSection } from './components/AppShell';
import { ComplianceView } from './components/ComplianceView';
import { DlpPiiView } from './components/DlpPiiView';
import { EndpointFleetView } from './components/EndpointFleetView';
import { IncidentDrawer } from './components/IncidentDrawer';
import { LiveDefencePanel } from './components/LiveDefencePanel';
import { OverviewView } from './components/OverviewView';
import { PlaybooksView } from './components/PlaybooksView';
import { SiemIntegrationsView } from './components/SiemIntegrationsView';
import { TailorBusinessModal } from './components/TailorBusinessModal';
import { ThreatIntelView } from './components/ThreatIntelView';
import {
  AUSTRALIAN_SUBSIDIARIES,
  HOURLY_TELEMETRY,
  INITIAL_DLP_POLICIES,
  INITIAL_ENDPOINTS,
  INITIAL_INCIDENTS,
  INITIAL_PII_EVENTS,
  INITIAL_PLAYBOOK_LOGS,
  INITIAL_PLAYBOOKS,
  INITIAL_SIEM_CONNECTORS,
} from './data/australianEnterpriseSeed';
import type {
  DlpPolicy,
  EndpointNode,
  HourlyTelemetryPoint,
  LiveDefenceStep,
  PiiInterceptionEvent,
  PlaybookExecutionLog,
  PlaybookRule,
  SiemConnector,
  Subsidiary,
  SubsidiaryId,
  ThreatIncident,
} from './types/security';
import {
  buildLiveDefenceStages,
  calculateAnomalyScore,
  calculateCompliancePosture,
  createSimulatedAttack,
  createTailoredBusinessPackage,
  formatSiemEvent,
  type TailoredBusinessInput,
} from './utils/securityEngine';

function downloadTextFile(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

export default function App() {
  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [subsidiaries, setSubsidiaries] = useState<Subsidiary[]>(AUSTRALIAN_SUBSIDIARIES);
  const [selectedSubsidiary, setSelectedSubsidiary] = useState<SubsidiaryId>('ben-business');

  const [endpoints, setEndpoints] = useState<EndpointNode[]>(INITIAL_ENDPOINTS);
  const [incidents, setIncidents] = useState<ThreatIncident[]>(INITIAL_INCIDENTS);
  const [dlpPolicies, setDlpPolicies] = useState<DlpPolicy[]>(INITIAL_DLP_POLICIES);
  const [piiEvents, setPiiEvents] = useState<PiiInterceptionEvent[]>(INITIAL_PII_EVENTS);
  const [playbooks, setPlaybooks] = useState<PlaybookRule[]>(INITIAL_PLAYBOOKS);
  const [playbookLogs, setPlaybookLogs] = useState<PlaybookExecutionLog[]>(INITIAL_PLAYBOOK_LOGS);
  const [siemConnectors, setSiemConnectors] = useState<SiemConnector[]>(INITIAL_SIEM_CONNECTORS);
  const [telemetryHistory, setTelemetryHistory] = useState<HourlyTelemetryPoint[]>(HOURLY_TELEMETRY);

  const [inspectedIncidentId, setInspectedIncidentId] = useState<string | null>(null);
  const [simCounter, setSimCounter] = useState(1);
  const [tailorModalOpen, setTailorModalOpen] = useState(false);

  // Live Defence Demo state
  const [liveDemoOpen, setLiveDemoOpen] = useState(false);
  const [selectedScenarioIdx, setSelectedScenarioIdx] = useState(0);
  const [liveDemoRunning, setLiveDemoRunning] = useState(false);
  const [liveDemoCompleted, setLiveDemoCompleted] = useState(false);
  const [liveDefenceStages, setLiveDefenceStages] = useState<LiveDefenceStep[]>([]);
  const [liveDemoIncident, setLiveDemoIncident] = useState<ThreatIncident | null>(null);
  const [liveSiemPreview, setLiveSiemPreview] = useState<string | null>(null);
  const demoTimersRef = useRef<number[]>([]);

  const [bannerNotice, setBannerNotice] = useState<{
    tone: 'alert' | 'success';
    message: string;
  } | null>(null);

  useEffect(() => {
    return () => {
      demoTimersRef.current.forEach((id) => window.clearTimeout(id));
      demoTimersRef.current = [];
    };
  }, []);

  const scopedSubsidiaries = useMemo(
    () =>
      selectedSubsidiary === 'all'
        ? subsidiaries
        : subsidiaries.filter((s) => s.id === selectedSubsidiary),
    [selectedSubsidiary, subsidiaries]
  );

  const scopedEndpoints = useMemo(
    () =>
      selectedSubsidiary === 'all'
        ? endpoints
        : endpoints.filter((e) => e.subsidiaryId === selectedSubsidiary),
    [endpoints, selectedSubsidiary]
  );

  const scopedIncidents = useMemo(
    () =>
      selectedSubsidiary === 'all'
        ? incidents
        : incidents.filter((i) => i.subsidiaryId === selectedSubsidiary),
    [incidents, selectedSubsidiary]
  );

  const scopedPiiEvents = useMemo(
    () =>
      selectedSubsidiary === 'all'
        ? piiEvents
        : piiEvents.filter((p) => p.subsidiaryId === selectedSubsidiary),
    [piiEvents, selectedSubsidiary]
  );

  const inspectedIncident = useMemo(
    () => incidents.find((i) => i.id === inspectedIncidentId) ?? null,
    [incidents, inspectedIncidentId]
  );

  const complianceFrameworks = useMemo(
    () =>
      calculateCompliancePosture(
        scopedEndpoints,
        dlpPolicies,
        playbooks,
        scopedIncidents
      ),
    [scopedEndpoints, dlpPolicies, playbooks, scopedIncidents]
  );

  const activeBusinessLabel =
    selectedSubsidiary === 'all'
      ? 'All Australian Subsidiaries'
      : subsidiaries.find((s) => s.id === selectedSubsidiary)?.name ?? "Ben's Business";

  function clearDemoTimers() {
    demoTimersRef.current.forEach((id) => window.clearTimeout(id));
    demoTimersRef.current = [];
  }

  function handleContainIncident(incidentId: string) {
    const target = incidents.find((i) => i.id === incidentId);
    if (!target) return;

    setIncidents((prev) =>
      prev.map((inc) =>
        inc.id === incidentId
          ? {
              ...inc,
              status: 'Contained',
              automatedActionTaken:
                'SOAR isolated endpoint, revoked session credentials & blocked outbound PII transfer',
            }
          : inc
      )
    );

    setEndpoints((prev) =>
      prev.map((ep) =>
        ep.id === target.endpointId
          ? {
              ...ep,
              status: 'Isolated',
            }
          : ep
      )
    );

    setPlaybookLogs((prev) => [
      {
        id: `exec-${Date.now().toString().slice(-4)}`,
        playbookId: 'pb-auto-pii',
        playbookName: 'Autonomous Mass PII Exfiltration Containment',
        incidentId: target.id,
        timestampIso: new Date().toISOString(),
        stepsCompleted: [
          `Isolated ${target.endpointHostname}`,
          'Blocked outbound customer PII stream',
          'Dispatched OCSF alert to active SIEMs',
        ],
        durationMs: 1120,
        outcome: 'Success',
      },
      ...prev,
    ]);

    setBannerNotice({
      tone: 'success',
      message: `Contained ${target.id}: ${target.endpointHostname} isolated and customer PII egress halted.`,
    });
  }

  function handleResolveIncident(incidentId: string) {
    setIncidents((prev) =>
      prev.map((inc) => (inc.id === incidentId ? { ...inc, status: 'Resolved' } : inc))
    );
    setBannerNotice({
      tone: 'success',
      message: `Incident ${incidentId} verified and marked Resolved.`,
    });
  }

  function handleToggleIsolateEndpoint(endpointId: string) {
    const target = endpoints.find((e) => e.id === endpointId);
    if (!target) return;
    const nextStatus = target.status === 'Isolated' ? 'Protected' : 'Isolated';
    setEndpoints((prev) =>
      prev.map((ep) => {
        if (ep.id !== endpointId) return ep;
        if (nextStatus === 'Protected') {
          const resetTelemetry = {
            cpuBaselineDeviation: 12,
            outboundTrafficMultiplier: 1.2,
            unsignedBinaryCount: 0,
            privilegeEscalationAttempt: false,
            offHoursAuthAnomaly: false,
            suspiciousChildProcesses: 0,
          };
          const evalRes = calculateAnomalyScore(resetTelemetry);
          return {
            ...ep,
            status: 'Protected',
            telemetry: resetTelemetry,
            anomalyScore: evalRes.score,
            riskLevel: evalRes.riskLevel,
            anomalyDrivers: evalRes.drivers,
          };
        }
        return { ...ep, status: 'Isolated' };
      })
    );
    setBannerNotice({
      tone: 'success',
      message:
        nextStatus === 'Isolated'
          ? `Host ${target.hostname} network-isolated via Aegis Kernel Sensor.`
          : `Host ${target.hostname} released from quarantine and restored to Protected baseline.`,
    });
  }

  function runLiveDefenceSequence(scenarioOverride?: number) {
    clearDemoTimers();
    const scenarioIdx = scenarioOverride ?? selectedScenarioIdx;
    const sub = scopedSubsidiaries[0] ?? subsidiaries[0];
    const subEndpoints = endpoints.filter((e) => e.subsidiaryId === sub.id);
    const targetEndpoint =
      subEndpoints.find((e) => e.status !== 'Isolated') ?? subEndpoints[0] ?? endpoints[0];

    const newIncident = createSimulatedAttack(
      scenarioIdx + simCounter * 3,
      sub,
      targetEndpoint,
      false
    );
    setSimCounter((c) => c + 1);

    const stages = buildLiveDefenceStages(sub.name, newIncident, targetEndpoint.hostname).map(
      (st, idx) => ({
        ...st,
        status: idx === 0 ? ('active' as const) : ('pending' as const),
      })
    );

    setLiveDemoOpen(true);
    setLiveDemoRunning(true);
    setLiveDemoCompleted(false);
    setLiveDefenceStages(stages);
    setLiveDemoIncident(newIncident);
    setLiveSiemPreview(null);
    setActiveSection('overview');

    // Stage 1 immediately: inject active incident & spike endpoint anomaly score
    setIncidents((prev) => [newIncident, ...prev]);
    setEndpoints((prev) =>
      prev.map((ep) => {
        if (ep.id !== targetEndpoint.id) return ep;
        const elevatedTelemetry = {
          cpuBaselineDeviation: 86,
          outboundTrafficMultiplier: 8.4,
          unsignedBinaryCount: 1,
          privilegeEscalationAttempt: true,
          offHoursAuthAnomaly: true,
          suspiciousChildProcesses: 2,
        };
        const evalRes = calculateAnomalyScore(elevatedTelemetry);
        return {
          ...ep,
          status: 'Monitoring',
          telemetry: elevatedTelemetry,
          anomalyScore: evalRes.score,
          riskLevel: evalRes.riskLevel,
          anomalyDrivers: evalRes.drivers,
        };
      })
    );

    // Stage 2: AI triage completes (450ms)
    const t1 = window.setTimeout(() => {
      setLiveDefenceStages((prev) =>
        prev.map((s) =>
          s.stage === 1
            ? { ...s, status: 'completed' }
            : s.stage === 2
              ? { ...s, status: 'active' }
              : s
        )
      );
    }, 450);

    // Stage 3: Customer PII Shield blocks exfiltration (950ms)
    const t2 = window.setTimeout(() => {
      setLiveDefenceStages((prev) =>
        prev.map((s) =>
          s.stage <= 2
            ? { ...s, status: 'completed' }
            : s.stage === 3
              ? { ...s, status: 'active' }
              : s
        )
      );
      setPiiEvents((prev) => [
        {
          id: `pii-live-${Date.now().toString().slice(-4)}`,
          timestampIso: newIncident.detectedAtIso,
          subsidiaryId: sub.id,
          sourceHost: targetEndpoint.hostname,
          destinationTarget: `${newIncident.sourceIp} (Blocked Offshore Egress)`,
          protocol: 'HTTPS / Inline DLP Inspection',
          piiClassification: newIncident.piiTypesTargeted.join(' · '),
          recordsIntercepted: newIncident.customerRecordsAtRisk,
          matchedPolicyId: 'dlp-bulk-crm',
          outcome: 'Blocked',
          inspectionLatencyMs: 2.4,
        },
        ...prev,
      ]);
    }, 950);

    // Stage 4: Autonomous SOAR Containment & Host Isolation (1450ms)
    const t3 = window.setTimeout(() => {
      setLiveDefenceStages((prev) =>
        prev.map((s) =>
          s.stage <= 3
            ? { ...s, status: 'completed' }
            : s.stage === 4
              ? { ...s, status: 'active' }
              : s
        )
      );
      const containedIncident: ThreatIncident = {
        ...newIncident,
        status: 'Contained',
        automatedActionTaken:
          `Autonomous SOAR isolated ${targetEndpoint.hostname}, revoked session tokens & blocked ${newIncident.customerRecordsAtRisk.toLocaleString()} customer PII records`,
      };
      setLiveDemoIncident(containedIncident);
      setIncidents((prev) =>
        prev.map((inc) => (inc.id === newIncident.id ? containedIncident : inc))
      );
      setEndpoints((prev) =>
        prev.map((ep) =>
          ep.id === targetEndpoint.id ? { ...ep, status: 'Isolated' } : ep
        )
      );
      setPlaybookLogs((prev) => [
        {
          id: `exec-live-${Date.now().toString().slice(-4)}`,
          playbookId: 'pb-auto-pii',
          playbookName: 'Autonomous Mass PII Exfiltration Containment',
          incidentId: newIncident.id,
          timestampIso: new Date().toISOString(),
          stepsCompleted: [
            `Blocked ${newIncident.customerRecordsAtRisk.toLocaleString()} PII records`,
            `Isolated ${targetEndpoint.hostname}`,
            'Revoked session tokens',
            'Dispatched OCSF alert to SIEM',
          ],
          durationMs: 1340,
          outcome: 'Success',
        },
        ...prev,
      ]);
    }, 1450);

    // Stage 5: SIEM OCSF Alert Dispatched & Complete (1950ms)
    const t4 = window.setTimeout(() => {
      const finalIncident: ThreatIncident = {
        ...newIncident,
        status: 'Contained',
      };
      const ocsfPayload = formatSiemEvent(finalIncident, 'OCSF');
      setLiveSiemPreview(ocsfPayload);
      setLiveDefenceStages((prev) => prev.map((s) => ({ ...s, status: 'completed' })));
      setLiveDemoRunning(false);
      setLiveDemoCompleted(true);
      setTelemetryHistory((prev) =>
        prev.map((pt, idx) =>
          idx === prev.length - 1
            ? {
                ...pt,
                attacksBlocked: pt.attacksBlocked + 1,
                piiAttemptsStopped: pt.piiAttemptsStopped + 1,
                aiAnomaliesTriaged: pt.aiAnomaliesTriaged + 1,
              }
            : pt
        )
      );
      setBannerNotice({
        tone: 'success',
        message: `Live defence completed for ${sub.name}: ${newIncident.id} neutralized in 1.49s with ${newIncident.customerRecordsAtRisk.toLocaleString()} customer records protected.`,
      });
    }, 1950);

    demoTimersRef.current = [t1, t2, t3, t4];
  }

  function handleTailorCustomerBusiness(input: TailoredBusinessInput) {
    clearDemoTimers();
    setLiveDemoRunning(false);
    setLiveDemoOpen(false);
    setLiveDemoCompleted(false);
    setLiveDefenceStages([]);
    const pkg = createTailoredBusinessPackage(input);
    setSubsidiaries((prev) => [pkg.subsidiary, ...prev]);
    setEndpoints((prev) => [...pkg.endpoints, ...prev]);
    setIncidents((prev) => [...pkg.incidents, ...prev]);
    setPiiEvents((prev) => [...pkg.piiEvents, ...prev]);
    setSelectedSubsidiary(pkg.subsidiary.id);
    setActiveSection('overview');
    setBannerNotice({
      tone: 'success',
      message: `Workspace tailored to ${pkg.subsidiary.name} (${pkg.subsidiary.headquarters} · ${pkg.subsidiary.endpointCount.toLocaleString()} endpoints).`,
    });
  }

  function handleExportCsv() {
    const headers = [
      'IncidentID',
      'Title',
      'Severity',
      'Status',
      'Subsidiary',
      'Endpoint',
      'MITRE',
      'ACSC_Ref',
      'CustomerRecordsAtRisk',
      'DetectedAt',
    ];
    const rows = scopedIncidents.map((i) =>
      [
        i.id,
        `"${i.title.replace(/"/g, '""')}"`,
        i.severity,
        i.status,
        i.subsidiaryId,
        i.endpointHostname,
        i.mitreTechniqueId,
        i.acscAdvisoryRef,
        i.customerRecordsAtRisk,
        i.detectedAtIso,
      ].join(',')
    );
    downloadTextFile(
      'aegis-sovereign-audit-report.csv',
      [headers.join(','), ...rows].join('\n'),
      'text/csv;charset=utf-8'
    );
    setBannerNotice({
      tone: 'success',
      message: `Exported audit CSV for ${activeBusinessLabel}.`,
    });
  }

  function handleExportJson() {
    const payload = {
      generatedAt: new Date().toISOString(),
      scope: activeBusinessLabel,
      complianceFrameworks,
      incidents: scopedIncidents,
      endpoints: scopedEndpoints,
    };
    downloadTextFile(
      'aegis-sovereign-snapshot.json',
      JSON.stringify(payload, null, 2),
      'application/json'
    );
    setBannerNotice({
      tone: 'success',
      message: `Exported full JSON posture snapshot for ${activeBusinessLabel}.`,
    });
  }

  return (
    <AppShell
      activeSection={activeSection}
      onSelectSection={setActiveSection}
      selectedSubsidiary={selectedSubsidiary}
      onSelectSubsidiary={setSelectedSubsidiary}
      subsidiaries={subsidiaries}
      onOpenTailorModal={() => setTailorModalOpen(true)}
      onDemonstrateDefence={() => runLiveDefenceSequence()}
      onExportReport={handleExportCsv}
    >
      {bannerNotice && (
        <div
          role="status"
          className={`mb-5 px-4 py-3 rounded-lg border flex items-center justify-between gap-4 text-xs ${
            bannerNotice.tone === 'alert'
              ? 'bg-amber-500/10 border-amber-500/30 text-amber-200'
              : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
          }`}
        >
          <div className="flex items-center gap-2.5">
            {bannerNotice.tone === 'alert' ? (
              <ShieldAlert className="h-4 w-4 text-amber-400 shrink-0" aria-hidden="true" />
            ) : (
              <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" aria-hidden="true" />
            )}
            <span>{bannerNotice.message}</span>
          </div>
          <button
            type="button"
            onClick={() => setBannerNotice(null)}
            className="p-1 rounded hover:bg-white/10"
            aria-label="Dismiss notification"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      )}

      <LiveDefencePanel
        isOpen={liveDemoOpen}
        businessName={activeBusinessLabel}
        selectedScenarioIdx={selectedScenarioIdx}
        onSelectScenario={setSelectedScenarioIdx}
        running={liveDemoRunning}
        completed={liveDemoCompleted}
        stages={liveDefenceStages}
        activeIncident={liveDemoIncident}
        siemPayloadPreview={liveSiemPreview}
        onStartDemo={() => runLiveDefenceSequence()}
        onClose={() => {
          clearDemoTimers();
          setLiveDemoRunning(false);
          setLiveDemoOpen(false);
        }}
      />

      {activeSection === 'overview' && (
        <OverviewView
          incidents={scopedIncidents}
          endpoints={scopedEndpoints}
          piiEvents={scopedPiiEvents}
          siemConnectors={siemConnectors}
          subsidiaries={scopedSubsidiaries}
          telemetryHistory={telemetryHistory}
          onInspectIncident={(inc) => setInspectedIncidentId(inc.id)}
          onContainIncident={handleContainIncident}
          onNavigate={setActiveSection}
        />
      )}

      {activeSection === 'threats' && (
        <ThreatIntelView
          incidents={scopedIncidents}
          subsidiaries={subsidiaries}
          onInspectIncident={(inc) => setInspectedIncidentId(inc.id)}
          onContainIncident={handleContainIncident}
        />
      )}

      {activeSection === 'dlp' && (
        <DlpPiiView
          policies={dlpPolicies}
          interceptionEvents={scopedPiiEvents}
          onTogglePolicy={(id) =>
            setDlpPolicies((prev) =>
              prev.map((p) => (p.id === id ? { ...p, enabled: !p.enabled } : p))
            )
          }
          onUpdateThreshold={(id, threshold) =>
            setDlpPolicies((prev) =>
              prev.map((p) => (p.id === id ? { ...p, thresholdRecords: threshold } : p))
            )
          }
          onRecordInterception={(ev) => setPiiEvents((prev) => [ev, ...prev])}
        />
      )}

      {activeSection === 'endpoints' && (
        <EndpointFleetView
          endpoints={scopedEndpoints}
          subsidiaries={subsidiaries}
          onToggleIsolate={handleToggleIsolateEndpoint}
        />
      )}

      {activeSection === 'playbooks' && (
        <PlaybooksView
          playbooks={playbooks}
          executionLogs={playbookLogs}
          activeIncidents={scopedIncidents.filter(
            (i) => i.status === 'Active' || i.status === 'Investigating'
          )}
          onTogglePlaybook={(id) =>
            setPlaybooks((prev) =>
              prev.map((p) => (p.id === id ? { ...p, enabled: !p.enabled } : p))
            )
          }
          onToggleMode={(id) =>
            setPlaybooks((prev) =>
              prev.map((p) =>
                p.id === id
                  ? { ...p, mode: p.mode === 'Autonomous' ? 'Approval Required' : 'Autonomous' }
                  : p
              )
            )
          }
          onExecutePlaybook={(playbookId, incidentId) => {
            const pb = playbooks.find((p) => p.id === playbookId);
            if (pb) {
              setPlaybooks((prev) =>
                prev.map((p) =>
                  p.id === playbookId
                    ? { ...p, executions24h: p.executions24h + 1, lastTriggeredIso: new Date().toISOString() }
                    : p
                )
              );
            }
            handleContainIncident(incidentId);
          }}
          onAddPlaybook={(rule) => setPlaybooks((prev) => [rule, ...prev])}
        />
      )}

      {activeSection === 'siem' && (
        <SiemIntegrationsView
          connectors={siemConnectors}
          latestIncident={scopedIncidents[0] ?? incidents[0]}
          onUpdateConnector={(id, patch) =>
            setSiemConnectors((prev) =>
              prev.map((c) => (c.id === id ? { ...c, ...patch } : c))
            )
          }
        />
      )}

      {activeSection === 'compliance' && (
        <ComplianceView
          frameworks={complianceFrameworks}
          subsidiaryLabel={activeBusinessLabel}
          totalEndpoints={scopedSubsidiaries.reduce((a, s) => a + s.endpointCount, 0)}
          isolatedEndpoints={scopedEndpoints.filter((e) => e.status === 'Isolated').length}
          activeIncidents={
            scopedIncidents.filter((i) => i.status === 'Active' || i.status === 'Investigating').length
          }
          recordsProtected={scopedPiiEvents.reduce((a, e) => a + e.recordsIntercepted, 0)}
          onExportCsv={handleExportCsv}
          onExportJson={handleExportJson}
        />
      )}

      <IncidentDrawer
        incident={inspectedIncident}
        subsidiaries={subsidiaries}
        onClose={() => setInspectedIncidentId(null)}
        onContainIncident={handleContainIncident}
        onResolveIncident={handleResolveIncident}
      />

      <TailorBusinessModal
        isOpen={tailorModalOpen}
        onClose={() => setTailorModalOpen(false)}
        onApply={handleTailorCustomerBusiness}
      />
    </AppShell>
  );
}
