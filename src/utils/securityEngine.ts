import type {
  AnomalyEvaluation,
  AustralianRegion,
  ComplianceFrameworkScore,
  DlpPolicy,
  EndpointNode,
  EndpointTelemetryInput,
  LiveDefenceStep,
  PiiInterceptionEvent,
  PlaybookRule,
  SiemFormat,
  Subsidiary,
  ThreatIncident,
} from '../types/security';

export function calculateAnomalyScore(telemetry: EndpointTelemetryInput): AnomalyEvaluation {
  let score = 4;
  const drivers: string[] = [];

  const cpuScore = Math.min(25, Math.max(0, Math.round(telemetry.cpuBaselineDeviation * 0.25)));
  if (cpuScore >= 12) {
    drivers.push(`CPU baseline deviation +${Math.round(telemetry.cpuBaselineDeviation)}%`);
  }
  score += cpuScore;

  if (telemetry.outboundTrafficMultiplier > 1.5) {
    const netScore = Math.min(28, Math.round((telemetry.outboundTrafficMultiplier - 1) * 4));
    score += netScore;
    if (netScore >= 10) {
      drivers.push(`Egress volume ${telemetry.outboundTrafficMultiplier.toFixed(1)}x baseline`);
    }
  }

  if (telemetry.unsignedBinaryCount > 0) {
    const binScore = Math.min(20, telemetry.unsignedBinaryCount * 10);
    score += binScore;
    drivers.push(`${telemetry.unsignedBinaryCount} unsigned binary execution(s)`);
  }

  if (telemetry.privilegeEscalationAttempt) {
    score += 22;
    drivers.push('Attempted token / LSASS privilege escalation');
  }

  if (telemetry.offHoursAuthAnomaly) {
    score += 12;
    drivers.push('Off-hours anomalous authentication context');
  }

  if (telemetry.suspiciousChildProcesses > 0) {
    const procScore = Math.min(18, telemetry.suspiciousChildProcesses * 6);
    score += procScore;
    drivers.push(`${telemetry.suspiciousChildProcesses} anomalous LotL child process(es)`);
  }

  const clamped = Math.min(100, Math.max(0, score));
  const riskLevel: AnomalyEvaluation['riskLevel'] =
    clamped >= 70 ? 'Critical' : clamped >= 35 ? 'Elevated' : 'Nominal';

  return {
    score: clamped,
    riskLevel,
    drivers: drivers.length > 0 ? drivers : ['Behavior within 14-day endpoint baseline'],
  };
}

export interface PiiEvaluationResult {
  blocked: boolean;
  matchedRuleIds: string[];
  detectedTypes: string[];
  estimatedRecords: number;
  reason: string;
}

const TFN_REGEX = /\b\d{3}[\s-]?\d{3}[\s-]?\d{3}\b/g;
const MEDICARE_REGEX = /\b[2-6]\d{3}[\s-]?\d{5}[\s-]?\d\b/g;
const BSB_REGEX = /\b\d{3}-\d{3}\b/g;
const AU_MOBILE_REGEX = /\b(?:\+61|0)4\d{2}[\s-]?\d{3}[\s-]?\d{3}\b/g;

export function evaluatePiiExfiltration(
  payloadText: string,
  declaredRecordCount: number,
  isUnapprovedDestination: boolean,
  policies: DlpPolicy[]
): PiiEvaluationResult {
  const detectedTypes: string[] = [];
  let patternMatches = 0;

  const tfnHits = payloadText.match(TFN_REGEX)?.length ?? 0;
  if (tfnHits > 0) {
    detectedTypes.push('Australian TFN');
    patternMatches += tfnHits;
  }

  const medicareHits = payloadText.match(MEDICARE_REGEX)?.length ?? 0;
  if (medicareHits > 0) {
    detectedTypes.push('Medicare Number');
    patternMatches += medicareHits;
  }

  const bsbHits = payloadText.match(BSB_REGEX)?.length ?? 0;
  if (bsbHits > 0) {
    detectedTypes.push('BSB / Banking');
    patternMatches += bsbHits;
  }

  const mobileHits = payloadText.match(AU_MOBILE_REGEX)?.length ?? 0;
  if (mobileHits > 0) {
    detectedTypes.push('AU Mobile / Contact');
    patternMatches += mobileHits;
  }

  const estimatedRecords = Math.max(declaredRecordCount, patternMatches);
  const matchedRuleIds: string[] = [];

  for (const policy of policies) {
    if (!policy.enabled) continue;
    if (policy.patternType === 'TFN' && tfnHits > 0 && estimatedRecords >= policy.thresholdRecords) {
      matchedRuleIds.push(policy.id);
    } else if (
      policy.patternType === 'Medicare' &&
      medicareHits > 0 &&
      estimatedRecords >= policy.thresholdRecords
    ) {
      matchedRuleIds.push(policy.id);
    } else if (
      policy.patternType === 'BSB' &&
      bsbHits > 0 &&
      estimatedRecords >= policy.thresholdRecords
    ) {
      matchedRuleIds.push(policy.id);
    } else if (
      policy.patternType === 'BulkCRM' &&
      estimatedRecords >= policy.thresholdRecords &&
      isUnapprovedDestination
    ) {
      matchedRuleIds.push(policy.id);
    } else if (
      policy.patternType === 'EncryptedTunnel' &&
      isUnapprovedDestination &&
      estimatedRecords > 0
    ) {
      matchedRuleIds.push(policy.id);
    }
  }

  const blocked = matchedRuleIds.length > 0;
  const reason = blocked
    ? `Blocked by ${matchedRuleIds.length} active DLP rule(s): detected ${
        detectedTypes.length > 0 ? detectedTypes.join(', ') : 'bulk customer records'
      } (${estimatedRecords} records) to ${isUnapprovedDestination ? 'unapproved external' : 'monitored'} egress.`
    : 'No active DLP threshold breached.';

  return {
    blocked,
    matchedRuleIds,
    detectedTypes,
    estimatedRecords,
    reason,
  };
}

function severityToCefNumber(severity: ThreatIncident['severity']): number {
  switch (severity) {
    case 'Critical':
      return 10;
    case 'High':
      return 8;
    case 'Medium':
      return 5;
    case 'Low':
      return 2;
  }
}

export function formatSiemEvent(incident: ThreatIncident, format: SiemFormat): string {
  if (format === 'CEF') {
    const sev = severityToCefNumber(incident.severity);
    const cleanTitle = incident.title.replace(/[|=\\]/g, ' ');
    return (
      `CEF:0|AegisSovereign|CyberDefenceSuite|4.2|${incident.mitreTechniqueId}|${cleanTitle}|${sev}|` +
      `src=${incident.sourceIp} dst=${incident.destinationIp} dhost=${incident.endpointHostname} ` +
      `cs1Label=Subsidiary cs1=${incident.subsidiaryId} cs2Label=ACSC cs2=${incident.acscAdvisoryRef} ` +
      `cn1Label=RecordsAtRisk cn1=${incident.customerRecordsAtRisk} act=${incident.status}`
    );
  }

  if (format === 'LEEF') {
    return (
      `LEEF:2.0|AegisSovereign|CyberDefenceSuite|4.2|${incident.mitreTechniqueId}|` +
      `devTime=${incident.detectedAtIso}\tsev=${severityToCefNumber(incident.severity)}\t` +
      `src=${incident.sourceIp}\tdst=${incident.destinationIp}\thostName=${incident.endpointHostname}\t` +
      `cat=${incident.category}\trecordsAtRisk=${incident.customerRecordsAtRisk}\taction=${incident.status}`
    );
  }

  // OCSF v1.1 Detection Finding JSON
  return JSON.stringify(
    {
      class_uid: 2004,
      class_name: 'Detection Finding',
      category_uid: 2,
      category_name: 'Findings',
      severity: incident.severity,
      time: incident.detectedAtIso,
      finding_info: {
        uid: incident.id,
        title: incident.title,
        types: [incident.category],
        analytic: { name: 'Aegis AI Behavioral Engine', type: 'Behavioral' },
      },
      attacks: [
        {
          tactic: { name: incident.mitreTactic },
          technique: { uid: incident.mitreTechniqueId },
        },
      ],
      device: {
        uid: incident.endpointId,
        hostname: incident.endpointHostname,
        ip: incident.destinationIp,
      },
      src_endpoint: { ip: incident.sourceIp },
      unmapped: {
        subsidiary_id: incident.subsidiaryId,
        acsc_advisory: incident.acscAdvisoryRef,
        customer_records_at_risk: incident.customerRecordsAtRisk,
        status: incident.status,
      },
    },
    null,
    2
  );
}

export function calculateCompliancePosture(
  endpoints: EndpointNode[],
  dlpPolicies: DlpPolicy[],
  playbooks: PlaybookRule[],
  incidents: ThreatIncident[]
): ComplianceFrameworkScore[] {
  const totalEndpoints = Math.max(1, endpoints.length);
  const securedEndpoints = endpoints.filter(
    (ep) => ep.status === 'Isolated' || ep.anomalyScore < 70
  ).length;
  const endpointHealthRatio = securedEndpoints / totalEndpoints;

  const activeDlpRatio =
    dlpPolicies.filter((p) => p.enabled).length / Math.max(1, dlpPolicies.length);
  const autonomousPlaybookRatio =
    playbooks.filter((p) => p.enabled).length / Math.max(1, playbooks.length);

  const unresolvedCritical = incidents.filter(
    (inc) => (inc.severity === 'Critical' || inc.severity === 'High') && inc.status === 'Active'
  ).length;
  const incidentPenalty = Math.min(18, unresolvedCritical * 6);

  const e8Score = Math.max(
    55,
    Math.min(99, Math.round(endpointHealthRatio * 55 + autonomousPlaybookRatio * 44 - incidentPenalty))
  );
  const apraScore = Math.max(
    52,
    Math.min(
      99,
      Math.round(endpointHealthRatio * 40 + activeDlpRatio * 35 + autonomousPlaybookRatio * 24 - incidentPenalty)
    )
  );
  const ndbScore = Math.max(
    50,
    Math.min(99, Math.round(activeDlpRatio * 68 + endpointHealthRatio * 31 - incidentPenalty))
  );
  const sociScore = Math.max(
    54,
    Math.min(99, Math.round(autonomousPlaybookRatio * 48 + endpointHealthRatio * 51 - incidentPenalty))
  );

  return [
    {
      id: 'asd-e8',
      framework: 'ASD Essential Eight',
      authority: 'Australian Signals Directorate',
      readinessPercent: e8Score,
      maturityLabel: e8Score >= 90 ? 'Maturity Level 3' : e8Score >= 75 ? 'Maturity Level 2' : 'Maturity Level 1',
      controlsPassing: Math.round((e8Score / 100) * 8),
      controlsTotal: 8,
      keyFinding:
        unresolvedCritical > 0
          ? `${unresolvedCritical} active high-severity incident(s) require containment verification`
          : 'Application control, MFA hardening, and automated patch telemetry aligned',
    },
    {
      id: 'apra-cps-234',
      framework: 'APRA CPS 234',
      authority: 'Australian Prudential Regulation Authority',
      readinessPercent: apraScore,
      maturityLabel: apraScore >= 88 ? 'Compliant' : 'Remediation Active',
      controlsPassing: Math.round((apraScore / 100) * 14),
      controlsTotal: 14,
      keyFinding: 'Real-time SIEM audit trail and 72-hour material incident notification readiness active',
    },
    {
      id: 'privacy-ndb',
      framework: 'Privacy Act & NDB Scheme',
      authority: 'OAIC (Office of the Australian Information Commissioner)',
      readinessPercent: ndbScore,
      maturityLabel: ndbScore >= 90 ? 'PII Shield Verified' : 'Policy Attention Needed',
      controlsPassing: Math.round((ndbScore / 100) * 11),
      controlsTotal: 11,
      keyFinding: `${dlpPolicies.filter((p) => p.enabled).length}/${dlpPolicies.length} customer PII egress policies actively enforcing`,
    },
    {
      id: 'soci-act',
      framework: 'SOCI Act Critical Infrastructure',
      authority: 'Dept. of Home Affairs (CISC)',
      readinessPercent: sociScore,
      maturityLabel: sociScore >= 85 ? 'CIRMP Active' : 'Review Required',
      controlsPassing: Math.round((sociScore / 100) * 10),
      controlsTotal: 10,
      keyFinding: '12-hour critical cyber incident reporting workflow connected to SOAR playbooks',
    },
  ];
}

const ATTACK_TEMPLATES = [
  {
    title: 'AitM Reverse-Proxy MFA Bypass & Bulk Customer CRM Export',
    category: 'Identity & PII Exfiltration',
    severity: 'Critical' as const,
    sourceIp: '185.220.101.47',
    mitreTactic: 'Credential Access / Exfiltration',
    mitreTechniqueId: 'T1557.001',
    acscAdvisoryRef: 'ACSC-2026-041',
    customerRecordsAtRisk: 48200,
    piiTypesTargeted: ['Australian TFN', 'Driver Licence', 'Customer Email'],
    summary:
      'Adversary-in-the-Middle phishing proxy captured an Entra ID session cookie and initiated an automated GraphQL query exporting 48,200 customer identity records.',
    iocs: ['185.220.101.47', 'auth-sso-au-verify[.]com', 'sha256:9f82c1a4e0b71...'],
  },
  {
    title: 'Zero-Day API Scraping on Medicare & Patient Claims Endpoint',
    category: 'API Exploitation',
    severity: 'Critical' as const,
    sourceIp: '45.141.87.19',
    mitreTactic: 'Collection',
    mitreTechniqueId: 'T1190',
    acscAdvisoryRef: 'ACSC-2026-039',
    customerRecordsAtRisk: 19450,
    piiTypesTargeted: ['Medicare Number', 'Date of Birth', 'Clinical History'],
    summary:
      'Distributed residential proxy swarm exploited broken object-level authorization to enumerate sequential customer claim IDs before AI rate-anomaly containment triggered.',
    iocs: ['45.141.87.19', 'AS212238-relay', 'UA:Mozilla/5.0-headless-probe'],
  },
  {
    title: 'Living-off-the-Land PowerShell LSASS Dump & Lateral Movement',
    category: 'Endpoint Intrusion',
    severity: 'High' as const,
    sourceIp: '103.149.28.114',
    mitreTactic: 'Execution / Credential Dumping',
    mitreTechniqueId: 'T1003.001',
    acscAdvisoryRef: 'ACSC-2026-034',
    customerRecordsAtRisk: 6400,
    piiTypesTargeted: ['BSB / Account', 'Internal Staff Directory'],
    summary:
      'Obfuscated in-memory PowerShell invoked comsvcs.dll MiniDump against LSASS following a macro-free ISO attachment; flagged by AI behavioral tree at 94/100 score.',
    iocs: ['103.149.28.114', 'powershell.exe -enc SQBFAFgA...', 'sha256:4a11d82bc920...'],
  },
];

export function createSimulatedAttack(
  sequenceIndex: number,
  subsidiary: Subsidiary,
  targetEndpoint: EndpointNode,
  autoContain: boolean
): ThreatIncident {
  const template = ATTACK_TEMPLATES[sequenceIndex % ATTACK_TEMPLATES.length];
  const nowIso = new Date().toISOString();
  const idNum = 900 + sequenceIndex;

  return {
    id: `INC-2026-${idNum}`,
    title: template.title,
    category: template.category,
    severity: template.severity,
    status: autoContain ? 'Contained' : 'Active',
    subsidiaryId: subsidiary.id,
    endpointId: targetEndpoint.id,
    endpointHostname: targetEndpoint.hostname,
    sourceIp: template.sourceIp,
    destinationIp: targetEndpoint.ipAddress,
    mitreTactic: template.mitreTactic,
    mitreTechniqueId: template.mitreTechniqueId,
    acscAdvisoryRef: template.acscAdvisoryRef,
    customerRecordsAtRisk: template.customerRecordsAtRisk,
    piiTypesTargeted: template.piiTypesTargeted,
    aiConfidence: 97,
    detectedAtIso: nowIso,
    automatedActionTaken: autoContain
      ? 'Autonomous SOAR isolated endpoint, revoked session tokens & blocked egress'
      : 'AI Anomaly Engine flagged threat — awaiting analyst containment or SOAR run',
    summary: template.summary,
    iocs: template.iocs,
  };
}

export interface TailoredBusinessInput {
  businessName: string;
  sector: string;
  cityLabel: string;
  region: AustralianRegion;
  endpointCount: number;
  complianceTarget: string;
}

export interface TailoredBusinessPackage {
  subsidiary: Subsidiary;
  endpoints: EndpointNode[];
  incidents: ThreatIncident[];
  piiEvents: PiiInterceptionEvent[];
}

export function createTailoredBusinessPackage(
  input: TailoredBusinessInput
): TailoredBusinessPackage {
  const cleanName = input.businessName.trim() || "Ben's Business";
  const slug = cleanName
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/(^-|-$)/g, '') || 'custom-enterprise';
  const prefix = cleanName
    .replace(/[^a-zA-Z0-9]/g, '')
    .slice(0, 3)
    .toUpperCase() || 'ENT';

  const id = `custom-${slug}-${Date.now().toString().slice(-3)}`;
  const nowIso = new Date().toISOString();

  const subsidiary: Subsidiary = {
    id,
    name: cleanName,
    sector: input.sector.trim() || 'Australian Commercial Enterprise',
    abn: '64 912 308 554',
    headquarters: input.cityLabel.trim() || 'Sydney, NSW',
    primaryRegion: input.region,
    endpointCount: Math.max(10, Math.round(input.endpointCount || 1250)),
    complianceTarget: input.complianceTarget.trim() || 'ASD Essential Eight ML3 · Privacy Act NDB',
  };

  const crmTelemetry: EndpointTelemetryInput = {
    cpuBaselineDeviation: 14,
    outboundTrafficMultiplier: 1.2,
    unsignedBinaryCount: 0,
    privilegeEscalationAttempt: false,
    offHoursAuthAnomaly: false,
    suspiciousChildProcesses: 0,
  };
  const crmEval = calculateAnomalyScore(crmTelemetry);

  const apiTelemetry: EndpointTelemetryInput = {
    cpuBaselineDeviation: 46,
    outboundTrafficMultiplier: 3.4,
    unsignedBinaryCount: 0,
    privilegeEscalationAttempt: false,
    offHoursAuthAnomaly: true,
    suspiciousChildProcesses: 1,
  };
  const apiEval = calculateAnomalyScore(apiTelemetry);

  const execTelemetry: EndpointTelemetryInput = {
    cpuBaselineDeviation: 9,
    outboundTrafficMultiplier: 1.1,
    unsignedBinaryCount: 0,
    privilegeEscalationAttempt: false,
    offHoursAuthAnomaly: false,
    suspiciousChildProcesses: 0,
  };
  const execEval = calculateAnomalyScore(execTelemetry);

  const endpoints: EndpointNode[] = [
    {
      id: `${id}-ep-1`,
      hostname: `${prefix}-${input.region}-CRM-01`,
      subsidiaryId: id,
      region: input.region,
      os: 'RHEL 9.4 (Sydney Sovereign VPC)',
      ipAddress: '10.30.14.22',
      department: 'Customer Vault & Billing',
      agentVersion: '4.2.8-au',
      status: 'Protected',
      telemetry: crmTelemetry,
      anomalyScore: crmEval.score,
      riskLevel: crmEval.riskLevel,
      anomalyDrivers: crmEval.drivers,
      lastHeartbeatIso: nowIso,
    },
    {
      id: `${id}-ep-2`,
      hostname: `${prefix}-${input.region}-API-02`,
      subsidiaryId: id,
      region: input.region,
      os: 'Ubuntu 24.04 LTS',
      ipAddress: '10.30.28.45',
      department: 'Customer Portal API',
      agentVersion: '4.2.8-au',
      status: 'Monitoring',
      telemetry: apiTelemetry,
      anomalyScore: apiEval.score,
      riskLevel: apiEval.riskLevel,
      anomalyDrivers: apiEval.drivers,
      lastHeartbeatIso: nowIso,
    },
    {
      id: `${id}-ep-3`,
      hostname: `${prefix}-${input.region}-EXEC-03`,
      subsidiaryId: id,
      region: input.region,
      os: 'macOS Sequoia 15.2',
      ipAddress: '10.30.88.14',
      department: 'Executive Operations',
      agentVersion: '4.2.8-au',
      status: 'Protected',
      telemetry: execTelemetry,
      anomalyScore: execEval.score,
      riskLevel: execEval.riskLevel,
      anomalyDrivers: execEval.drivers,
      lastHeartbeatIso: nowIso,
    },
  ];

  const incidents: ThreatIncident[] = [
    {
      id: `INC-${prefix}-802`,
      title: `Blocked Offshore Customer PII Export Targeting ${cleanName}`,
      category: 'Identity & PII Exfiltration',
      severity: 'Critical',
      status: 'Contained',
      subsidiaryId: id,
      endpointId: endpoints[0].id,
      endpointHostname: endpoints[0].hostname,
      sourceIp: '185.220.101.47',
      destinationIp: endpoints[0].ipAddress,
      mitreTactic: 'Exfiltration',
      mitreTechniqueId: 'T1567.002',
      acscAdvisoryRef: 'ACSC-2026-041',
      customerRecordsAtRisk: 38400,
      piiTypesTargeted: ['Australian TFN', 'BSB / Account', 'Customer Email'],
      aiConfidence: 98,
      detectedAtIso: nowIso,
      automatedActionTaken: `Inline PII Guard blocked 38,400 ${cleanName} customer records & revoked OAuth session`,
      summary: `AI anomaly detection intercepted an unauthorized bulk export from ${cleanName}'s customer billing vault before data exited the sovereign region.`,
      iocs: ['185.220.101.47', `${slug}-sync-drop[.]xyz`],
    },
    {
      id: `INC-${prefix}-801`,
      title: `Automated API Enumeration Probe on ${cleanName} Portal`,
      category: 'API Exploitation',
      severity: 'High',
      status: 'Investigating',
      subsidiaryId: id,
      endpointId: endpoints[1].id,
      endpointHostname: endpoints[1].hostname,
      sourceIp: '91.199.212.52',
      destinationIp: endpoints[1].ipAddress,
      mitreTactic: 'Collection',
      mitreTechniqueId: 'T1190',
      acscAdvisoryRef: 'ACSC-2026-039',
      customerRecordsAtRisk: 12600,
      piiTypesTargeted: ['Driver Licence', 'AU Mobile / Contact'],
      aiConfidence: 94,
      detectedAtIso: nowIso,
      automatedActionTaken: `Edge WAF rate-limiting rotating proxy swarm targeting ${cleanName} API`,
      summary: `High-velocity sequential customer ID probing detected against ${endpoints[1].hostname}.`,
      iocs: ['91.199.212.52', '/api/v2/customers/export'],
    },
  ];

  const piiEvents: PiiInterceptionEvent[] = [
    {
      id: `pii-${prefix.toLowerCase()}-1`,
      timestampIso: nowIso,
      subsidiaryId: id,
      sourceHost: endpoints[0].hostname,
      destinationTarget: 'offshore-drop-relay.xyz',
      protocol: 'HTTPS / TLS 1.3',
      piiClassification: 'Australian TFN · BSB · Customer Records',
      recordsIntercepted: 38400,
      matchedPolicyId: 'dlp-tfn',
      outcome: 'Blocked',
      inspectionLatencyMs: 2.4,
    },
  ];

  return { subsidiary, endpoints, incidents, piiEvents };
}

export function buildLiveDefenceStages(
  businessName: string,
  incident: ThreatIncident,
  endpointHostname: string
): LiveDefenceStep[] {
  return [
    {
      stage: 1,
      label: 'Intrusion & Telemetry Spike Detected',
      detail: `External actor (${incident.sourceIp}) targeted ${businessName} node ${endpointHostname}; egress jumped 8.4x baseline.`,
      elapsedMs: 180,
      status: 'pending',
    },
    {
      stage: 2,
      label: 'AI Behavioral Anomaly Engine Triage',
      detail: `Correlated ${incident.mitreTechniqueId} (${incident.mitreTactic}) at ${incident.aiConfidence}% confidence against ${incident.acscAdvisoryRef}.`,
      elapsedMs: 640,
      status: 'pending',
    },
    {
      stage: 3,
      label: 'Customer PII Exfiltration Shield Triggered',
      detail: `Inline DLP dropped outbound payload protecting ${incident.customerRecordsAtRisk.toLocaleString()} customer records (${incident.piiTypesTargeted.join(', ')}).`,
      elapsedMs: 920,
      status: 'pending',
    },
    {
      stage: 4,
      label: 'Autonomous SOAR Containment & Host Isolation',
      detail: `Kernel sensor isolated ${endpointHostname}, terminated child process tree, and revoked active session tokens.`,
      elapsedMs: 1340,
      status: 'pending',
    },
    {
      stage: 5,
      label: 'Normalized OCSF Alert Streamed to SIEM',
      detail: `Dispatched verified detection finding for ${incident.id} to Splunk Enterprise Security & Microsoft Sentinel.`,
      elapsedMs: 1490,
      status: 'pending',
    },
  ];
}
