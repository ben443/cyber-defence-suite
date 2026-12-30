export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low';

export type IncidentStatus = 'Active' | 'Investigating' | 'Contained' | 'Resolved';

export type EndpointStatus = 'Protected' | 'Monitoring' | 'Isolated';

export type AustralianRegion = 'SYD' | 'MEL' | 'BNE' | 'PER' | 'CBR' | 'ADL';

export type SiemFormat = 'OCSF' | 'CEF' | 'LEEF';

export type SubsidiaryId =
  | 'all'
  | 'ben-business'
  | 'pacific-banking'
  | 'outback-resources'
  | 'metro-health'
  | 'southern-telecom'
  | string;

export interface Subsidiary {
  id: string;
  name: string;
  sector: string;
  abn: string;
  headquarters: string;
  primaryRegion: AustralianRegion;
  endpointCount: number;
  complianceTarget: string;
}

export interface LiveDefenceStep {
  stage: number;
  label: string;
  detail: string;
  elapsedMs: number;
  status: 'pending' | 'active' | 'completed';
}

export interface EndpointTelemetryInput {
  cpuBaselineDeviation: number; // 0 - 100
  outboundTrafficMultiplier: number; // 1.0 = normal, 10.0 = 10x spike
  unsignedBinaryCount: number;
  privilegeEscalationAttempt: boolean;
  offHoursAuthAnomaly: boolean;
  suspiciousChildProcesses: number;
}

export interface AnomalyEvaluation {
  score: number;
  riskLevel: 'Nominal' | 'Elevated' | 'Critical';
  drivers: string[];
}

export interface EndpointNode {
  id: string;
  hostname: string;
  subsidiaryId: string;
  region: AustralianRegion;
  os: string;
  ipAddress: string;
  department: string;
  agentVersion: string;
  status: EndpointStatus;
  anomalyScore: number;
  riskLevel: 'Nominal' | 'Elevated' | 'Critical';
  anomalyDrivers: string[];
  lastHeartbeatIso: string;
  telemetry: EndpointTelemetryInput;
}

export interface ThreatIncident {
  id: string;
  title: string;
  category: string;
  severity: SeverityLevel;
  status: IncidentStatus;
  subsidiaryId: string;
  endpointId: string;
  endpointHostname: string;
  sourceIp: string;
  destinationIp: string;
  mitreTactic: string;
  mitreTechniqueId: string;
  acscAdvisoryRef: string;
  customerRecordsAtRisk: number;
  piiTypesTargeted: string[];
  aiConfidence: number;
  detectedAtIso: string;
  automatedActionTaken: string;
  summary: string;
  iocs: string[];
}

export interface DlpPolicy {
  id: string;
  name: string;
  description: string;
  regulation: string;
  patternType: 'TFN' | 'Medicare' | 'BSB' | 'DriverLicence' | 'BulkCRM' | 'EncryptedTunnel';
  thresholdRecords: number;
  enabled: boolean;
  action: 'Block & Isolate' | 'Block & Alert' | 'Quarantine Payload';
  blockedCount24h: number;
}

export interface PiiInterceptionEvent {
  id: string;
  timestampIso: string;
  subsidiaryId: string;
  sourceHost: string;
  destinationTarget: string;
  protocol: string;
  piiClassification: string;
  recordsIntercepted: number;
  matchedPolicyId: string;
  outcome: 'Blocked' | 'Quarantined' | 'Allowed (Audit)';
  inspectionLatencyMs: number;
}

export interface PlaybookRule {
  id: string;
  name: string;
  triggerCondition: string;
  targetTactic: string;
  actions: string[];
  mode: 'Autonomous' | 'Approval Required';
  enabled: boolean;
  executions24h: number;
  meanResponseSeconds: number;
  lastTriggeredIso: string;
}

export interface PlaybookExecutionLog {
  id: string;
  playbookId: string;
  playbookName: string;
  incidentId: string;
  timestampIso: string;
  stepsCompleted: string[];
  durationMs: number;
  outcome: 'Success' | 'Pending Approval';
}

export interface SiemConnector {
  id: string;
  vendor: 'Splunk Enterprise Security' | 'Microsoft Sentinel' | 'IBM QRadar' | 'Elastic Security';
  endpointUrl: string;
  format: SiemFormat;
  status: 'Connected' | 'Paused' | 'Error';
  eventsPerSecond: number;
  minSeverity: SeverityLevel;
  forwardDlpEvents: boolean;
  forwardAiAnomalies: boolean;
  lastAckIso: string;
  lastTestPayload?: string;
}

export interface ComplianceFrameworkScore {
  id: string;
  framework: string;
  authority: string;
  readinessPercent: number;
  maturityLabel: string;
  controlsPassing: number;
  controlsTotal: number;
  keyFinding: string;
}

export interface HourlyTelemetryPoint {
  hourLabel: string;
  attacksBlocked: number;
  piiAttemptsStopped: number;
  aiAnomaliesTriaged: number;
}

export interface AiThreatAnalysis {
  threatClassification: string;
  severityAssessment: SeverityLevel;
  confidenceScore: number;
  customerDataExposureRisk: string;
  mitreMapping: string;
  attackVectorBreakdown: string;
  recommendedAutomatedActions: string[];
  siemCorrelationQuery: string;
}
