import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildLiveDefenceStages,
  calculateAnomalyScore,
  calculateCompliancePosture,
  createSimulatedAttack,
  createTailoredBusinessPackage,
  evaluatePiiExfiltration,
  formatSiemEvent,
} from './securityEngine';
import type { DlpPolicy, EndpointNode, PlaybookRule, Subsidiary, ThreatIncident } from '../types/security';

test('calculateAnomalyScore returns Nominal for healthy baseline telemetry', () => {
  const result = calculateAnomalyScore({
    cpuBaselineDeviation: 8,
    outboundTrafficMultiplier: 1.1,
    unsignedBinaryCount: 0,
    privilegeEscalationAttempt: false,
    offHoursAuthAnomaly: false,
    suspiciousChildProcesses: 0,
  });

  assert.equal(result.riskLevel, 'Nominal');
  assert.ok(result.score < 35);
});

test('calculateAnomalyScore returns Critical when privilege escalation and egress spike occur', () => {
  const result = calculateAnomalyScore({
    cpuBaselineDeviation: 80,
    outboundTrafficMultiplier: 7.5,
    unsignedBinaryCount: 2,
    privilegeEscalationAttempt: true,
    offHoursAuthAnomaly: true,
    suspiciousChildProcesses: 3,
  });

  assert.equal(result.riskLevel, 'Critical');
  assert.ok(result.score >= 70);
  assert.ok(result.drivers.length >= 3);
});

test('evaluatePiiExfiltration detects Australian TFN and Medicare patterns and enforces enabled DLP policies', () => {
  const policies: DlpPolicy[] = [
    {
      id: 'dlp-tfn',
      name: 'TFN Egress Block',
      description: 'Block TFN egress',
      regulation: 'Privacy Act 1988',
      patternType: 'TFN',
      thresholdRecords: 1,
      enabled: true,
      action: 'Block & Isolate',
      blockedCount24h: 12,
    },
    {
      id: 'dlp-medicare',
      name: 'Medicare Block',
      description: 'Block Medicare numbers',
      regulation: 'My Health Records Act',
      patternType: 'Medicare',
      thresholdRecords: 1,
      enabled: true,
      action: 'Block & Alert',
      blockedCount24h: 4,
    },
  ];

  const payload = 'Export: TFN 847 291 044, Medicare 2951 84729 1';
  const result = evaluatePiiExfiltration(payload, 2, true, policies);

  assert.equal(result.blocked, true);
  assert.deepEqual(result.matchedRuleIds, ['dlp-tfn', 'dlp-medicare']);
  assert.ok(result.detectedTypes.includes('Australian TFN'));
  assert.ok(result.detectedTypes.includes('Medicare Number'));
});

test('formatSiemEvent generates valid CEF, LEEF, and OCSF JSON outputs', () => {
  const incident: ThreatIncident = {
    id: 'INC-2026-101',
    title: 'Bulk Customer PII Export',
    category: 'Data Exfiltration',
    severity: 'Critical',
    status: 'Contained',
    subsidiaryId: 'pacific-banking',
    endpointId: 'ep-1',
    endpointHostname: 'SYD-CRM-PROD-01',
    sourceIp: '185.220.101.47',
    destinationIp: '10.20.4.15',
    mitreTactic: 'Exfiltration',
    mitreTechniqueId: 'T1048',
    acscAdvisoryRef: 'ACSC-2026-041',
    customerRecordsAtRisk: 25000,
    piiTypesTargeted: ['TFN'],
    aiConfidence: 98,
    detectedAtIso: '2026-12-13T18:00:00.000Z',
    automatedActionTaken: 'Isolated host',
    summary: 'Blocked mass export.',
    iocs: ['185.220.101.47'],
  };

  const cef = formatSiemEvent(incident, 'CEF');
  assert.ok(cef.startsWith('CEF:0|AegisSovereign|CyberDefenceSuite|4.2|T1048|'));
  assert.ok(cef.includes('cn1=25000'));

  const leef = formatSiemEvent(incident, 'LEEF');
  assert.ok(leef.startsWith('LEEF:2.0|AegisSovereign|CyberDefenceSuite|4.2|T1048|'));

  const ocsf = JSON.parse(formatSiemEvent(incident, 'OCSF'));
  assert.equal(ocsf.class_uid, 2004);
  assert.equal(ocsf.unmapped.customer_records_at_risk, 25000);
});

test('calculateCompliancePosture responds dynamically to active critical incidents and DLP policies', () => {
  const endpoints: EndpointNode[] = [
    {
      id: 'ep-1',
      hostname: 'SYD-APP-01',
      subsidiaryId: 'pacific-banking',
      region: 'SYD',
      os: 'RHEL 9',
      ipAddress: '10.1.1.10',
      department: 'Core Banking',
      agentVersion: '4.2.1',
      status: 'Protected',
      anomalyScore: 14,
      riskLevel: 'Nominal',
      anomalyDrivers: [],
      lastHeartbeatIso: '2026-12-13T18:00:00.000Z',
      telemetry: {
        cpuBaselineDeviation: 5,
        outboundTrafficMultiplier: 1,
        unsignedBinaryCount: 0,
        privilegeEscalationAttempt: false,
        offHoursAuthAnomaly: false,
        suspiciousChildProcesses: 0,
      },
    },
  ];
  const dlpPolicies: DlpPolicy[] = [
    {
      id: 'dlp-1',
      name: 'TFN Shield',
      description: 'Protect TFNs',
      regulation: 'Privacy Act',
      patternType: 'TFN',
      thresholdRecords: 1,
      enabled: true,
      action: 'Block & Isolate',
      blockedCount24h: 3,
    },
  ];
  const playbooks: PlaybookRule[] = [
    {
      id: 'pb-1',
      name: 'Auto-Isolate',
      triggerCondition: 'Score >= 85',
      targetTactic: 'Exfiltration',
      actions: ['Isolate Host'],
      mode: 'Autonomous',
      enabled: true,
      executions24h: 4,
      meanResponseSeconds: 1.4,
      lastTriggeredIso: '2026-12-13T18:00:00.000Z',
    },
  ];

  const cleanPosture = calculateCompliancePosture(endpoints, dlpPolicies, playbooks, []);
  const degradedPosture = calculateCompliancePosture(endpoints, dlpPolicies, playbooks, [
    {
      id: 'INC-1',
      title: 'Test Critical',
      category: 'Test',
      severity: 'Critical',
      status: 'Active',
      subsidiaryId: 'pacific-banking',
      endpointId: 'ep-1',
      endpointHostname: 'SYD-APP-01',
      sourceIp: '1.2.3.4',
      destinationIp: '10.1.1.10',
      mitreTactic: 'Exfiltration',
      mitreTechniqueId: 'T1048',
      acscAdvisoryRef: 'ACSC-2026-001',
      customerRecordsAtRisk: 5000,
      piiTypesTargeted: ['TFN'],
      aiConfidence: 99,
      detectedAtIso: '2026-12-13T18:00:00.000Z',
      automatedActionTaken: 'Pending',
      summary: 'Test',
      iocs: [],
    },
  ]);

  assert.ok(cleanPosture[0].readinessPercent > degradedPosture[0].readinessPercent);
});

test('createSimulatedAttack produces valid incident linked to subsidiary and endpoint', () => {
  const subsidiary: Subsidiary = {
    id: 'pacific-banking',
    name: 'Pacific Banking Group',
    sector: 'Financial Services',
    abn: '51 123 456 789',
    headquarters: 'Sydney, NSW',
    primaryRegion: 'SYD',
    endpointCount: 4200,
    complianceTarget: 'APRA CPS 234',
  };
  const endpoint: EndpointNode = {
    id: 'ep-9',
    hostname: 'SYD-DB-09',
    subsidiaryId: 'pacific-banking',
    region: 'SYD',
    os: 'Windows Server 2022',
    ipAddress: '10.12.4.9',
    department: 'Customer Vault',
    agentVersion: '4.2.1',
    status: 'Protected',
    anomalyScore: 12,
    riskLevel: 'Nominal',
    anomalyDrivers: [],
    lastHeartbeatIso: '2026-12-13T18:00:00.000Z',
    telemetry: {
      cpuBaselineDeviation: 5,
      outboundTrafficMultiplier: 1,
      unsignedBinaryCount: 0,
      privilegeEscalationAttempt: false,
      offHoursAuthAnomaly: false,
      suspiciousChildProcesses: 0,
    },
  };

  const incident = createSimulatedAttack(0, subsidiary, endpoint, false);
  assert.equal(incident.status, 'Active');
  assert.equal(incident.subsidiaryId, 'pacific-banking');
  assert.equal(incident.endpointId, 'ep-9');
  assert.ok(incident.customerRecordsAtRisk > 0);
});

test('createTailoredBusinessPackage generates dedicated business, endpoints, incidents, and PII events', () => {
  const pkg = createTailoredBusinessPackage({
    businessName: "Ben's Business",
    sector: 'Commercial Services',
    cityLabel: 'Sydney, NSW',
    region: 'SYD',
    endpointCount: 850,
    complianceTarget: 'ASD Essential Eight ML3',
  });

  assert.equal(pkg.subsidiary.name, "Ben's Business");
  assert.equal(pkg.subsidiary.endpointCount, 850);
  assert.equal(pkg.endpoints.length, 3);
  assert.ok(pkg.endpoints.every((ep) => ep.subsidiaryId === pkg.subsidiary.id));
  assert.ok(pkg.incidents.length >= 2);
  assert.ok(pkg.incidents[0].title.includes("Ben's Business"));
  assert.equal(pkg.piiEvents[0].outcome, 'Blocked');
});

test('buildLiveDefenceStages produces 5 sequential defence stages referencing business and host', () => {
  const pkg = createTailoredBusinessPackage({
    businessName: "Ben's Business",
    sector: 'Commercial Services',
    cityLabel: 'Sydney, NSW',
    region: 'SYD',
    endpointCount: 850,
    complianceTarget: 'ASD Essential Eight ML3',
  });
  const stages = buildLiveDefenceStages(
    pkg.subsidiary.name,
    pkg.incidents[0],
    pkg.endpoints[0].hostname
  );

  assert.equal(stages.length, 5);
  assert.ok(stages[0].detail.includes("Ben's Business"));
  assert.ok(stages[3].detail.includes(pkg.endpoints[0].hostname));
});

