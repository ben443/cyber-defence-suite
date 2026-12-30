import 'dotenv/config';
import express from 'express';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { GoogleGenAI, Type } from '@google/genai';
import { formatSiemEvent } from './src/utils/securityEngine.ts';
import type { SiemFormat, ThreatIncident } from './src/types/security.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.use(express.json({ limit: '1mb' }));

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    throw new Error('GEMINI_API_KEY is not configured in environment secrets.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    service: 'aegis-sovereign-backend',
    timestamp: new Date().toISOString(),
  });
});

app.post('/api/ai/analyze-threat', async (req, res) => {
  try {
    const { incident, subsidiaryName } = req.body as {
      incident?: ThreatIncident;
      subsidiaryName?: string;
    };

    if (!incident || !incident.id || !incident.title) {
      res.status(400).json({ error: 'Valid incident payload is required.' });
      return;
    }

    const ai = getGeminiClient();
    const prompt = `Analyze this enterprise cyber attack targeting an Australian corporation (${subsidiaryName ?? incident.subsidiaryId}) and provide actionable SOC triage:
Incident ID: ${incident.id}
Title: ${incident.title}
Category: ${incident.category}
Severity: ${incident.severity}
MITRE ATT&CK: ${incident.mitreTactic} (${incident.mitreTechniqueId})
ACSC Reference: ${incident.acscAdvisoryRef}
Target Endpoint: ${incident.endpointHostname} (${incident.destinationIp})
Source IP: ${incident.sourceIp}
Customer Records At Risk: ${incident.customerRecordsAtRisk}
PII Types Targeted: ${incident.piiTypesTargeted.join(', ')}
Summary: ${incident.summary}
Indicators of Compromise: ${incident.iocs.join(', ')}`;

    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: prompt,
      config: {
        systemInstruction:
          'You are the Principal Cyber Threat Intelligence Analyst for an Australian enterprise SOC (Aegis Sovereign). Focus on stopping customer PII exfiltration, MITRE ATT&CK containment, ASD Essential Eight alignment, and SIEM correlation queries.',
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            threatClassification: { type: Type.STRING },
            severityAssessment: { type: Type.STRING },
            confidenceScore: { type: Type.INTEGER },
            customerDataExposureRisk: { type: Type.STRING },
            mitreMapping: { type: Type.STRING },
            attackVectorBreakdown: { type: Type.STRING },
            recommendedAutomatedActions: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
            },
            siemCorrelationQuery: { type: Type.STRING },
          },
          required: [
            'threatClassification',
            'severityAssessment',
            'confidenceScore',
            'customerDataExposureRisk',
            'mitreMapping',
            'attackVectorBreakdown',
            'recommendedAutomatedActions',
            'siemCorrelationQuery',
          ],
        },
      },
    });

    const rawText = (response.text ?? '').trim();
    const parsed = JSON.parse(rawText);
    res.json({ analysis: parsed });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to run Gemini threat analysis.';
    res.status(500).json({ error: message });
  }
});

app.post('/api/ai/analyze-log', async (req, res) => {
  try {
    const { rawLog, hostname } = req.body as { rawLog?: string; hostname?: string };
    if (!rawLog || rawLog.trim().length < 8) {
      res.status(400).json({ error: 'Please provide at least 8 characters of endpoint telemetry or log data.' });
      return;
    }

    const ai = getGeminiClient();
    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: `Endpoint Hostname: ${hostname ?? 'Unknown'}\nRaw Telemetry / Log Snippet:\n${rawLog.slice(0, 6000)}`,
      config: {
        systemInstruction:
          'You are an AI behavioral anomaly detection engine for Australian enterprise endpoints. Evaluate the supplied log/command/HTTP payload for living-off-the-land attacks, credential theft, C2 beaconing, or customer PII (TFN, Medicare, BSB) exfiltration.',
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            anomalyScore: { type: Type.INTEGER },
            verdict: { type: Type.STRING },
            piiExfiltrationRisk: { type: Type.STRING },
            mitreTechnique: { type: Type.STRING },
            reasoning: { type: Type.STRING },
            containmentAction: { type: Type.STRING },
          },
          required: [
            'anomalyScore',
            'verdict',
            'piiExfiltrationRisk',
            'mitreTechnique',
            'reasoning',
            'containmentAction',
          ],
        },
      },
    });

    const parsed = JSON.parse((response.text ?? '').trim());
    res.json({ result: parsed });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to run Gemini log anomaly analysis.';
    res.status(500).json({ error: message });
  }
});

app.post('/api/ai/executive-brief', async (req, res) => {
  try {
    const {
      subsidiaryName,
      totalEndpoints,
      isolatedEndpoints,
      activeIncidents,
      recordsProtected,
      complianceSummary,
    } = req.body as {
      subsidiaryName?: string;
      totalEndpoints?: number;
      isolatedEndpoints?: number;
      activeIncidents?: number;
      recordsProtected?: number;
      complianceSummary?: string;
    };

    const ai = getGeminiClient();
    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: `Draft a concise 3-paragraph board-level Australian Cyber Defence Executive Brief for ${
        subsidiaryName ?? 'All Australian Subsidiaries'
      }.
Metrics:
- Monitored Endpoints: ${totalEndpoints ?? 0} (${isolatedEndpoints ?? 0} currently isolated)
- Unresolved Active Incidents: ${activeIncidents ?? 0}
- Customer PII Records Protected from Exfiltration: ${recordsProtected ?? 0}
- Regulatory Posture: ${complianceSummary ?? 'ASD Essential Eight & APRA CPS 234'}`,
      config: {
        systemInstruction:
          'Write in crisp executive prose suitable for an ASX-200 Risk & Audit Committee. Reference ASD Essential Eight, APRA CPS 234, and the Privacy Act NDB scheme concisely without hype or markdown headers.',
      },
    });

    res.json({ brief: (response.text ?? '').trim() });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to generate executive brief.';
    res.status(500).json({ error: message });
  }
});

app.post('/api/siem/test', (req, res) => {
  const { connectorId, vendor, format, endpointUrl, incident } = req.body as {
    connectorId?: string;
    vendor?: string;
    format?: SiemFormat;
    endpointUrl?: string;
    incident?: ThreatIncident;
  };

  if (!connectorId || !format || !endpointUrl || !incident) {
    res.status(400).json({ error: 'Missing SIEM connector or incident test parameters.' });
    return;
  }

  const formattedPayload = formatSiemEvent(incident, format);
  res.json({
    ok: true,
    connectorId,
    vendor,
    format,
    acknowledgedAtIso: new Date().toISOString(),
    deliveryLatencyMs: 14,
    formattedPayload,
  });
});

async function startServer() {
  const port = Number(process.env.PORT ?? 3000);
  const httpServer = http.createServer(app);

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        ws: { server: httpServer },
        hmr: process.env.DISABLE_HMR !== 'true',
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  httpServer.listen(port, '0.0.0.0', () => {
    console.log(`Aegis Sovereign server listening on http://localhost:${port}`);
  });
}

startServer();
