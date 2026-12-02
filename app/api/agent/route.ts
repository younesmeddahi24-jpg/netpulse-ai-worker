import { GoogleGenAI } from "@google/genai";
import { NextResponse } from "next/server";
import {
  runFallbackDomainThreatEngine,
  runFallbackLocalThreatEngine,
} from "@/lib/fallbackThreatEngine";
import type {
  AgentApiRequest,
  RealDevice,
  RiskSeverity,
  ScanReport,
} from "@/types/netpulse";

export const runtime = "nodejs";

/**
 * Gemini Structured JSON Output schema matching RealDevice enrichments.
 * Uses `gemini-4-hydrogen` by default (replaces deprecated `gemini-2.5-flash`).
 */
const THREAT_ENRICHMENT_SCHEMA = {
  type: "object",
  properties: {
    networkHealthScore: { type: "number" },
    devices: {
      type: "array",
      items: {
        type: "object",
        properties: {
          ip: { type: "string" },
          deviceType: { type: "string" },
          trustScore: { type: "number" },
          riskLevel: { type: "string", enum: ["safe", "warning", "critical"] },
          plainSummary: { type: "string" },
          technicalReason: { type: "string" },
          remediationSteps: { type: "array", items: { type: "string" } },
          firewallCommand: { type: "string" },
        },
        required: [
          "ip",
          "deviceType",
          "trustScore",
          "riskLevel",
          "plainSummary",
          "technicalReason",
          "remediationSteps",
          "firewallCommand",
        ],
      },
    },
  },
  required: ["networkHealthScore", "devices"],
};

interface AiDeviceEnrichment {
  ip: string;
  deviceType: string;
  trustScore: number;
  riskLevel: RiskSeverity;
  plainSummary: string;
  technicalReason: string;
  remediationSteps: string[];
  firewallCommand: string;
}

interface AiEnrichmentPayload {
  networkHealthScore: number;
  devices: AiDeviceEnrichment[];
}

function clampScore(value: unknown, fallback: number): number {
  const num = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(0, Math.min(100, Math.round(num)));
}

function mergeAiEnrichmentIntoReport(
  baseReport: ScanReport,
  aiOutput: AiEnrichmentPayload,
  modelName: string
): ScanReport {
  const enrichmentByIp = new Map<string, AiDeviceEnrichment>();
  for (const item of aiOutput.devices || []) {
    if (item && typeof item.ip === "string") {
      enrichmentByIp.set(item.ip.trim(), item);
    }
  }

  // Strictly anchor to real discovered devices — never allow invented IPs
  const enrichedDevices: RealDevice[] = baseReport.devices.map((realDev) => {
    const aiDev = enrichmentByIp.get(realDev.ip);
    if (!aiDev) return realDev;

    const validRisk: RiskSeverity =
      aiDev.riskLevel === "critical" ||
      aiDev.riskLevel === "warning" ||
      aiDev.riskLevel === "safe"
        ? aiDev.riskLevel
        : realDev.riskLevel;

    return {
      ...realDev,
      deviceType: aiDev.deviceType?.trim() || realDev.deviceType,
      trustScore: clampScore(aiDev.trustScore, realDev.trustScore),
      riskLevel: validRisk,
      plainSummary: aiDev.plainSummary?.trim() || realDev.plainSummary,
      technicalReason: aiDev.technicalReason?.trim() || realDev.technicalReason,
      remediationSteps:
        Array.isArray(aiDev.remediationSteps) && aiDev.remediationSteps.length > 0
          ? aiDev.remediationSteps.filter((s) => typeof s === "string" && s.trim().length > 0)
          : realDev.remediationSteps,
      firewallCommand: aiDev.firewallCommand?.trim() || realDev.firewallCommand,
    };
  });

  return {
    ...baseReport,
    networkHealthScore: clampScore(aiOutput.networkHealthScore, baseReport.networkHealthScore),
    devices: enrichedDevices,
    engineModelUsed: modelName,
  };
}

export async function POST(request: Request) {
  try {
    const body = (await request.json()) as AgentApiRequest;

    let baseReport: ScanReport;
    if (body?.mode === "local_deep_scan") {
      if (!body.companionPayload) {
        return NextResponse.json(
          { error: "Missing companionPayload for local_deep_scan threat analysis." },
          { status: 400 }
        );
      }
      baseReport = runFallbackLocalThreatEngine(body.companionPayload, body.trace);
    } else if (body?.mode === "public_domain_audit") {
      if (!body.domainAudit) {
        return NextResponse.json(
          { error: "Missing domainAudit for public_domain_audit threat analysis." },
          { status: 400 }
        );
      }
      baseReport = runFallbackDomainThreatEngine(
        body.domainAudit,
        body.osPlatform || "win32",
        body.trace
      );
    } else {
      return NextResponse.json(
        { error: "Invalid mode. Expected 'local_deep_scan' or 'public_domain_audit'." },
        { status: 400 }
      );
    }

    const apiKey = process.env.GEMINI_API_KEY?.trim();
    const configuredModel = process.env.GEMINI_MODEL?.trim() || "gemini-4-hydrogen";

    if (!apiKey || baseReport.devices.length === 0) {
      return NextResponse.json(baseReport, { status: 200 });
    }

    try {
      const ai = new GoogleGenAI({ apiKey });
      const osTarget = body.osPlatform || body.companionPayload?.osPlatform || "win32";

      const prompt = `You are NetPulse AI (by Zytron), a Principal Cybersecurity Threat Reasoning Engine.
CRITICAL POLICY: Analyze ONLY the real telemetry provided below. NEVER invent devices, IPs, ports, or traffic.
For every real IP in the input:
1. Translate MAC vendor + OS + ports into a clear human-readable deviceType (e.g. "Samsung Galaxy Mobile", "PlayStation Console", "HP Windows PC", "Router Gateway", or flag unknown devices).
2. Provide a plain-language summary (plainSummary) and concrete CVE/port/protocol technicalReason.
3. Provide actionable remediationSteps and an exact OS-specific firewallCommand for platform "${osTarget}" (PowerShell New-NetFirewallRule for win32, ufw for linux/darwin) targeting that device's real IP and highest-risk open port.
4. Score trustScore (0-100) and riskLevel ("safe" | "warning" | "critical").

Mode: ${body.mode}
Real Telemetry:
${JSON.stringify(
  body.mode === "local_deep_scan" ? body.companionPayload : body.domainAudit
)}`;

      const interaction = await ai.interactions.create({
        model: configuredModel,
        input: prompt,
        response_format: THREAT_ENRICHMENT_SCHEMA,
        response_mime_type: "application/json",
      });

      const rawText = interaction.output_text;
      if (rawText) {
        const parsed = JSON.parse(rawText) as AiEnrichmentPayload;
        const enrichedReport = mergeAiEnrichmentIntoReport(baseReport, parsed, configuredModel);
        return NextResponse.json(enrichedReport, { status: 200 });
      }
    } catch (aiErr) {
      const fallbackWarning = `AI enrichment fell back to deterministic threat engine (${
        aiErr instanceof Error ? aiErr.message : "API unavailable"
      }).`;
      return NextResponse.json(
        {
          ...baseReport,
          warnings: [...(baseReport.warnings || []), fallbackWarning],
        },
        { status: 200 }
      );
    }

    return NextResponse.json(baseReport, { status: 200 });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Agent reasoning engine failed." },
      { status: 500 }
    );
  }
}
