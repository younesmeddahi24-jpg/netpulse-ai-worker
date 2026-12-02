import { NextResponse } from "next/server";
import { auditPublicDomain } from "@/lib/domainAuditor";
import type {
  CompanionDeepScanPayload,
  CompanionRawHost,
  ScanApiRequest,
  ScanApiResponse,
} from "@/types/netpulse";

export const runtime = "nodejs";

function isValidCompanionHost(host: unknown): host is CompanionRawHost {
  if (!host || typeof host !== "object") return false;
  const h = host as Record<string, unknown>;
  return (
    typeof h.ip === "string" &&
    h.ip.trim().length > 0 &&
    typeof h.mac === "string" &&
    typeof h.vendor === "string" &&
    Array.isArray(h.ports) &&
    Boolean(h.traffic && typeof h.traffic === "object")
  );
}

function validateCompanionPayload(payload: unknown): CompanionDeepScanPayload {
  if (!payload || typeof payload !== "object") {
    throw new Error("Missing real companionPayload from local NetPulse Companion Agent.");
  }
  const p = payload as Record<string, unknown>;
  if (!Array.isArray(p.hosts)) {
    throw new Error("Invalid companionPayload: 'hosts' must be an array of real discovered hosts.");
  }
  const validHosts = p.hosts.filter(isValidCompanionHost);
  return {
    osPlatform: typeof p.osPlatform === "string" ? p.osPlatform : process.platform,
    activeInterface: typeof p.activeInterface === "string" ? p.activeInterface : "unknown",
    localSubnet: typeof p.localSubnet === "string" ? p.localSubnet : "unknown",
    privilegeDegraded: Boolean(p.privilegeDegraded),
    warnings: Array.isArray(p.warnings)
      ? p.warnings.filter((w): w is string => typeof w === "string")
      : [],
    durationMs: typeof p.durationMs === "number" ? p.durationMs : 0,
    hosts: validHosts,
  };
}

export async function POST(request: Request) {
  try {
    const body = (await request.json()) as ScanApiRequest;

    if (body?.mode === "public_domain_audit") {
      const target = typeof body.target === "string" ? body.target.trim() : "";
      if (!target) {
        return NextResponse.json(
          { error: "Provide a valid public URL, domain name, or public IP address." },
          { status: 400 }
        );
      }

      const domainAudit = await auditPublicDomain(target);
      const response: ScanApiResponse = {
        mode: "public_domain_audit",
        domainAudit,
        warnings: [],
        scannedAt: domainAudit.auditedAt,
      };
      return NextResponse.json(response, { status: 200 });
    }

    if (body?.mode === "local_deep_scan") {
      const validated = validateCompanionPayload(body.companionPayload);
      const response: ScanApiResponse = {
        mode: "local_deep_scan",
        companionPayload: validated,
        warnings: validated.warnings,
        scannedAt: new Date().toISOString(),
      };
      return NextResponse.json(response, { status: 200 });
    }

    return NextResponse.json(
      { error: "Invalid mode. Expected 'local_deep_scan' or 'public_domain_audit'." },
      { status: 400 }
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : "Scan execution failed.";
    return NextResponse.json({ error: message }, { status: 400 });
  }
}
