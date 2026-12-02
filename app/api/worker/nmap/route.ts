import os from "node:os";
import { NextResponse } from "next/server";
import {
  execFileAsync,
  getNmapBinary,
  getWorkerCorsHeaders,
  parseNmapXmlHosts,
  probeBinary,
} from "@/lib/cloudWorker";
import { auditPublicDomain, normalizeAuditTarget } from "@/lib/domainAuditor";
import { runFallbackLocalThreatEngine } from "@/lib/fallbackThreatEngine";

export const runtime = "nodejs";

export async function OPTIONS(req: Request) {
  return new NextResponse(null, { status: 204, headers: getWorkerCorsHeaders(req) });
}

export async function POST(req: Request) {
  const headers = getWorkerCorsHeaders(req);
  try {
    const body = await req.json();
    const rawTarget = typeof body?.target === "string" ? body.target : "";
    const { hostname } = normalizeAuditTarget(rawTarget);

    const nmapBin = getNmapBinary();
    const nmapProbe = await probeBinary(nmapBin, ["--version"]);
    if (!nmapProbe.installed) {
      return NextResponse.json(
        {
          error:
            "Nmap is niet geïnstalleerd op deze server. Deploy de meegeleverde Dockerfile naar Render, Railway of Fly.io om Cloud Nmap direct in de browser te draaien.",
        },
        { status: 503, headers }
      );
    }

    const startedAt = Date.now();
    const [nmapExec, domainAudit] = await Promise.all([
      execFileAsync(
        nmapBin,
        ["-sV", "-T4", "--top-ports", "100", "--host-timeout", "35s", "-oX", "-", hostname],
        { timeout: 60000, maxBuffer: 15 * 1024 * 1024 }
      ),
      auditPublicDomain(rawTarget).catch(() => undefined),
    ]);

    const hosts = parseNmapXmlHosts(nmapExec.stdout);
    const report = runFallbackLocalThreatEngine({
      osPlatform: os.platform(),
      activeInterface: "cloud-docker-eth0",
      localSubnet: hostname,
      privilegeDegraded: false,
      warnings: [],
      durationMs: Date.now() - startedAt,
      hosts,
    });

    return NextResponse.json(
      {
        ...report,
        mode: "public_domain_audit",
        domainAudit,
        engineModelUsed: "cloud-docker-nmap",
      },
      { status: 200, headers }
    );
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Cloud Nmap scan mislukt." },
      { status: 400, headers }
    );
  }
}
