import { NextResponse } from "next/server";
import type { WorkspaceSyncRequest, WorkspaceSyncResponse } from "@/types/netpulse";

export const runtime = "nodejs";

export async function POST(request: Request) {
  try {
    const body = (await request.json()) as WorkspaceSyncRequest;
    const report = body?.report;

    if (!report || !Array.isArray(report.devices)) {
      return NextResponse.json(
        { error: "A valid real ScanReport payload is required for Workspace Sync." },
        { status: 400 }
      );
    }

    const payloadPreview: WorkspaceSyncResponse["payloadPreview"] = {
      reportId: report.id,
      timestamp: report.timestamp,
      mode: report.mode,
      networkHealthScore: report.networkHealthScore,
      deviceCount: report.devices.length,
      criticalCount: report.devices.filter((d) => d.riskLevel === "critical").length,
      warningCount: report.devices.filter((d) => d.riskLevel === "warning").length,
      safeCount: report.devices.filter((d) => d.riskLevel === "safe").length,
      targetSummary:
        report.mode === "public_domain_audit" && report.domainAudit
          ? report.domainAudit.hostname
          : `${report.devices.length} LAN host(s)`,
    };

    const webhookUrl =
      (typeof body.webhookUrl === "string" && body.webhookUrl.trim()) ||
      process.env.GOOGLE_WORKSPACE_WEBHOOK_URL?.trim() ||
      "";

    if (!webhookUrl) {
      const previewResponse: WorkspaceSyncResponse = {
        synced: false,
        configured: false,
        message:
          "No Google Apps Script Webhook URL configured yet. Set GOOGLE_WORKSPACE_WEBHOOK_URL or supply webhookUrl in settings to push this report.",
        payloadPreview,
      };
      return NextResponse.json(previewResponse, { status: 200 });
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(webhookUrl);
      if (!["http:", "https:"].includes(parsedUrl.protocol)) {
        throw new Error("Unsupported protocol");
      }
    } catch {
      return NextResponse.json(
        { error: "Invalid webhookUrl. Must be a valid https:// Google Apps Script Web App URL." },
        { status: 400 }
      );
    }

    const upstream = await fetch(parsedUrl.toString(), {
      method: "POST",
      signal: AbortSignal.timeout(10000),
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "NetPulseAI-WorkspaceSync/1.0",
      },
      body: JSON.stringify({
        source: "NetPulse AI (by Zytron)",
        summary: payloadPreview,
        report,
      }),
    });

    const responseText = await upstream.text();
    if (!upstream.ok) {
      return NextResponse.json(
        {
          synced: false,
          configured: true,
          statusCode: upstream.status,
          error: `Google Workspace webhook returned HTTP ${upstream.status}.`,
          webhookResponse: responseText.slice(0, 300),
          payloadPreview,
        },
        { status: 502 }
      );
    }

    const okResponse: WorkspaceSyncResponse = {
      synced: true,
      configured: true,
      statusCode: upstream.status,
      message: "ScanReport synced to Google Sheets & Docs webhook.",
      webhookResponse: responseText.slice(0, 300),
      payloadPreview,
    };
    return NextResponse.json(okResponse, { status: 200 });
  } catch (err) {
    const isTimeout = err instanceof Error && err.name === "TimeoutError";
    return NextResponse.json(
      {
        error: isTimeout
          ? "Google Workspace webhook timed out after 10 seconds."
          : err instanceof Error
            ? err.message
            : "Workspace sync failed.",
      },
      { status: isTimeout ? 504 : 500 }
    );
  }
}
