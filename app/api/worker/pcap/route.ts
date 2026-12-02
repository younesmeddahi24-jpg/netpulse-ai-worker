import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { NextResponse } from "next/server";
import {
  execFileAsync,
  getTsharkBinary,
  getWorkerCorsHeaders,
  parseTsharkPcapOutput,
  probeBinary,
} from "@/lib/cloudWorker";
import { runFallbackLocalThreatEngine } from "@/lib/fallbackThreatEngine";
import type { CompanionRawHost } from "@/types/netpulse";

export const runtime = "nodejs";
const MAX_PCAP_BYTES = 25 * 1024 * 1024; // 25 MB

export async function OPTIONS(req: Request) {
  return new NextResponse(null, { status: 204, headers: getWorkerCorsHeaders(req) });
}

export async function POST(req: Request) {
  const headers = getWorkerCorsHeaders(req);
  let tempFilePath: string | null = null;

  try {
    const tsharkBin = getTsharkBinary();
    const probe = await probeBinary(tsharkBin, ["--version"]);
    if (!probe.installed) {
      return NextResponse.json(
        {
          error:
            "Wireshark (tshark) is niet geïnstalleerd op deze server. Deploy de meegeleverde Dockerfile naar Render, Railway of Fly.io voor Cloud PCAP-analyse.",
        },
        { status: 503, headers }
      );
    }

    const formData = await req.formData();
    const file = formData.get("file");
    if (!(file instanceof File)) {
      return NextResponse.json(
        { error: "Upload een geldig .pcap of .pcapng bestand in het veld 'file'." },
        { status: 400, headers }
      );
    }

    if (file.size === 0 || file.size > MAX_PCAP_BYTES) {
      return NextResponse.json(
        { error: "PCAP-bestand moet tussen 1 byte en 25 MB groot zijn." },
        { status: 400, headers }
      );
    }

    const safeExt = file.name.toLowerCase().endsWith(".pcapng") ? ".pcapng" : ".pcap";
    tempFilePath = path.join(os.tmpdir(), `netpulse_${Date.now()}_${Math.random().toString(36).slice(2)}${safeExt}`);
    const arrayBuffer = await file.arrayBuffer();
    await fs.writeFile(tempFilePath, Buffer.from(arrayBuffer));

    const startedAt = Date.now();
    const { stdout } = await execFileAsync(
      tsharkBin,
      [
        "-r",
        tempFilePath,
        "-T",
        "fields",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "_ws.col.Protocol",
        "-e",
        "dns.qry.name",
        "-e",
        "tls.handshake.extensions_server_name",
        "-e",
        "frame.len",
        "-E",
        "separator=|",
        "-E",
        "occurrence=f",
      ],
      { timeout: 30000, maxBuffer: 25 * 1024 * 1024 }
    );

    const flowsByIp = parseTsharkPcapOutput(stdout);
    const hosts: CompanionRawHost[] = Object.entries(flowsByIp)
      .sort((a, b) => b[1].totalPacketsCaptured - a[1].totalPacketsCaptured)
      .slice(0, 50)
      .map(([ip, traffic]) => ({
        ip,
        mac: "PCAP-CAPTURE",
        vendor: "Observed in PCAP",
        ports: [],
        traffic,
      }));

    const report = runFallbackLocalThreatEngine({
      osPlatform: os.platform(),
      activeInterface: `pcap:${file.name}`,
      localSubnet: file.name,
      privilegeDegraded: false,
      warnings: hosts.length === 0 ? ["Geen IPv4/IPv6-pakketten gevonden in dit PCAP-bestand."] : [],
      durationMs: Date.now() - startedAt,
      hosts,
    });

    return NextResponse.json(
      {
        ...report,
        engineModelUsed: "cloud-docker-tshark-pcap",
      },
      { status: 200, headers }
    );
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "PCAP tshark-analyse mislukt." },
      { status: 400, headers }
    );
  } finally {
    if (tempFilePath) {
      await fs.unlink(tempFilePath).catch(() => {});
    }
  }
}
