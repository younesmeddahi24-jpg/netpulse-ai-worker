import { execFile } from "node:child_process";
import fs from "node:fs";
import { promisify } from "node:util";
import type { CompanionRawHost, PacketFlowSummary } from "@/types/netpulse";

export const execFileAsync = promisify(execFile);

export function getWorkerCorsHeaders(req?: Request): Record<string, string> {
  const origin = req?.headers.get("origin") || "*";
  const allowedOrigin =
    origin === "*" ||
    origin.endsWith(".web.app") ||
    origin.endsWith(".firebaseapp.com") ||
    /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin)
      ? origin
      : "*";

  return {
    "Access-Control-Allow-Origin": allowedOrigin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
  };
}

export function resolveBin(defaultName: string, extraPaths: string[]): string {
  for (const p of extraPaths) {
    if (fs.existsSync(p)) return p;
  }
  return defaultName;
}

export function getNmapBinary(): string {
  return resolveBin("nmap", [
    "/usr/bin/nmap",
    "/usr/local/bin/nmap",
    "/opt/homebrew/bin/nmap",
    "C:\\Program Files (x86)\\Nmap\\nmap.exe",
    "C:\\Program Files\\Nmap\\nmap.exe",
  ]);
}

export function getTsharkBinary(): string {
  return resolveBin("tshark", [
    "/usr/bin/tshark",
    "/usr/local/bin/tshark",
    "/opt/homebrew/bin/tshark",
    "C:\\Program Files\\Wireshark\\tshark.exe",
  ]);
}

export async function probeBinary(
  bin: string,
  args: string[]
): Promise<{ installed: boolean; version?: string }> {
  try {
    const { stdout, stderr } = await execFileAsync(bin, args, { timeout: 5000 });
    const line = `${stdout || ""}\n${stderr || ""}`
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l.length > 0);
    return { installed: true, version: line?.slice(0, 140) };
  } catch {
    return { installed: false };
  }
}

function decodeXml(str: string): string {
  return str
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}

function attr(tag: string, name: string): string | undefined {
  const m = tag.match(new RegExp(`\\b${name}="([^"]*)"`, "i"));
  return m ? decodeXml(m[1]) : undefined;
}

export function parseNmapXmlHosts(xml: string): CompanionRawHost[] {
  const hosts: CompanionRawHost[] = [];
  const blocks = xml.match(/<host\b[\s\S]*?<\/host>/gi) || [];

  for (const block of blocks) {
    const statusTag = (block.match(/<status\b[^>]*>/i) || [])[0] || "";
    if (attr(statusTag, "state") !== "up") continue;

    let ip = "";
    let mac = "PUBLIC-WAN";
    let vendor = "Cloud / Public Host";

    for (const addrTag of block.match(/<address\b[^>]*>/gi) || []) {
      const t = attr(addrTag, "addrtype");
      const v = attr(addrTag, "addr") || "";
      if (t === "ipv4" || (t === "ipv6" && !ip)) ip = v;
      if (t === "mac") {
        mac = v.toUpperCase();
        vendor = attr(addrTag, "vendor") || vendor;
      }
    }
    if (!ip) continue;

    const hostTag = (block.match(/<hostname\b[^>]*>/i) || [])[0];
    const hostname = hostTag ? attr(hostTag, "name") : undefined;

    const timesTag = (block.match(/<times\b[^>]*>/i) || [])[0];
    const srtt = timesTag ? Number(attr(timesTag, "srtt")) : NaN;
    const latencyMs = Number.isFinite(srtt) ? Number((srtt / 1000).toFixed(2)) : undefined;

    const osTag = (block.match(/<osmatch\b[^>]*>/i) || [])[0];
    const osGuess = osTag ? attr(osTag, "name") : undefined;
    const osAcc = osTag ? Number(attr(osTag, "accuracy")) : NaN;

    const ports: CompanionRawHost["ports"] = [];
    for (const pBlock of block.match(/<port\b[\s\S]*?<\/port>/gi) || []) {
      const openTag = (pBlock.match(/<port\b[^>]*>/i) || [])[0] || "";
      const stateTag = (pBlock.match(/<state\b[^>]*>/i) || [])[0] || "";
      if (attr(stateTag, "state") !== "open") continue;

      const svcTag = (pBlock.match(/<service\b[^>]*>/i) || [])[0] || "";
      const portNum = Number(attr(openTag, "portid"));
      const protocol = (attr(openTag, "protocol") || "tcp").toLowerCase() === "udp" ? "udp" : "tcp";

      if (Number.isInteger(portNum) && portNum > 0) {
        ports.push({
          port: portNum,
          protocol,
          state: "open",
          service: attr(svcTag, "name") || "unknown",
          product: attr(svcTag, "product"),
          version: attr(svcTag, "version"),
        });
      }
    }

    hosts.push({
      ip,
      mac,
      vendor,
      hostname,
      osGuess,
      osAccuracy: Number.isFinite(osAcc) ? osAcc : undefined,
      latencyMs,
      ports,
      traffic: {
        topProtocols: {},
        dnsQueries: hostname ? [hostname] : [],
        tlsSniDomains: [],
        unencryptedAlerts: [],
        totalPacketsCaptured: ports.length,
        bytesTransferred: 0,
      },
    });
  }

  return hosts;
}

const CLEARTEXT = new Set(["HTTP", "FTP", "TELNET", "SNMP", "TFTP", "POP", "IMAP", "SMTP"]);

export function parseTsharkPcapOutput(raw: string): Record<string, PacketFlowSummary> {
  const map = new Map<
    string,
    {
      topProtocols: Record<string, number>;
      dns: Set<string>;
      sni: Set<string>;
      alerts: Set<string>;
      packets: number;
      bytes: number;
    }
  >();

  const ensure = (ip: string) => {
    let entry = map.get(ip);
    if (!entry) {
      entry = {
        topProtocols: {},
        dns: new Set(),
        sni: new Set(),
        alerts: new Set(),
        packets: 0,
        bytes: 0,
      };
      map.set(ip, entry);
    }
    return entry;
  };

  for (const line of (raw || "").split(/\r?\n/)) {
    if (!line.trim()) continue;
    const [srcRaw, dstRaw, protoRaw, dnsRaw, sniRaw, lenRaw] = line.split("|");
    const src = (srcRaw || "").trim();
    const dst = (dstRaw || "").trim();
    const proto = ((protoRaw || "").trim() || "RAW").toUpperCase();
    const dnsQry = (dnsRaw || "").trim();
    const sni = (sniRaw || "").trim();
    const len = Number(lenRaw || 0) || 0;

    if (src) {
      const s = ensure(src);
      s.packets += 1;
      s.bytes += len;
      s.topProtocols[proto] = (s.topProtocols[proto] || 0) + 1;
      if (dnsQry) s.dns.add(dnsQry);
      if (sni) s.sni.add(sni);
      if (CLEARTEXT.has(proto)) {
        s.alerts.add(`Unencrypted ${proto} traffic from ${src} -> ${dst || "peer"}`);
      }
    }
    if (dst && dst !== src) {
      const d = ensure(dst);
      d.packets += 1;
      d.bytes += len;
      d.topProtocols[proto] = (d.topProtocols[proto] || 0) + 1;
    }
  }

  const out: Record<string, PacketFlowSummary> = {};
  for (const [ip, v] of map.entries()) {
    out[ip] = {
      topProtocols: v.topProtocols,
      dnsQueries: Array.from(v.dns).slice(0, 25),
      tlsSniDomains: Array.from(v.sni).slice(0, 25),
      unencryptedAlerts: Array.from(v.alerts).slice(0, 15),
      totalPacketsCaptured: v.packets,
      bytesTransferred: v.bytes,
    };
  }
  return out;
}
