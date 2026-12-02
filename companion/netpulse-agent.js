#!/usr/bin/env node
"use strict";

/**
 * NetPulse AI (by Zytron) — Local Power Companion Agent
 * Zero-dependency Node.js HTTP daemon on http://127.0.0.1:47890
 * Executes real Nmap XML scans and real live Wireshark (tshark) packet captures.
 */

const http = require("node:http");
const os = require("node:os");
const fs = require("node:fs");
const { execFile } = require("node:child_process");
const { promisify } = require("node:util");

const execFileAsync = promisify(execFile);
const PORT = Number(process.env.NETPULSE_COMPANION_PORT || 47890);
const HOST = "127.0.0.1";

function resolveBinary(defaultCmd, candidatePaths) {
  for (const candidate of candidatePaths) {
    try {
      if (fs.existsSync(candidate)) return candidate;
    } catch {
      // ignore fs check errors
    }
  }
  return defaultCmd;
}

function getNmapBin() {
  return resolveBinary("nmap", [
    "C:\\Program Files (x86)\\Nmap\\nmap.exe",
    "C:\\Program Files\\Nmap\\nmap.exe",
    "/opt/homebrew/bin/nmap",
    "/usr/local/bin/nmap",
    "/usr/bin/nmap",
  ]);
}

function getTsharkBin() {
  return resolveBinary("tshark", [
    "C:\\Program Files\\Wireshark\\tshark.exe",
    "C:\\Program Files (x86)\\Wireshark\\tshark.exe",
    "/Applications/Wireshark.app/Contents/MacOS/tshark",
    "/opt/homebrew/bin/tshark",
    "/usr/local/bin/tshark",
    "/usr/bin/tshark",
  ]);
}

async function probeVersion(binPath, args) {
  try {
    const { stdout, stderr } = await execFileAsync(binPath, args, { timeout: 6000 });
    const output = `${stdout || ""}\n${stderr || ""}`;
    const firstLine = output
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l.length > 0);
    return { installed: true, version: firstLine ? firstLine.slice(0, 140) : "detected" };
  } catch {
    return { installed: false, version: undefined };
  }
}

function detectActiveInterface() {
  const interfaces = os.networkInterfaces();
  const candidates = [];

  for (const [name, entries] of Object.entries(interfaces)) {
    if (!Array.isArray(entries)) continue;
    for (const entry of entries) {
      const isIPv4 = entry.family === "IPv4" || entry.family === 4;
      if (!isIPv4 || entry.internal) continue;
      if (!entry.address || entry.address.startsWith("169.254.")) continue;

      const lower = name.toLowerCase();
      let priority = 10;
      if (lower.includes("wi-fi") || lower.includes("wifi") || lower.includes("wlan") || lower === "en0") {
        priority += 25;
      } else if (lower.includes("ethernet") || lower.startsWith("eth") || lower.startsWith("enp")) {
        priority += 20;
      }
      if (
        lower.includes("vethernet") ||
        lower.includes("wsl") ||
        lower.includes("docker") ||
        lower.includes("vmware") ||
        lower.includes("vbox") ||
        lower.includes("virtual") ||
        lower.includes("loopback")
      ) {
        priority -= 40;
      }
      if (
        entry.address.startsWith("192.168.") ||
        entry.address.startsWith("10.") ||
        /^172\.(1[6-9]|2\d|3[0-1])\./.test(entry.address)
      ) {
        priority += 15;
      }

      const octets = entry.address.split(".");
      const subnet24 = `${octets[0]}.${octets[1]}.${octets[2]}.0/24`;

      candidates.push({
        name,
        ip: entry.address,
        mac: (entry.mac || "00:00:00:00:00:00").toUpperCase(),
        subnet: subnet24,
        priority,
      });
    }
  }

  candidates.sort((a, b) => b.priority - a.priority);
  return candidates[0] || null;
}

function decodeXmlEntities(str) {
  if (!str) return "";
  return str
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}

function getAttr(tagStr, attrName) {
  const regex = new RegExp(`\\b${attrName}="([^"]*)"`, "i");
  const match = tagStr.match(regex);
  return match ? decodeXmlEntities(match[1]) : undefined;
}

/**
 * Deterministic zero-dependency Nmap XML parser for <host> blocks.
 */
function parseNmapXml(xmlString, localIface) {
  if (!xmlString || typeof xmlString !== "string") return [];
  const hosts = [];
  const hostBlocks = xmlString.match(/<host\b[\s\S]*?<\/host>/gi) || [];

  for (const block of hostBlocks) {
    const statusTag = (block.match(/<status\b[^>]*>/i) || [])[0] || "";
    const state = getAttr(statusTag, "state");
    if (state !== "up") continue;

    let ip = "";
    let mac = "";
    let vendor = "";

    const addrTags = block.match(/<address\b[^>]*>/gi) || [];
    for (const addrTag of addrTags) {
      const addrType = getAttr(addrTag, "addrtype");
      const addrVal = getAttr(addrTag, "addr") || "";
      if (addrType === "ipv4") {
        ip = addrVal;
      } else if (addrType === "mac") {
        mac = addrVal.toUpperCase();
        vendor = getAttr(addrTag, "vendor") || "";
      }
    }

    if (!ip) continue;

    // Nmap omits MAC address for the scanning host itself; populate from real local NIC
    if (!mac && localIface && ip === localIface.ip) {
      mac = localIface.mac || "LOCAL-NIC";
      vendor = vendor || "Local Host Interface";
    }

    const hostnameTag = (block.match(/<hostname\b[^>]*>/i) || [])[0];
    const hostname = hostnameTag ? getAttr(hostnameTag, "name") : undefined;

    const timesTag = (block.match(/<times\b[^>]*>/i) || [])[0];
    const srttMicros = timesTag ? Number(getAttr(timesTag, "srtt")) : NaN;
    const latencyMs = Number.isFinite(srttMicros) && srttMicros >= 0
      ? Number((srttMicros / 1000).toFixed(2))
      : undefined;

    const osMatchTag = (block.match(/<osmatch\b[^>]*>/i) || [])[0];
    const osGuess = osMatchTag ? getAttr(osMatchTag, "name") : undefined;
    const osAccRaw = osMatchTag ? Number(getAttr(osMatchTag, "accuracy")) : NaN;
    const osAccuracy = Number.isFinite(osAccRaw) ? osAccRaw : undefined;

    const ports = [];
    const portBlocks = block.match(/<port\b[\s\S]*?<\/port>/gi) || [];
    for (const pBlock of portBlocks) {
      const portOpenTag = (pBlock.match(/<port\b[^>]*>/i) || [])[0] || "";
      const protoRaw = (getAttr(portOpenTag, "protocol") || "tcp").toLowerCase();
      const protocol = protoRaw === "udp" ? "udp" : "tcp";
      const portNum = Number(getAttr(portOpenTag, "portid"));

      const pStateTag = (pBlock.match(/<state\b[^>]*>/i) || [])[0] || "";
      const pState = getAttr(pStateTag, "state") || "closed";
      if (pState !== "open") continue;

      const svcTag = (pBlock.match(/<service\b[^>]*>/i) || [])[0] || "";
      const service = getAttr(svcTag, "name") || "unknown";
      const product = getAttr(svcTag, "product");
      const version = getAttr(svcTag, "version");

      if (Number.isInteger(portNum) && portNum > 0) {
        ports.push({
          port: portNum,
          protocol,
          state: pState,
          service,
          product: product || undefined,
          version: version || undefined,
        });
      }
    }

    hosts.push({
      ip,
      mac: mac || "UNKNOWN",
      vendor: vendor || "Unknown Vendor",
      hostname,
      osGuess,
      osAccuracy,
      latencyMs,
      ports,
    });
  }

  return hosts;
}

const UNENCRYPTED_PROTOCOLS = new Set([
  "HTTP",
  "FTP",
  "TELNET",
  "SNMP",
  "TFTP",
  "POP",
  "IMAP",
  "SMTP",
]);

function createEmptyFlow() {
  return {
    topProtocols: {},
    dnsSet: new Set(),
    sniSet: new Set(),
    alertSet: new Set(),
    totalPacketsCaptured: 0,
    bytesTransferred: 0,
  };
}

function parseTsharkFields(rawOutput) {
  const perIp = new Map();

  const getFlow = (ip) => {
    let f = perIp.get(ip);
    if (!f) {
      f = createEmptyFlow();
      perIp.set(ip, f);
    }
    return f;
  };

  const lines = (rawOutput || "").split(/\r?\n/);
  for (const line of lines) {
    if (!line.trim()) continue;
    const parts = line.split("|");
    // ip.src | ip.dst | _ws.col.Protocol | dns.qry.name | tls.handshake.extensions_server_name | frame.len
    const src = (parts[0] || "").trim();
    const dst = (parts[1] || "").trim();
    const proto = ((parts[2] || "").trim() || "RAW").toUpperCase();
    const dnsQuery = (parts[3] || "").trim();
    const tlsSni = (parts[4] || "").trim();
    const frameLen = Number(parts[5] || 0) || 0;

    const recordPacket = (ip, isSource) => {
      if (!ip) return;
      const flow = getFlow(ip);
      flow.totalPacketsCaptured += 1;
      flow.bytesTransferred += frameLen;
      flow.topProtocols[proto] = (flow.topProtocols[proto] || 0) + 1;

      if (isSource) {
        if (dnsQuery) flow.dnsSet.add(dnsQuery);
        if (tlsSni) flow.sniSet.add(tlsSni);
        if (UNENCRYPTED_PROTOCOLS.has(proto)) {
          flow.alertSet.add(
            `Unencrypted ${proto} traffic observed from ${src} -> ${dst || "network"}`
          );
        }
      }
    };

    recordPacket(src, true);
    if (dst && dst !== src) {
      recordPacket(dst, false);
    }
  }

  const serialized = {};
  for (const [ip, f] of perIp.entries()) {
    serialized[ip] = {
      topProtocols: f.topProtocols,
      dnsQueries: Array.from(f.dnsSet).slice(0, 25),
      tlsSniDomains: Array.from(f.sniSet).slice(0, 25),
      unencryptedAlerts: Array.from(f.alertSet).slice(0, 15),
      totalPacketsCaptured: f.totalPacketsCaptured,
      bytesTransferred: f.bytesTransferred,
    };
  }
  return serialized;
}

async function executeNmapDeepScan(nmapBin, subnet) {
  const warnings = [];
  let privilegeDegraded = false;

  const privilegedArgs = [
    "-sV",
    "-O",
    "--osscan-guess",
    "-T4",
    "--top-ports",
    "100",
    "--host-timeout",
    "30s",
    "-oX",
    "-",
    subnet,
  ];

  try {
    const { stdout, stderr } = await execFileAsync(nmapBin, privilegedArgs, {
      timeout: 180000,
      maxBuffer: 25 * 1024 * 1024,
    });
    const combined = `${stdout}\n${stderr}`;
    if (
      !stdout.includes("<nmaprun") ||
      /requires root|requires administrator|QUITTING!/i.test(combined)
    ) {
      throw new Error("OS scan requires elevated privileges");
    }
    return { xml: stdout, privilegeDegraded, warnings };
  } catch (err) {
    privilegeDegraded = true;
    warnings.push(
      "Nmap OS fingerprinting (-O) requires Administrator/root privileges; automatically fell back to unprivileged service detection (-sV)."
    );
    const unprivilegedArgs = [
      "-sV",
      "-T4",
      "--top-ports",
      "100",
      "--host-timeout",
      "30s",
      "-oX",
      "-",
      subnet,
    ];
    const { stdout } = await execFileAsync(nmapBin, unprivilegedArgs, {
      timeout: 180000,
      maxBuffer: 25 * 1024 * 1024,
    });
    return { xml: stdout, privilegeDegraded, warnings };
  }
}

async function executeTsharkCapture(tsharkBin, interfaceName) {
  const args = [
    "-i",
    interfaceName,
    "-a",
    "duration:6",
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
  ];

  const { stdout } = await execFileAsync(tsharkBin, args, {
    timeout: 20000,
    maxBuffer: 20 * 1024 * 1024,
  });
  return stdout;
}

function getCorsHeaders(req) {
  const origin = req.headers.origin || "*";
  const allowedOrigin =
    /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin) ||
    origin.endsWith(".web.app") ||
    origin.endsWith(".firebaseapp.com")
      ? origin
      : "*";

  return {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": allowedOrigin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Allow-Private-Network": "true",
  };
}

function sendJson(req, res, statusCode, payload) {
  res.writeHead(statusCode, getCorsHeaders(req));
  res.end(JSON.stringify(payload));
}

const server = http.createServer(async (req, res) => {
  if (req.method === "OPTIONS") {
    res.writeHead(204, getCorsHeaders(req));
    return res.end();
  }

  const urlPath = (req.url || "/").split("?")[0];

  if (req.method === "GET" && urlPath === "/health") {
    const nmapBin = getNmapBin();
    const tsharkBin = getTsharkBin();
    const [nmapProbe, tsharkProbe] = await Promise.all([
      probeVersion(nmapBin, ["--version"]),
      probeVersion(tsharkBin, ["--version"]),
    ]);
    const iface = detectActiveInterface();

    return sendJson(req, res, 200, {
      agentConnected: true,
      nmapInstalled: nmapProbe.installed,
      nmapVersion: nmapProbe.version,
      tsharkInstalled: tsharkProbe.installed,
      tsharkVersion: tsharkProbe.version,
      activeInterface: iface ? iface.name : undefined,
      localSubnet: iface ? iface.subnet : undefined,
      osPlatform: os.platform(),
    });
  }

  if (req.method === "POST" && urlPath === "/deep-scan") {
    const startedAt = Date.now();
    const nmapBin = getNmapBin();
    const tsharkBin = getTsharkBin();

    const [nmapProbe, tsharkProbe] = await Promise.all([
      probeVersion(nmapBin, ["--version"]),
      probeVersion(tsharkBin, ["--version"]),
    ]);

    if (!nmapProbe.installed) {
      return sendJson(req, res, 503, {
        error: "Nmap is not installed on this machine. Run companion/install.ps1 or install.sh.",
      });
    }

    const iface = detectActiveInterface();
    if (!iface) {
      return sendJson(req, res, 400, {
        error: "No active non-loopback IPv4 network interface detected.",
      });
    }

    try {
      const warnings = [];
      const tsharkPromise = tsharkProbe.installed
        ? executeTsharkCapture(tsharkBin, iface.name).catch((err) => {
            warnings.push(
              `tshark capture warning on '${iface.name}': ${err.message || "permission or Npcap issue"}`
            );
            return "";
          })
        : Promise.resolve("").then(() => {
            warnings.push(
              "Wireshark (tshark) is not installed; packet flow telemetry was skipped."
            );
            return "";
          });

      const [nmapRes, tsharkRaw] = await Promise.all([
        executeNmapDeepScan(nmapBin, iface.subnet),
        tsharkPromise,
      ]);

      warnings.push(...nmapRes.warnings);

      const parsedHosts = parseNmapXml(nmapRes.xml, iface);
      const flowsByIp = parseTsharkFields(tsharkRaw);

      const emptyFlow = {
        topProtocols: {},
        dnsQueries: [],
        tlsSniDomains: [],
        unencryptedAlerts: [],
        totalPacketsCaptured: 0,
        bytesTransferred: 0,
      };

      const mergedHosts = parsedHosts.map((h) => ({
        ...h,
        traffic: flowsByIp[h.ip] || emptyFlow,
      }));

      return sendJson(req, res, 200, {
        osPlatform: os.platform(),
        activeInterface: iface.name,
        localSubnet: iface.subnet,
        privilegeDegraded: nmapRes.privilegeDegraded,
        warnings,
        durationMs: Date.now() - startedAt,
        hosts: mergedHosts,
      });
    } catch (err) {
      return sendJson(req, res, 500, {
        error: err instanceof Error ? err.message : "Local deep scan execution failed.",
      });
    }
  }

  return sendJson(req, res, 404, { error: `Unknown companion endpoint: ${req.method} ${urlPath}` });
});

server.listen(PORT, HOST, () => {
  console.log(`[NetPulse Companion] Listening on http://${HOST}:${PORT} (${os.platform()})`);
});
