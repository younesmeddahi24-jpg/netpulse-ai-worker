import type {
  AgentTraceStep,
  CompanionDeepScanPayload,
  CompanionRawHost,
  DiscoveredPort,
  PublicDomainAuditResult,
  RealDevice,
  RiskSeverity,
  ScanReport,
} from "@/types/netpulse";

const OUI_VENDOR_MAP: Record<string, string> = {
  "00:1A:11": "Google",
  "3C:5A:B4": "Google",
  "F4:F5:D8": "Google",
  "00:17:F2": "Apple",
  "3C:22:FB": "Apple",
  "A4:83:E7": "Apple",
  "F0:18:98": "Apple",
  "28:CF:E9": "Apple",
  "00:16:32": "Samsung Electronics",
  "78:BD:BC": "Samsung Electronics",
  "BC:14:85": "Samsung Electronics",
  "E4:7C:F9": "Samsung Electronics",
  "00:1D:0D": "Sony Interactive Entertainment",
  "70:9E:29": "Sony Interactive Entertainment",
  "F8:46:1C": "Sony Interactive Entertainment",
  "00:21:5A": "HP Inc.",
  "3C:D9:2B": "HP Inc.",
  "A0:B3:CC": "HP Inc.",
  "00:14:22": "Dell Inc.",
  "F8:BC:12": "Dell Inc.",
  "24:EE:9A": "Lenovo",
  "50:7B:9D": "Lenovo",
  "24:0A:C4": "Espressif (IoT)",
  "30:AE:A4": "Espressif (IoT)",
  "84:CC:A8": "Espressif (IoT)",
  "B8:27:EB": "Raspberry Pi Foundation",
  "DC:A6:32": "Raspberry Pi Foundation",
  "E4:5F:01": "Raspberry Pi Trading",
  "24:A4:3C": "Ubiquiti Inc.",
  "78:8A:20": "Ubiquiti Inc.",
  "50:C7:BF": "TP-Link",
  "B0:BE:76": "TP-Link",
  "9C:3D:CF": "Netgear",
  "04:D4:C4": "ASUSTek Computer",
  "C8:0E:14": "AVM FRITZ!Box",
  "4C:5E:0C": "MikroTik",
  "00:11:32": "Synology Inc.",
  "5C:AA:FD": "Sonos",
  "00:50:56": "VMware",
  "00:15:5D": "Microsoft Hyper-V",
};

export function resolveVendorFromMac(mac: string, existingVendor?: string): string {
  if (
    existingVendor &&
    existingVendor.trim() !== "" &&
    existingVendor.toLowerCase() !== "unknown vendor"
  ) {
    return existingVendor.trim();
  }
  const normalized = (mac || "").toUpperCase().replace(/-/g, ":");
  const prefix = normalized.slice(0, 8);
  return OUI_VENDOR_MAP[prefix] || "Unidentified Vendor";
}

const CRITICAL_PORTS = new Set([21, 23, 445, 1433, 3306, 3389, 5432, 5900, 6379, 27017]);
const WARNING_PORTS = new Set([22, 25, 53, 80, 110, 135, 139, 143, 161, 8080, 8443, 8888]);

export function classifyPortRisk(
  port: number,
  service: string,
  version?: string
): RiskSeverity {
  const svcLower = (service || "").toLowerCase();
  const verLower = (version || "").toLowerCase();

  if (
    CRITICAL_PORTS.has(port) ||
    svcLower.includes("telnet") ||
    svcLower.includes("ftp") ||
    svcLower.includes("vnc") ||
    svcLower.includes("ms-wbt-server") ||
    /openssh\s+[1-6]\./i.test(verLower) ||
    /apache\/2\.[0-2]\./i.test(verLower)
  ) {
    return "critical";
  }

  if (WARNING_PORTS.has(port) || svcLower === "http" || svcLower.includes("upnp")) {
    return "warning";
  }

  return "safe";
}

export function inferDeviceIdentity(
  host: CompanionRawHost,
  resolvedVendor: string
): { deviceType: string; friendlyLabel: string } {
  const combined = `${resolvedVendor} ${host.osGuess || ""} ${host.hostname || ""}`.toLowerCase();
  const openPortNums = new Set(host.ports.map((p) => p.port));

  if (
    host.ip.endsWith(".1") ||
    host.ip.endsWith(".254") ||
    combined.includes("fritz") ||
    combined.includes("mikrotik") ||
    combined.includes("ubiquiti") ||
    combined.includes("tp-link") ||
    combined.includes("netgear") ||
    combined.includes("router") ||
    combined.includes("gateway") ||
    (openPortNums.has(53) && (openPortNums.has(80) || openPortNums.has(443)))
  ) {
    return {
      deviceType: "Router Gateway",
      friendlyLabel: host.hostname || `${resolvedVendor} Gateway (${host.ip})`,
    };
  }

  if (combined.includes("sony") || combined.includes("playstation")) {
    return {
      deviceType: "PlayStation Console",
      friendlyLabel: host.hostname || "Sony PlayStation Console",
    };
  }
  if (combined.includes("xbox") || combined.includes("nintendo")) {
    return {
      deviceType: "Gaming Console",
      friendlyLabel: host.hostname || `${resolvedVendor} Console`,
    };
  }
  if (combined.includes("samsung") || combined.includes("android")) {
    return {
      deviceType: "Samsung Galaxy Mobile",
      friendlyLabel: host.hostname || `${resolvedVendor} Mobile`,
    };
  }
  if (combined.includes("apple") && (combined.includes("ios") || combined.includes("iphone") || combined.includes("ipad"))) {
    return {
      deviceType: "Apple iOS Device",
      friendlyLabel: host.hostname || "Apple iPhone / iPad",
    };
  }
  if (combined.includes("apple") || combined.includes("mac os") || combined.includes("macos") || combined.includes("darwin")) {
    return {
      deviceType: "Apple Mac Workstation",
      friendlyLabel: host.hostname || "Apple Mac",
    };
  }
  if (combined.includes("windows") || combined.includes("hp") || combined.includes("dell") || combined.includes("lenovo")) {
    return {
      deviceType: "HP / Windows PC",
      friendlyLabel: host.hostname || `${resolvedVendor} PC`,
    };
  }
  if (combined.includes("synology") || combined.includes("qnap") || combined.includes("nas")) {
    return {
      deviceType: "NAS Storage Server",
      friendlyLabel: host.hostname || `${resolvedVendor} NAS`,
    };
  }
  if (combined.includes("espressif") || combined.includes("tuya") || combined.includes("sonos") || combined.includes("hue")) {
    return {
      deviceType: "IoT Smart Device",
      friendlyLabel: host.hostname || `${resolvedVendor} IoT`,
    };
  }
  if (combined.includes("linux") || combined.includes("ubuntu") || combined.includes("debian") || combined.includes("raspberry")) {
    return {
      deviceType: "Linux Host / Server",
      friendlyLabel: host.hostname || `${resolvedVendor} Linux Host`,
    };
  }

  return {
    deviceType: resolvedVendor !== "Unidentified Vendor" ? `${resolvedVendor} Endpoint` : "Unclassified Network Device",
    friendlyLabel: host.hostname || `${resolvedVendor} (${host.ip})`,
  };
}

export function buildOsFirewallCommand(
  osPlatform: string,
  ip: string,
  ports: DiscoveredPort[]
): string {
  const riskyPort =
    ports.find((p) => p.riskLevel === "critical") ||
    ports.find((p) => p.riskLevel === "warning") ||
    ports[0];

  const platform = (osPlatform || "win32").toLowerCase();

  if (platform === "win32") {
    if (riskyPort) {
      return `New-NetFirewallRule -DisplayName "NetPulse Isolate ${ip}:${riskyPort.port}" -Direction Inbound -RemoteAddress ${ip} -Protocol ${riskyPort.protocol.toUpperCase()} -LocalPort ${riskyPort.port} -Action Block`;
    }
    return `New-NetFirewallRule -DisplayName "NetPulse Isolate Host ${ip}" -Direction Inbound -RemoteAddress ${ip} -Action Block`;
  }

  if (platform === "linux" || platform === "darwin") {
    if (riskyPort) {
      return `sudo ufw deny from ${ip} to any port ${riskyPort.port} proto ${riskyPort.protocol}`;
    }
    return `sudo ufw deny from ${ip} to any`;
  }

  return riskyPort
    ? `Router ACL: Deny ${riskyPort.protocol.toUpperCase()} traffic from ${ip} on port ${riskyPort.port}`
    : `Router ACL: Quarantine host ${ip} via VLAN/MAC isolation`;
}

export function runFallbackLocalThreatEngine(
  payload: CompanionDeepScanPayload,
  existingTrace?: AgentTraceStep[]
): ScanReport {
  const devices: RealDevice[] = payload.hosts.map((rawHost) => {
    const vendor = resolveVendorFromMac(rawHost.mac, rawHost.vendor);
    const { deviceType } = inferDeviceIdentity(rawHost, vendor);

    const ports: DiscoveredPort[] = rawHost.ports.map((p) => ({
      port: p.port,
      protocol: p.protocol,
      state: p.state,
      service: p.service,
      product: p.product,
      version: p.version,
      riskLevel: classifyPortRisk(p.port, p.service, p.version),
    }));

    let score = 96;
    const technicalReasons: string[] = [];

    for (const p of ports) {
      if (p.riskLevel === "critical") {
        score -= 28;
        technicalReasons.push(
          `Critical port ${p.port}/${p.protocol} (${p.service}${p.product ? ` ${p.product}` : ""}${p.version ? ` ${p.version}` : ""}) exposed.`
        );
      } else if (p.riskLevel === "warning") {
        score -= 10;
        technicalReasons.push(
          `Service port ${p.port}/${p.protocol} (${p.service}${p.version ? ` ${p.version}` : ""}) listening on LAN.`
        );
      }
    }

    if (rawHost.traffic.unencryptedAlerts.length > 0) {
      score -= 22;
      technicalReasons.push(
        `Wireshark captured ${rawHost.traffic.unencryptedAlerts.length} unencrypted protocol flow(s): ${rawHost.traffic.unencryptedAlerts[0]}.`
      );
    }

    if (vendor === "Unidentified Vendor" && !rawHost.osGuess) {
      score -= 6;
      technicalReasons.push("MAC OUI and OS fingerprint did not match known signatures.");
    }

    score = Math.max(5, Math.min(100, score));
    const riskLevel: RiskSeverity =
      score < 55 ? "critical" : score < 80 ? "warning" : "safe";

    const plainSummary =
      riskLevel === "safe"
        ? `Veilig — ${deviceType} zonder risicopoorten of onversleuteld verkeer.`
        : riskLevel === "warning"
          ? `Waarschuwing — ${deviceType} heeft open beheer- of netwerkdiensten die aandacht vereisen.`
          : `Kritiek — ${deviceType} stelt kwetsbare poorten of onversleuteld verkeer bloot.`;

    const technicalReason =
      technicalReasons.length > 0
        ? technicalReasons.join(" ")
        : `Nmap verified ${ports.length} open port(s) and tshark recorded ${rawHost.traffic.totalPacketsCaptured} packet(s) with zero cleartext alerts.`;

    const remediationSteps: string[] =
      riskLevel === "safe"
        ? [
            `Houd firmware en besturingssysteem up-to-date op ${rawHost.ip}.`,
            "Controleer periodiek open poorten na netwerkwijzigingen.",
          ]
        : [
            `Controleer of ${deviceType} (${rawHost.ip} / MAC ${rawHost.mac}) een bekend apparaat op je netwerk is.`,
            ...ports
              .filter((p) => p.riskLevel !== "safe")
              .map(
                (p) =>
                  `Schakel dienst ${p.service} op poort ${p.port}/${p.protocol} uit of beperk toegang via firewall.`
              ),
            ...(rawHost.traffic.unencryptedAlerts.length > 0
              ? ["Vervang onversleuteld HTTP/FTP/Telnet-verkeer door versleutelde HTTPS/SSH-alternatieven."]
              : []),
          ];

    return {
      ip: rawHost.ip,
      mac: rawHost.mac,
      vendor,
      hostname: rawHost.hostname,
      deviceType,
      osGuess: rawHost.osGuess,
      osAccuracy: rawHost.osAccuracy,
      latencyMs: rawHost.latencyMs,
      ports,
      traffic: rawHost.traffic,
      trustScore: score,
      riskLevel,
      plainSummary,
      technicalReason,
      remediationSteps,
      firewallCommand: buildOsFirewallCommand(payload.osPlatform, rawHost.ip, ports),
    };
  });

  const networkHealthScore =
    devices.length > 0
      ? Math.round(devices.reduce((sum, d) => sum + d.trustScore, 0) / devices.length)
      : 100;

  return {
    id: `scan_${Date.now()}`,
    timestamp: new Date().toISOString(),
    mode: "local_deep_scan",
    networkHealthScore,
    devices,
    trace: existingTrace || [],
    warnings: payload.warnings,
    engineModelUsed: "deterministic-fallback",
  };
}

export function runFallbackDomainThreatEngine(
  audit: PublicDomainAuditResult,
  osPlatform = "win32",
  existingTrace?: AgentTraceStep[]
): ScanReport {
  let score = 96;
  const technicalReasons: string[] = [];

  if (!audit.tls.supported) {
    score -= 35;
    technicalReasons.push(`TLS/HTTPS on port 443 failed: ${audit.tls.error || "unreachable"}.`);
  } else {
    if (audit.tls.authorized === false) {
      score -= 25;
      technicalReasons.push("TLS certificate failed standard CA chain validation.");
    }
    if (typeof audit.tls.daysRemaining === "number" && audit.tls.daysRemaining < 14) {
      score -= 18;
      technicalReasons.push(`TLS certificate expires in ${audit.tls.daysRemaining} day(s).`);
    }
  }

  if (audit.http.missingHeaders.length > 0) {
    score -= Math.min(24, audit.http.missingHeaders.length * 4);
    technicalReasons.push(
      `Missing HTTP security headers: ${audit.http.missingHeaders.join(", ")}.`
    );
  }

  if (audit.http.serverBannerLeakage) {
    score -= 4;
    technicalReasons.push(`Server banner header exposed (${audit.http.serverBannerLeakage}).`);
  }

  if (!audit.dns.spf) {
    score -= 5;
    technicalReasons.push("No SPF TXT record detected.");
  }
  if (!audit.dns.dmarc) {
    score -= 5;
    technicalReasons.push("No _dmarc TXT record detected.");
  }

  const discoveredPorts: DiscoveredPort[] = audit.openPorts.map((p) => {
    if (p.riskLevel === "critical") {
      score -= 25;
      technicalReasons.push(`Critical port ${p.port}/tcp (${p.service}) exposed publicly.`);
    } else if (p.riskLevel === "warning" && p.port !== 80) {
      score -= 8;
      technicalReasons.push(`Administrative/mail port ${p.port}/tcp (${p.service}) reachable publicly.`);
    }
    return {
      port: p.port,
      protocol: "tcp",
      state: "open",
      service: p.service,
      riskLevel: p.riskLevel,
    };
  });

  score = Math.max(5, Math.min(100, score));
  const riskLevel: RiskSeverity =
    score < 55 ? "critical" : score < 80 ? "warning" : "safe";
  const primaryIp = audit.resolvedIps[0] || audit.hostname;

  const syntheticTargetDevice: RealDevice = {
    ip: primaryIp,
    mac: "PUBLIC-WAN",
    vendor: audit.tls.issuer || audit.http.serverBannerLeakage || "Public Internet Host",
    hostname: audit.hostname,
    deviceType: "Public Web / Infrastructure Server",
    osGuess: audit.http.serverBannerLeakage || audit.tls.protocolVersion || "Remote Host",
    latencyMs: audit.openPorts[0]?.latencyMs,
    ports: discoveredPorts,
    traffic: {
      topProtocols: {
        ...(audit.tls.supported ? { TLS: 1 } : {}),
        ...(audit.http.reachable ? { HTTP: 1 } : {}),
        DNS: audit.dns.a.length + audit.dns.aaaa.length + audit.dns.txt.length,
      },
      dnsQueries: [audit.hostname],
      tlsSniDomains: audit.tls.supported ? [audit.hostname] : [],
      unencryptedAlerts: !audit.tls.supported
        ? [`HTTPS/TLS unavailable on ${audit.hostname}`]
        : [],
      totalPacketsCaptured: audit.openPorts.length,
      bytesTransferred: 0,
    },
    trustScore: score,
    riskLevel,
    plainSummary:
      riskLevel === "safe"
        ? `Veilig — ${audit.hostname} levert geldige TLS en stelt geen kritieke database-/beheerpoorten bloot.`
        : `${riskLevel === "critical" ? "Kritiek" : "Waarschuwing"} — ${audit.hostname} heeft beveiligingspunten in TLS, HTTP-headers, DNS of open poorten.`,
    technicalReason:
      technicalReasons.length > 0
        ? technicalReasons.join(" ")
        : "Valid TLS certificate, clean port profile, and complete HTTP security headers.",
    remediationSteps: [
      ...(audit.http.missingHeaders.length > 0
        ? [`Configureer ontbrekende HTTP-beveiligingsheaders (${audit.http.missingHeaders.join(", ")}) op je reverse proxy/CDN.`]
        : []),
      ...(!audit.tls.supported || audit.tls.authorized === false
        ? ["Installeer een vertrouwd TLS 1.3-certificaat en forceer HTTPS-redirects."]
        : []),
      ...(!audit.dns.spf || !audit.dns.dmarc
        ? ["Publiceer SPF en _dmarc DNS TXT-records tegen e-mailspoofing."]
        : []),
      ...discoveredPorts
        .filter((p) => p.riskLevel === "critical")
        .map((p) => `Sluit publieke toegang tot poort ${p.port}/tcp (${p.service}) af via cloud firewall / security group.`),
    ],
    firewallCommand: buildOsFirewallCommand(osPlatform, primaryIp, discoveredPorts),
  };

  if (syntheticTargetDevice.remediationSteps.length === 0) {
    syntheticTargetDevice.remediationSteps.push(
      "Behoud automatische certificaatvernieuwing en periodieke header-audits."
    );
  }

  return {
    id: `audit_${Date.now()}`,
    timestamp: audit.auditedAt,
    mode: "public_domain_audit",
    networkHealthScore: score,
    devices: [syntheticTargetDevice],
    domainAudit: audit,
    trace: existingTrace || [],
    engineModelUsed: "deterministic-fallback",
  };
}
