import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";
import type {
  PublicDomainAuditResult,
  PublicDomainDnsAudit,
  PublicDomainHttpHeadersAudit,
  PublicDomainTlsAudit,
  PublicPortProbeResult,
  RiskSeverity,
} from "@/types/netpulse";

const PUBLIC_PROBE_PORTS: Array<{ port: number; service: string; risk: RiskSeverity }> = [
  { port: 21, service: "ftp", risk: "critical" },
  { port: 22, service: "ssh", risk: "warning" },
  { port: 25, service: "smtp", risk: "warning" },
  { port: 80, service: "http", risk: "safe" },
  { port: 443, service: "https", risk: "safe" },
  { port: 3306, service: "mysql", risk: "critical" },
  { port: 3389, service: "ms-wbt-server (rdp)", risk: "critical" },
  { port: 8080, service: "http-proxy", risk: "warning" },
];

function isPrivateOrLoopbackIp(ip: string): boolean {
  if (ip === "127.0.0.1" || ip === "::1" || ip === "0.0.0.0") return true;
  if (ip.startsWith("127.") || ip.startsWith("10.") || ip.startsWith("169.254.")) return true;
  if (ip.startsWith("192.168.")) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(ip)) return true;
  const lower = ip.toLowerCase();
  if (lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd")) return true;
  return false;
}

export function normalizeAuditTarget(rawTarget: string): {
  hostname: string;
  initialUrl: string;
} {
  const trimmed = rawTarget.trim();
  if (!trimmed) {
    throw new Error("Target URL, domain, or public IP is required.");
  }

  let hostname = trimmed;
  let initialUrl = trimmed;

  if (/^https?:\/\//i.test(trimmed)) {
    const parsed = new URL(trimmed);
    hostname = parsed.hostname;
    initialUrl = parsed.toString();
  } else {
    hostname = trimmed.split("/")[0].split(":")[0].trim();
    initialUrl = `https://${hostname}`;
  }

  if (!hostname || !/^[a-zA-Z0-9.-]+$/.test(hostname) || hostname.toLowerCase() === "localhost") {
    throw new Error(`Invalid public domain or IP address: "${hostname}".`);
  }

  if (net.isIP(hostname) && isPrivateOrLoopbackIp(hostname)) {
    throw new Error(
      `Target "${hostname}" is a private/loopback address. Use Local Deep Scan via the Companion Agent for LAN targets.`
    );
  }

  return { hostname, initialUrl };
}

async function resolveDnsRecords(hostname: string): Promise<PublicDomainDnsAudit> {
  if (net.isIP(hostname) !== 0) {
    return {
      a: net.isIPv4(hostname) ? [hostname] : [],
      aaaa: net.isIPv6(hostname) ? [hostname] : [],
      mx: [],
      txt: [],
      spf: null,
      dmarc: null,
    };
  }

  const [a, aaaa, mx, txtRaw, dmarcRaw] = await Promise.all([
    dns.resolve4(hostname).catch(() => [] as string[]),
    dns.resolve6(hostname).catch(() => [] as string[]),
    dns.resolveMx(hostname).catch(() => [] as Array<{ exchange: string; priority: number }>),
    dns.resolveTxt(hostname).catch(() => [] as string[][]),
    dns.resolveTxt(`_dmarc.${hostname}`).catch(() => [] as string[][]),
  ]);

  const txt = txtRaw.map((chunks) => chunks.join(""));
  const dmarcTxt = dmarcRaw.map((chunks) => chunks.join(""));

  const spf = txt.find((record) => /^v=spf1\b/i.test(record)) ?? null;
  const dmarc = dmarcTxt.find((record) => /^v=DMARC1\b/i.test(record)) ?? null;

  return {
    a,
    aaaa,
    mx: mx.sort((x, y) => x.priority - y.priority),
    txt: txt.slice(0, 12),
    spf,
    dmarc,
  };
}

function inspectTlsCertificate(hostname: string, connectHost: string): Promise<PublicDomainTlsAudit> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result: PublicDomainTlsAudit) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    const socket = tls.connect(
      {
        host: connectHost,
        port: 443,
        servername: net.isIP(hostname) ? undefined : hostname,
        rejectUnauthorized: false,
        timeout: 4500,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const cipher = socket.getCipher();
          const protocolVersion = socket.getProtocol() ?? undefined;
          const authorized = socket.authorized;

          if (!cert || Object.keys(cert).length === 0) {
            socket.destroy();
            return finish({
              supported: false,
              error: "TLS handshake completed without peer certificate.",
            });
          }

          const formatEntity = (entity?: Record<string, string | string[]>) => {
            if (!entity) return undefined;
            const cn = Array.isArray(entity.CN) ? entity.CN[0] : entity.CN;
            const org = Array.isArray(entity.O) ? entity.O[0] : entity.O;
            return [cn, org].filter(Boolean).join(" — ") || undefined;
          };

          const validFrom = cert.valid_from || undefined;
          const validTo = cert.valid_to || undefined;
          let daysRemaining: number | undefined;
          if (validTo) {
            const expiryMs = Date.parse(validTo);
            if (!Number.isNaN(expiryMs)) {
              daysRemaining = Math.floor((expiryMs - Date.now()) / 86_400_000);
            }
          }

          socket.end();
          finish({
            supported: true,
            issuer: formatEntity(cert.issuer as unknown as Record<string, string | string[]>),
            subject: formatEntity(cert.subject as unknown as Record<string, string | string[]>),
            validFrom,
            validTo,
            daysRemaining,
            protocolVersion,
            cipherName: cipher?.name,
            authorized,
          });
        } catch (err) {
          socket.destroy();
          finish({
            supported: false,
            error: err instanceof Error ? err.message : "Failed to inspect TLS certificate.",
          });
        }
      }
    );

    socket.once("timeout", () => {
      socket.destroy();
      finish({ supported: false, error: "TLS handshake timed out on port 443." });
    });

    socket.once("error", (err) => {
      socket.destroy();
      finish({ supported: false, error: err.message });
    });
  });
}

async function inspectHttpSecurityHeaders(
  hostname: string,
  initialUrl: string
): Promise<PublicDomainHttpHeadersAudit> {
  const candidates = Array.from(new Set([initialUrl, `http://${hostname}`]));
  let lastError = "HTTP endpoint unreachable.";

  for (const url of candidates) {
    try {
      const response = await fetch(url, {
        method: "GET",
        redirect: "follow",
        signal: AbortSignal.timeout(5500),
        headers: {
          "User-Agent": "NetPulseAI-SecurityAuditor/1.0",
        },
      });

      const h = response.headers;
      const headers = {
        strictTransportSecurity: h.get("strict-transport-security"),
        contentSecurityPolicy: h.get("content-security-policy"),
        xFrameOptions: h.get("x-frame-options"),
        xContentTypeOptions: h.get("x-content-type-options"),
        referrerPolicy: h.get("referrer-policy"),
        permissionsPolicy: h.get("permissions-policy"),
      };

      const missingHeaders: string[] = [];
      if (!headers.strictTransportSecurity) missingHeaders.push("Strict-Transport-Security");
      if (!headers.contentSecurityPolicy) missingHeaders.push("Content-Security-Policy");
      if (!headers.xFrameOptions) missingHeaders.push("X-Frame-Options");
      if (!headers.xContentTypeOptions) missingHeaders.push("X-Content-Type-Options");
      if (!headers.referrerPolicy) missingHeaders.push("Referrer-Policy");
      if (!headers.permissionsPolicy) missingHeaders.push("Permissions-Policy");

      const serverHeader = h.get("server");
      const poweredBy = h.get("x-powered-by");
      const bannerParts = [
        serverHeader ? `Server: ${serverHeader}` : null,
        poweredBy ? `X-Powered-By: ${poweredBy}` : null,
      ].filter(Boolean);

      const serverBannerLeakage = bannerParts.length > 0 ? bannerParts.join(" | ") : null;

      return {
        reachable: true,
        finalUrl: response.url || url,
        statusCode: response.status,
        headers,
        missingHeaders,
        serverBannerLeakage,
      };
    } catch (err) {
      lastError = err instanceof Error ? err.message : "HTTP fetch failed.";
    }
  }

  return {
    reachable: false,
    headers: {
      strictTransportSecurity: null,
      contentSecurityPolicy: null,
      xFrameOptions: null,
      xContentTypeOptions: null,
      referrerPolicy: null,
      permissionsPolicy: null,
    },
    missingHeaders: [],
    serverBannerLeakage: null,
    error: lastError,
  };
}

function probeTcpPort(
  host: string,
  port: number,
  service: string,
  riskLevel: RiskSeverity,
  timeoutMs = 1600
): Promise<PublicPortProbeResult> {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = new net.Socket();
    let settled = false;

    const done = (open: boolean) => {
      if (settled) return;
      settled = true;
      const latencyMs = open ? Date.now() - start : undefined;
      socket.destroy();
      resolve({
        port,
        service,
        open,
        latencyMs,
        riskLevel: open ? riskLevel : "safe",
      });
    };

    socket.setTimeout(timeoutMs);
    socket.once("connect", () => done(true));
    socket.once("timeout", () => done(false));
    socket.once("error", () => done(false));
    socket.connect(port, host);
  });
}

export async function auditPublicDomain(rawTarget: string): Promise<PublicDomainAuditResult> {
  const { hostname, initialUrl } = normalizeAuditTarget(rawTarget);
  const dnsAudit = await resolveDnsRecords(hostname);
  const resolvedIps = Array.from(new Set([...dnsAudit.a, ...dnsAudit.aaaa]));

  for (const ip of resolvedIps) {
    if (isPrivateOrLoopbackIp(ip)) {
      throw new Error(
        `Domain "${hostname}" resolved to private/internal IP (${ip}). Use Local Deep Scan for private networks.`
      );
    }
  }

  const connectTarget = dnsAudit.a[0] || resolvedIps[0] || hostname;

  const [tlsAudit, httpAudit, portProbes] = await Promise.all([
    inspectTlsCertificate(hostname, connectTarget),
    inspectHttpSecurityHeaders(hostname, initialUrl),
    Promise.all(
      PUBLIC_PROBE_PORTS.map((p) => probeTcpPort(connectTarget, p.port, p.service, p.risk))
    ),
  ]);

  return {
    target: rawTarget.trim(),
    hostname,
    resolvedIps,
    dns: dnsAudit,
    tls: tlsAudit,
    http: httpAudit,
    openPorts: portProbes.filter((p) => p.open),
    auditedAt: new Date().toISOString(),
  };
}
