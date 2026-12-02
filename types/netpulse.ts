export type RiskSeverity = "safe" | "warning" | "critical";

export interface EngineStatus {
  agentConnected: boolean;
  nmapInstalled: boolean;
  nmapVersion?: string;
  tsharkInstalled: boolean;
  tsharkVersion?: string;
  activeInterface?: string;
  localSubnet?: string;
  osPlatform: string;
}

export interface DiscoveredPort {
  port: number;
  protocol: "tcp" | "udp";
  state: string;
  service: string;
  product?: string;
  version?: string;
  riskLevel: RiskSeverity;
}

export interface PacketFlowSummary {
  topProtocols: Record<string, number>;
  dnsQueries: string[];
  tlsSniDomains: string[];
  unencryptedAlerts: string[];
  totalPacketsCaptured: number;
  bytesTransferred: number;
}

export interface RealDevice {
  ip: string;
  mac: string;
  vendor: string;
  hostname?: string;
  deviceType: string;
  osGuess?: string;
  osAccuracy?: number;
  latencyMs?: number;
  ports: DiscoveredPort[];
  traffic: PacketFlowSummary;
  trustScore: number;
  riskLevel: RiskSeverity;
  plainSummary: string;
  technicalReason: string;
  remediationSteps: string[];
  firewallCommand: string;
}

export interface AgentTraceStep {
  step: number;
  title: string;
  status: "pending" | "running" | "done" | "error";
  detail: string;
  durationMs?: number;
}

export interface PublicDomainDnsAudit {
  a: string[];
  aaaa: string[];
  mx: Array<{ exchange: string; priority: number }>;
  txt: string[];
  spf: string | null;
  dmarc: string | null;
}

export interface PublicDomainTlsAudit {
  supported: boolean;
  issuer?: string;
  subject?: string;
  validFrom?: string;
  validTo?: string;
  daysRemaining?: number;
  protocolVersion?: string;
  cipherName?: string;
  authorized?: boolean;
  error?: string;
}

export interface PublicDomainHttpHeadersAudit {
  reachable: boolean;
  finalUrl?: string;
  statusCode?: number;
  headers: {
    strictTransportSecurity: string | null;
    contentSecurityPolicy: string | null;
    xFrameOptions: string | null;
    xContentTypeOptions: string | null;
    referrerPolicy: string | null;
    permissionsPolicy: string | null;
  };
  missingHeaders: string[];
  serverBannerLeakage: string | null;
  error?: string;
}

export interface PublicPortProbeResult {
  port: number;
  service: string;
  open: boolean;
  latencyMs?: number;
  riskLevel: RiskSeverity;
}

export interface PublicDomainAuditResult {
  target: string;
  hostname: string;
  resolvedIps: string[];
  dns: PublicDomainDnsAudit;
  tls: PublicDomainTlsAudit;
  http: PublicDomainHttpHeadersAudit;
  openPorts: PublicPortProbeResult[];
  auditedAt: string;
}

export interface ScanReport {
  id: string;
  timestamp: string;
  mode: "local_deep_scan" | "public_domain_audit";
  networkHealthScore: number;
  devices: RealDevice[];
  domainAudit?: PublicDomainAuditResult;
  trace: AgentTraceStep[];
  warnings?: string[];
  engineModelUsed?: string;
}

/** Raw merged telemetry returned by companion POST /deep-scan */
export interface CompanionRawHost {
  ip: string;
  mac: string;
  vendor: string;
  hostname?: string;
  osGuess?: string;
  osAccuracy?: number;
  latencyMs?: number;
  ports: Array<{
    port: number;
    protocol: "tcp" | "udp";
    state: string;
    service: string;
    product?: string;
    version?: string;
  }>;
  traffic: PacketFlowSummary;
}

export interface CompanionDeepScanPayload {
  osPlatform: string;
  activeInterface: string;
  localSubnet: string;
  privilegeDegraded: boolean;
  warnings: string[];
  durationMs: number;
  hosts: CompanionRawHost[];
}

export interface ScanApiRequest {
  mode: "local_deep_scan" | "public_domain_audit";
  companionPayload?: CompanionDeepScanPayload;
  target?: string;
}

export interface ScanApiResponse {
  mode: "local_deep_scan" | "public_domain_audit";
  companionPayload?: CompanionDeepScanPayload;
  domainAudit?: PublicDomainAuditResult;
  warnings: string[];
  scannedAt: string;
}

export interface AgentApiRequest {
  mode: "local_deep_scan" | "public_domain_audit";
  osPlatform?: string;
  companionPayload?: CompanionDeepScanPayload;
  domainAudit?: PublicDomainAuditResult;
  trace?: AgentTraceStep[];
}

export interface WorkspaceSyncRequest {
  webhookUrl?: string;
  report: ScanReport;
}

export interface WorkspaceSyncResponse {
  synced: boolean;
  configured: boolean;
  statusCode?: number;
  message: string;
  webhookResponse?: string;
  payloadPreview: {
    reportId: string;
    timestamp: string;
    mode: ScanReport["mode"];
    networkHealthScore: number;
    deviceCount: number;
    criticalCount: number;
    warningCount: number;
    safeCount: number;
    targetSummary: string;
  };
}
