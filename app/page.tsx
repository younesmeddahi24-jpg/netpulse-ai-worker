"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Circle,
  Cloud,
  Copy,
  Cpu,
  FileSpreadsheet,
  FileUp,
  Globe,
  Loader2,
  RefreshCw,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
  X,
  XCircle,
} from "lucide-react";
import {
  type CloudWorkerHealth,
  DEFAULT_COMPANION_URL,
  fetchCloudWorkerHealth,
  fetchCompanionHealth,
  runAgentPipeline,
  runCloudWorkerNmap,
  runCloudWorkerPcap,
  runScanPipeline,
  syncReportToWorkspace,
} from "@/lib/netpulseClient";
import type {
  AgentTraceStep,
  EngineStatus,
  RealDevice,
  RiskSeverity,
  ScanReport,
  WorkspaceSyncResponse,
} from "@/types/netpulse";

const INITIAL_TRACE: AgentTraceStep[] = [
  {
    step: 1,
    title: "Nmap Deep Discovery & OS Fingerprinting",
    status: "pending",
    detail: "Scant actieve IP's, MAC-adressen, OS-vingerafdrukken en service-versies.",
  },
  {
    step: 2,
    title: "Wireshark (tshark) Live Packet Stream",
    status: "pending",
    detail: "Analyseert live DNS-queries, TLS SNI-domeinen en onversleutelde protocollen.",
  },
  {
    step: 3,
    title: "Device Identity Translation",
    status: "pending",
    detail: "Vertaalt MAC OUI, OS-match en poorten naar herkenbare apparaatprofielen.",
  },
  {
    step: 4,
    title: "AI Threat & CVE Correlation",
    status: "pending",
    detail: "Berekent Trust Scores (0–100) en koppelt bevindingen aan risico's.",
  },
  {
    step: 5,
    title: "Autonome Remediatie & Workspace Sync",
    status: "pending",
    detail: "Genereert OS-specifieke firewall-regels en bereidt Google Workspace export voor.",
  },
];

export default function NetPulsePage() {
  const [companionUrl, setCompanionUrl] = useState(DEFAULT_COMPANION_URL);
  const [cloudWorkerUrl, setCloudWorkerUrl] = useState("");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [engineStatus, setEngineStatus] = useState<EngineStatus | null>(null);
  const [cloudHealth, setCloudHealth] = useState<CloudWorkerHealth | null>(null);
  const [checkingHealth, setCheckingHealth] = useState(true);

  const [publicTarget, setPublicTarget] = useState("https://example.com");
  const [isScanning, setIsScanning] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [trace, setTrace] = useState<AgentTraceStep[]>(INITIAL_TRACE);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [filter, setFilter] = useState<"all" | RiskSeverity>("all");
  const [expandedIps, setExpandedIps] = useState<Record<string, boolean>>({});
  const [selectedDevice, setSelectedDevice] = useState<RealDevice | null>(null);

  const [settingsOpen, setSettingsOpen] = useState(false);
  const [syncResult, setSyncResult] = useState<WorkspaceSyncResponse | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    try {
      const savedUrl = localStorage.getItem("netpulse_companion_url");
      const savedWorker = localStorage.getItem("netpulse_cloud_worker_url");
      const savedWebhook = localStorage.getItem("netpulse_webhook_url");
      if (savedUrl) setCompanionUrl(savedUrl);
      if (savedWorker) setCloudWorkerUrl(savedWorker);
      if (savedWebhook) setWebhookUrl(savedWebhook);
    } catch {
      // ignore storage errors
    }
  }, []);

  const refreshHealth = useCallback(async (silent = false) => {
    if (!silent) setCheckingHealth(true);
    const [cloud, local] = await Promise.all([
      fetchCloudWorkerHealth(cloudWorkerUrl),
      fetchCompanionHealth(companionUrl),
    ]);
    setCloudHealth(cloud);
    setEngineStatus(local);
    if (!silent) setCheckingHealth(false);
  }, [cloudWorkerUrl, companionUrl]);

  useEffect(() => {
    refreshHealth(false);
  }, [refreshHealth]);

  const updateTraceStep = (stepNum: number, patch: Partial<AgentTraceStep>) => {
    setTrace((prev) =>
      prev.map((item) => (item.step === stepNum ? { ...item, ...patch } : item))
    );
  };

  const copyText = async (key: string, value: string) => {
    await navigator.clipboard.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  const handlePcapUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;

    setIsScanning(true);
    setErrorMessage(null);
    setSyncResult(null);
    setTrace(INITIAL_TRACE);

    const t0 = Date.now();
    try {
      updateTraceStep(1, { status: "done", detail: `PCAP-bestand geladen: ${file.name} (${(file.size / 1024).toFixed(1)} KB).` });
      updateTraceStep(2, { status: "running", detail: "Cloud Docker Worker draait tshark -r pakketanalyse..." });

      const finalReport = await runCloudWorkerPcap(file, cloudWorkerUrl);

      updateTraceStep(2, {
        status: "done",
        detail: `${finalReport.devices.length} IP-endpoints uit PCAP geëxtraheerd via tshark.`,
      });
      updateTraceStep(3, { status: "done", detail: "Protocollen, DNS-queries en TLS SNI gegroepeerd per host." });
      updateTraceStep(4, {
        status: "done",
        detail: `Trust Score ${finalReport.networkHealthScore}/100 berekend.`,
        durationMs: Date.now() - t0,
      });
      updateTraceStep(5, { status: "done", detail: "Firewall-regels & Google Workspace export gereed." });

      setReport(finalReport);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Cloud PCAP-analyse mislukt.";
      setErrorMessage(msg);
      setTrace((prev) =>
        prev.map((s) => (s.status === "running" ? { ...s, status: "error", detail: msg } : s))
      );
    } finally {
      setIsScanning(false);
    }
  };

  const handlePublicDomainAudit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!publicTarget.trim()) return;

    setIsScanning(true);
    setErrorMessage(null);
    setSyncResult(null);
    setTrace(INITIAL_TRACE);

    const t0 = Date.now();
    try {
      if (cloudHealth?.workerOnline && cloudHealth?.nmapInstalled) {
        updateTraceStep(1, { status: "running", detail: `Cloud Docker Nmap (-sV) scant ${publicTarget}...` });
        updateTraceStep(2, { status: "running", detail: "Live DNS, TLS/SSL-certificaat & HTTP headers ophalen..." });

        const finalReport = await runCloudWorkerNmap(publicTarget.trim(), cloudWorkerUrl);

        updateTraceStep(1, { status: "done", detail: `Cloud Nmap voltooid (${finalReport.devices.length} host).` });
        updateTraceStep(2, { status: "done", detail: "DNS, TLS & HTTP security headers uitgelezen." });
        updateTraceStep(3, { status: "done", detail: "Service-versies & poorten gekoppeld." });
        updateTraceStep(4, {
          status: "done",
          detail: `Trust Score ${finalReport.networkHealthScore}/100 (Cloud Docker Nmap).`,
          durationMs: Date.now() - t0,
        });
        updateTraceStep(5, { status: "done", detail: "Remediation-stappen & Workspace Sync klaar." });

        setReport(finalReport);
        return;
      }

      updateTraceStep(1, { status: "running", detail: `Live DNS & bereikbaarheid op ${publicTarget}...` });
      updateTraceStep(2, { status: "running", detail: "Live TLS/HTTPS-status inspecteren..." });

      const scanRes = await runScanPipeline({
        mode: "public_domain_audit",
        target: publicTarget.trim(),
      });

      if (!scanRes.domainAudit) {
        throw new Error("Geen domein-auditresultaat ontvangen.");
      }

      updateTraceStep(1, {
        status: "done",
        detail: `DNS opgelost (${scanRes.domainAudit.resolvedIps[0] || scanRes.domainAudit.hostname}).`,
      });
      updateTraceStep(2, {
        status: "done",
        detail: `TLS: ${scanRes.domainAudit.tls.protocolVersion || (scanRes.domainAudit.tls.supported ? "Actief" : "Fout")}.`,
      });
      updateTraceStep(3, {
        status: "done",
        detail: `Publiek serverprofiel samengesteld voor ${scanRes.domainAudit.hostname}.`,
      });
      updateTraceStep(4, {
        status: "running",
        detail: "AI Threat Engine berekent Trust Score en hardening-advies...",
      });

      const finalReport = await runAgentPipeline({
        mode: "public_domain_audit",
        osPlatform: engineStatus?.osPlatform || "linux",
        domainAudit: scanRes.domainAudit,
      });

      updateTraceStep(4, {
        status: "done",
        detail: `Trust Score ${finalReport.networkHealthScore}/100 (${finalReport.engineModelUsed || "engine"}).`,
        durationMs: Date.now() - t0,
      });
      updateTraceStep(5, {
        status: "done",
        detail: "Remediation-stappen & Workspace Sync klaar.",
      });

      setReport({
        ...finalReport,
        warnings: [...(scanRes.warnings || []), ...(finalReport.warnings || [])],
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Publieke domein-audit mislukt.";
      setErrorMessage(msg);
      setTrace((prev) =>
        prev.map((s) => (s.status === "running" ? { ...s, status: "error", detail: msg } : s))
      );
    } finally {
      setIsScanning(false);
    }
  };

  const handleWorkspaceSync = async (targetReport: ScanReport | null) => {
    if (!targetReport) return;
    setSyncing(true);
    setErrorMessage(null);
    try {
      const res = await syncReportToWorkspace(targetReport, webhookUrl);
      setSyncResult(res);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Workspace sync mislukt.");
    } finally {
      setSyncing(false);
    }
  };

  const filteredDevices = useMemo(() => {
    const list = report?.devices || [];
    if (filter === "all") return list;
    return list.filter((d) => d.riskLevel === filter);
  }, [report, filter]);

  const counts = useMemo(() => {
    const list = report?.devices || [];
    return {
      all: list.length,
      critical: list.filter((d) => d.riskLevel === "critical").length,
      warning: list.filter((d) => d.riskLevel === "warning").length,
      safe: list.filter((d) => d.riskLevel === "safe").length,
    };
  }, [report]);

  const nmapReady = Boolean(cloudHealth?.nmapInstalled || engineStatus?.nmapInstalled);
  const tsharkReady = Boolean(cloudHealth?.tsharkInstalled || engineStatus?.tsharkInstalled);
  const workerReady = Boolean(cloudHealth?.workerOnline);

  return (
    <div className="min-h-screen flex flex-col">
      {/* Topbar */}
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#060913]/90 backdrop-blur-xl">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500 to-emerald-500 text-slate-950 shadow-lg shadow-cyan-500/20">
              <Activity className="h-5 w-5 stroke-[2.5]" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-lg font-bold tracking-tight text-white">NetPulse AI</span>
                <span className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-cyan-300">
                  by Zytron
                </span>
              </div>
              <p className="text-xs text-slate-400">Autonomous WiFi &amp; Network Security Copilot</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge label="Cloud Worker (Docker)" ready={workerReady} checking={checkingHealth} />
            <StatusBadge label="Nmap Engine" ready={nmapReady} checking={checkingHealth} />
            <StatusBadge label="Wireshark (tshark)" ready={tsharkReady} checking={checkingHealth} />
            <button
              type="button"
              onClick={() => refreshHealth(false)}
              className="inline-flex h-8 w-8 items-center justify-center rounded-full border border-slate-800 bg-slate-900 text-slate-400 hover:text-white cursor-pointer"
              title="Hercontroleer Cloud Worker status"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${checkingHealth ? "animate-spin" : ""}`} />
            </button>
          </div>

          <div className="flex items-center gap-2.5">
            <div className="flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900/80 px-3 py-1.5 text-xs font-semibold text-slate-200">
              <ShieldCheck className="h-4 w-4 text-cyan-400" />
              <span className="text-slate-400 font-normal hidden sm:inline">Health Score:</span>
              <span className="font-bold tabular-nums">
                {report ? `${report.networkHealthScore}/100` : "—"}
              </span>
            </div>
            <button
              type="button"
              onClick={() => handleWorkspaceSync(report)}
              disabled={!report || syncing}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-emerald-500/50 disabled:opacity-40 cursor-pointer"
            >
              {syncing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FileSpreadsheet className="h-3.5 w-3.5 text-emerald-400" />}
              <span className="hidden sm:inline">Workspace Sync</span>
            </button>
            <button
              type="button"
              onClick={() => setSettingsOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/50 cursor-pointer"
            >
              <Settings className="h-3.5 w-3.5 text-slate-400" />
              <span className="hidden md:inline">Instellingen</span>
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-7xl flex-1 space-y-6 px-4 py-6 sm:px-6">
        {/* Hero Action Cards — 100% Zero-Install Browser & Docker Cloud Worker */}
        <section className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className="rounded-2xl border border-cyan-500/30 bg-gradient-to-br from-slate-900/90 via-slate-900/75 to-cyan-950/30 p-6">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-300">
              <Globe className="h-4 w-4" />
              {workerReady ? "Cloud Docker Nmap + Domein Audit" : "Direct Zonder Installatie"}
            </div>
            <h1 className="mt-2 text-xl font-bold text-white">
              Live Publieke Domein &amp; Cloud Nmap Audit
            </h1>
            <p className="mt-1.5 text-xs text-slate-300 leading-relaxed">
              Werkt direct in de browser zonder installatie. Met gekoppelde Docker Cloud Worker (Render / Railway / Fly.io) draait ook echte <code className="text-cyan-300">nmap -sV</code> op het doelwit.
            </p>
            <form onSubmit={handlePublicDomainAudit} className="mt-5 flex flex-col gap-2.5 sm:flex-row">
              <input
                type="text"
                value={publicTarget}
                onChange={(e) => setPublicTarget(e.target.value)}
                placeholder="https://example.com of 1.1.1.1"
                className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-4 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={isScanning || !publicTarget.trim()}
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:brightness-110 cursor-pointer disabled:opacity-50"
              >
                {isScanning ? <Loader2 className="h-4 w-4 animate-spin" /> : <Sparkles className="h-4 w-4" />}
                Start Live Audit
              </button>
            </form>
          </div>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/65 p-6">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-emerald-300">
              <Cloud className="h-4 w-4" />
              Docker Cloud Worker — Wireshark (tshark)
            </div>
            <h2 className="mt-2 text-xl font-bold text-white">PCAP / Pakket-Bestand Analyse</h2>
            <p className="mt-1.5 text-xs text-slate-300 leading-relaxed">
              Upload een <code className="text-emerald-300">.pcap</code> of <code className="text-emerald-300">.pcapng</code> capture naar de Linux Docker Worker met vooraf geïnstalleerde <code className="text-emerald-300">tshark</code> voor directe protocol-, DNS- en TLS SNI-analyse.
            </p>
            <div className="mt-5 flex flex-wrap items-center gap-3">
              <label className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-5 py-2.5 text-sm font-semibold text-emerald-200 hover:bg-emerald-500/25 cursor-pointer">
                <FileUp className="h-4 w-4" />
                Upload .pcap / .pcapng
                <input
                  type="file"
                  accept=".pcap,.pcapng,.cap"
                  onChange={handlePcapUpload}
                  disabled={isScanning}
                  className="hidden"
                />
              </label>
              {!workerReady && (
                <button
                  type="button"
                  onClick={() => setSettingsOpen(true)}
                  className="text-xs font-medium text-cyan-300 underline underline-offset-4 hover:text-cyan-200 cursor-pointer"
                >
                  Koppel Render / Railway / Fly.io Worker URL
                </button>
              )}
            </div>
          </div>
        </section>

        {/* Errors / Warnings / Sync Result */}
        {errorMessage && (
          <div className="flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
            <ShieldAlert className="h-4 w-4 text-rose-400 shrink-0" />
            <span>{errorMessage}</span>
          </div>
        )}
        {report?.warnings && report.warnings.length > 0 && (
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200 space-y-1">
            {report.warnings.map((w, idx) => (
              <p key={`warn-${idx}`}>• {w}</p>
            ))}
          </div>
        )}
        {syncResult && (
          <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200 space-y-1">
            <p className="font-semibold">{syncResult.message}</p>
            <p className="font-mono text-[11px] text-emerald-300/90">
              Preview: {syncResult.payloadPreview.targetSummary} | Score {syncResult.payloadPreview.networkHealthScore}/100 | Kritiek: {syncResult.payloadPreview.criticalCount}, Waarschuwing: {syncResult.payloadPreview.warningCount}, Veilig: {syncResult.payloadPreview.safeCount}
            </p>
          </div>
        )}

        {/* Live Agent Thought Trace (stable positional keys) */}
        <section className="rounded-2xl border border-slate-800 bg-slate-900/50 p-5">
          <div className="flex items-center gap-2 mb-4">
            <Cpu className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">Live Agent Thought Trace</h2>
          </div>
          <div className="grid grid-cols-1 gap-2.5 lg:grid-cols-5">
            {trace.map((item) => (
              <div
                key={`trace-step-${item.step}`}
                className={`rounded-xl border p-3.5 transition-colors ${
                  item.status === "done"
                    ? "border-emerald-500/30 bg-emerald-500/5"
                    : item.status === "running"
                      ? "border-cyan-500/50 bg-cyan-500/10"
                      : item.status === "error"
                        ? "border-rose-500/40 bg-rose-500/10"
                        : "border-slate-800 bg-slate-950/50"
                }`}
              >
                <div className="flex items-center justify-between mb-1">
                  <span className="text-[11px] font-mono text-slate-400">[{item.step}/5]</span>
                  {item.status === "done" && <CheckCircle2 className="h-4 w-4 text-emerald-400" />}
                  {item.status === "running" && <Loader2 className="h-4 w-4 text-cyan-400 animate-spin" />}
                  {item.status === "error" && <XCircle className="h-4 w-4 text-rose-400" />}
                  {item.status === "pending" && <Circle className="h-4 w-4 text-slate-600" />}
                </div>
                <p className="text-xs font-semibold text-white">{item.title}</p>
                <p className="mt-1 text-[11px] text-slate-400">{item.detail}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Public Domain Technical Breakdown */}
        {report?.domainAudit && (
          <section className="grid grid-cols-1 gap-4 rounded-2xl border border-slate-800 bg-slate-900/60 p-5 lg:grid-cols-3 text-xs">
            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 space-y-1.5">
              <p className="font-semibold uppercase tracking-wider text-cyan-300">DNS Records</p>
              <p>A: <span className="font-mono text-slate-300">{report.domainAudit.dns.a.join(", ") || "—"}</span></p>
              <p>SPF: <span className="font-mono text-slate-300">{report.domainAudit.dns.spf ? "Aanwezig" : "Ontbreekt"}</span></p>
              <p>DMARC: <span className="font-mono text-slate-300">{report.domainAudit.dns.dmarc ? "Aanwezig" : "Ontbreekt"}</span></p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 space-y-1.5">
              <p className="font-semibold uppercase tracking-wider text-emerald-300">TLS / SSL Certificaat</p>
              <p>Protocol: <span className="font-mono text-slate-300">{report.domainAudit.tls.protocolVersion || "—"}</span></p>
              <p>Uitgever: <span className="text-slate-300">{report.domainAudit.tls.issuer || "—"}</span></p>
              <p>Resterend: <span className="text-slate-300">{typeof report.domainAudit.tls.daysRemaining === "number" ? `${report.domainAudit.tls.daysRemaining} dagen` : "—"}</span></p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 space-y-1.5">
              <p className="font-semibold uppercase tracking-wider text-amber-300">HTTP Headers &amp; Poorten</p>
              <p>Ontbrekend: <span className="text-slate-300">{report.domainAudit.http.missingHeaders.length}</span></p>
              <p>Server Banner: <span className="font-mono text-slate-300">{report.domainAudit.http.serverBannerLeakage || "Geen"}</span></p>
              <p>Open poorten: <span className="font-mono text-cyan-300">{report.domainAudit.openPorts.map((p) => p.port).join(", ") || "—"}</span></p>
            </div>
          </section>
        )}

        {/* Discovered Devices */}
        <section className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-lg font-bold text-white">Apparaat-overzicht &amp; Live Verkeersinzicht</h2>
            <div className="flex flex-wrap gap-1.5">
              {(
                [
                  { id: "all", label: `Alle Apparaten (${counts.all})` },
                  { id: "critical", label: `Kritiek (${counts.critical})` },
                  { id: "warning", label: `Waarschuwing (${counts.warning})` },
                  { id: "safe", label: `Veilig (${counts.safe})` },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setFilter(tab.id)}
                  className={`rounded-xl border px-3 py-1.5 text-xs font-medium cursor-pointer ${
                    filter === tab.id
                      ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                      : "border-slate-800 bg-slate-900 text-slate-400"
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          {!report ? (
            <div className="rounded-2xl border border-dashed border-slate-800 bg-slate-900/30 p-10 text-center">
              <ShieldCheck className="mx-auto h-9 w-9 text-slate-600" />
              <p className="mt-2 text-sm font-medium text-slate-300">Alleen Echte Data — Nog Geen Scan Uitgevoerd</p>
              <p className="mt-1 text-xs text-slate-500">
                Start een lokale Deep Network &amp; Packet Audit of een Publieke Domein Audit.
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4">
              {filteredDevices.map((dev) => {
                const isOpen = Boolean(expandedIps[dev.ip]);
                return (
                  <div key={dev.ip} className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <div className="flex items-center gap-2">
                          <h3 className="text-base font-semibold text-white">{dev.deviceType}</h3>
                          <span
                            className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                              dev.riskLevel === "critical"
                                ? "border-rose-500/40 bg-rose-500/15 text-rose-300"
                                : dev.riskLevel === "warning"
                                  ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                                  : "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                            }`}
                          >
                            {dev.riskLevel.toUpperCase()}
                          </span>
                        </div>
                        <p className="text-xs text-slate-400 font-mono">
                          {dev.ip} · MAC {dev.mac} · {dev.vendor} {dev.osGuess ? `· ${dev.osGuess}` : ""}
                        </p>
                      </div>
                      <div className="flex items-center gap-3">
                        <span className="text-sm font-bold text-white tabular-nums">{dev.trustScore}/100</span>
                        <button
                          type="button"
                          onClick={() => setSelectedDevice(dev)}
                          className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/35 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 cursor-pointer"
                        >
                          <Wrench className="h-3.5 w-3.5" />
                          Remediatie
                        </button>
                      </div>
                    </div>

                    <p className="text-xs text-slate-200">{dev.plainSummary}</p>

                    <button
                      type="button"
                      onClick={() => setExpandedIps((p) => ({ ...p, [dev.ip]: !isOpen }))}
                      className="inline-flex items-center gap-1 text-xs font-medium text-cyan-300 cursor-pointer"
                    >
                      {isOpen ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                      {isOpen ? "Verberg Nmap & Wireshark Inspector" : "Open Nmap & Wireshark Inspector"}
                    </button>

                    {isOpen && (
                      <div className="grid grid-cols-1 gap-4 rounded-xl border border-slate-800 bg-slate-950/80 p-4 lg:grid-cols-2 text-xs">
                        <div>
                          <p className="font-semibold text-slate-400 mb-2">Nmap Open Poorten ({dev.ports.length})</p>
                          {dev.ports.length === 0 ? (
                            <p className="text-slate-500">Geen open poorten gedetecteerd.</p>
                          ) : (
                            <ul className="space-y-1 font-mono">
                              {dev.ports.map((p) => (
                                <li key={`${p.protocol}-${p.port}`} className="text-slate-300">
                                  <span className="text-cyan-300">{p.port}/{p.protocol}</span> — {p.service}{" "}
                                  {[p.product, p.version].filter(Boolean).join(" ")}
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                        <div className="space-y-1.5">
                          <p className="font-semibold text-slate-400">Wireshark (tshark) Telemetry</p>
                          <p className="text-slate-300">
                            Pakketten: {dev.traffic.totalPacketsCaptured} ({(dev.traffic.bytesTransferred / 1024).toFixed(1)} KB)
                          </p>
                          <p className="text-slate-300">
                            DNS: <span className="font-mono text-cyan-300">{dev.traffic.dnsQueries.slice(0, 6).join(", ") || "—"}</span>
                          </p>
                          <p className="text-slate-300">
                            TLS SNI: <span className="font-mono text-emerald-300">{dev.traffic.tlsSniDomains.slice(0, 6).join(", ") || "—"}</span>
                          </p>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </main>

      {/* One-Click Remediation Drawer */}
      {selectedDevice && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm">
          <div className="flex h-full w-full max-w-xl flex-col border-l border-slate-800 bg-[#080d1a] p-6 overflow-y-auto space-y-5">
            <div className="flex items-start justify-between">
              <div>
                <p className="text-[11px] font-semibold uppercase tracking-wider text-cyan-300">One-Click Remediation</p>
                <h2 className="text-lg font-bold text-white">{selectedDevice.deviceType}</h2>
                <p className="text-xs font-mono text-slate-400">{selectedDevice.ip} · {selectedDevice.mac}</p>
              </div>
              <button type="button" onClick={() => setSelectedDevice(null)} className="p-1.5 text-slate-400 hover:text-white cursor-pointer">
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs text-slate-200 space-y-1">
              <p className="font-semibold text-amber-300">Technische Onderbouwing</p>
              <p>{selectedDevice.technicalReason}</p>
            </div>

            <div className="space-y-2">
              <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">1. Stappenplan</p>
              {selectedDevice.remediationSteps.map((step, i) => (
                <div key={`rem-${i}`} className="rounded-xl border border-slate-800 bg-slate-900/40 p-3 text-xs text-slate-200">
                  {i + 1}. {step}
                </div>
              ))}
            </div>

            <div className="space-y-2">
              <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">2. Kopieerbare Firewall-Regel</p>
              <div className="rounded-xl border border-slate-800 bg-slate-950 p-3.5">
                <pre className="whitespace-pre-wrap break-all font-mono text-xs text-cyan-300">
                  {selectedDevice.firewallCommand}
                </pre>
                <div className="mt-3 flex justify-end">
                  <button
                    type="button"
                    onClick={() => copyText("fw", selectedDevice.firewallCommand)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 cursor-pointer"
                  >
                    {copiedKey === "fw" ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedKey === "fw" ? "Gekopieerd" : "Kopieer Commando"}
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Settings Modal */}
      {settingsOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-[#080d1a] p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold text-white">Instellingen</h2>
              <button type="button" onClick={() => setSettingsOpen(false)} className="text-slate-400 hover:text-white cursor-pointer">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-300 mb-1">
                  Docker Cloud Worker URL (Render / Railway / Fly.io)
                </label>
                <input
                  type="url"
                  value={cloudWorkerUrl}
                  onChange={(e) => setCloudWorkerUrl(e.target.value)}
                  placeholder="https://netpulse-ai-worker.onrender.com (leeg = same-origin)"
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-white"
                />
              </div>
              <div>
                <label className="block text-slate-300 mb-1">Google Apps Script Webhook URL</label>
                <input
                  type="url"
                  value={webhookUrl}
                  onChange={(e) => setWebhookUrl(e.target.value)}
                  placeholder="https://script.google.com/macros/s/.../exec"
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-white"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  try {
                    localStorage.setItem("netpulse_cloud_worker_url", cloudWorkerUrl);
                    localStorage.setItem("netpulse_webhook_url", webhookUrl);
                  } catch {
                    // ignore
                  }
                  setSettingsOpen(false);
                  refreshHealth(false);
                }}
                className="rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 cursor-pointer"
              >
                Opslaan
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function StatusBadge({
  label,
  ready,
  checking,
}: {
  label: string;
  ready: boolean;
  checking: boolean;
}) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
        checking
          ? "border-slate-700 bg-slate-900 text-slate-300"
          : ready
            ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
            : "border-amber-500/30 bg-amber-500/10 text-amber-300"
      }`}
    >
      <span
        className={`h-2 w-2 rounded-full ${
          checking ? "bg-slate-400 animate-pulse" : ready ? "bg-emerald-400" : "bg-amber-400"
        }`}
      />
      {label}
    </span>
  );
}
