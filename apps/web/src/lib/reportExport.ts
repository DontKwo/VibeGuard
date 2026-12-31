import type { ScanReport } from "../types";
import { UI_STRINGS } from "../strings";
import { resolveVirusTotalTarget, virusTotalTargetLink } from "./virustotal";

function safeBaseName(targetName: string): string {
  const base = targetName.replace(/[^a-zA-Z0-9._-]+/g, "_").replace(/^_+|_+$/g, "");
  return base || "vibeguard-target";
}

export function formatReportMarkdown(report: ScanReport, sourceUrl?: string | null): string {
  const verdictLabel = UI_STRINGS.verdicts[report.verdict];
  const vtTarget = resolveVirusTotalTarget(report, sourceUrl);
  const lines = [
    `# VibeGuard Scan Report: ${report.target_name}`,
    "",
    `- **Verdict:** ${verdictLabel}`,
    `- **Detected Type:** ${report.detected_type}`,
    `- **Size:** ${report.size_bytes} bytes`,
    `- **SHA-256:** \`${report.sha256}\``,
    `- **BLAKE3:** \`${report.blake3}\``,
    ...(vtTarget ? [`- **VirusTotal Report Link:** ${virusTotalTargetLink(vtTarget)}`] : []),
    `- **Engine Profile:** ${report.engine_profile}`,
    "",
    "## Reasons",
    ...report.reasons.map((item) => `- ${item}`),
  ];

  if (report.findings.length > 0) {
    lines.push("", "## Findings");
    for (const finding of report.findings) {
      lines.push(`- [${finding.severity}] **${finding.title}** (\`${finding.path}\`): ${finding.detail}`);
    }
  }
  return lines.join("\n");
}

export function triggerDownload(filename: string, content: string, mimeType: string): void {
  downloadBlob(filename, new Blob([content], { type: mimeType }));
}

export function downloadBlob(filename: string, blob: Blob): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function buildReportFilename(report: ScanReport, formatKind: "json" | "md"): string {
  return `${safeBaseName(report.target_name)}-vibeguard-report.${formatKind}`;
}

export function serializeReportJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

export function exportScanReportJson(report: ScanReport): void {
  const name = buildReportFilename(report, "json");
  triggerDownload(name, serializeReportJson(report), "application/json");
}

export function exportScanReportMarkdown(report: ScanReport): void {
  const name = buildReportFilename(report, "md");
  triggerDownload(name, formatReportMarkdown(report), "text/markdown");
}
