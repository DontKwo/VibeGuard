import type { ScanReport } from "../types";
import { UI_STRINGS } from "../strings";

function safeBaseName(targetName: string): string {
  const base = targetName.replace(/[^a-zA-Z0-9._-]+/g, "_").replace(/^_+|_+$/g, "");
  return base || "vibeguard-target";
}

export function formatReportMarkdown(report: ScanReport): string {
  const verdictLabel = UI_STRINGS.verdicts[report.verdict];
  const lines = [
    `# VibeGuard Scan Report: ${report.target_name}`,
    "",
    `- **Verdict:** ${verdictLabel}`,
    `- **Detected Type:** ${report.detected_type}`,
    `- **Size:** ${report.size_bytes} bytes`,
    `- **SHA-256:** \`${report.sha256}\``,
    `- **BLAKE3:** \`${report.blake3}\``,
    `- **VirusTotal SHA-256 Link:** https://www.virustotal.com/gui/file/${report.sha256}`,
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
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function exportScanReportJson(report: ScanReport): void {
  const name = `${safeBaseName(report.target_name)}-vibeguard-report.json`;
  triggerDownload(name, JSON.stringify(report, null, 2), "application/json");
}

export function exportScanReportMarkdown(report: ScanReport): void {
  const name = `${safeBaseName(report.target_name)}-vibeguard-report.md`;
  triggerDownload(name, formatReportMarkdown(report), "text/markdown");
}
