import type { VirusTotalReview } from "../types";

export function buildVirusTotalFileUrl(sha256: string): string {
  const clean = sha256.trim().toLowerCase();
  return `https://www.virustotal.com/gui/file/${clean}`;
}

export function buildVirusTotalSearchUrl(query: string): string {
  return `https://www.virustotal.com/gui/search/${encodeURIComponent(query.trim())}`;
}

export async function browserCheckVirusTotalHash(
  sha256: string,
  apiKey?: string,
): Promise<VirusTotalReview> {
  const cleanHash = sha256.trim().toLowerCase();
  const reportUrl = buildVirusTotalFileUrl(cleanHash);
  const uploadUrl = "https://www.virustotal.com/gui/";
  const instructions =
    "Open the direct VirusTotal link above to inspect vendor detections for this SHA-256 without uploading anything. If VirusTotal has not analyzed this hash yet, you can manually drop the file on VirusTotal's upload page.";

  const trimmedKey = (apiKey || "").trim();
  if (!trimmedKey) {
    return {
      sha256: cleanHash,
      report_url: reportUrl,
      upload_url: uploadUrl,
      status: "needs_api_key",
      malicious_count: 0,
      suspicious_count: 0,
      undetected_count: 0,
      harmless_count: 0,
      flagged_vendors: [],
      meaningful_name: null,
      summary:
        "No VirusTotal API key configured. Click Open VirusTotal report to view multi-engine results directly.",
      instructions,
    };
  }

  try {
    const res = await fetch(`https://www.virustotal.com/api/v3/files/${cleanHash}`, {
      headers: {
        "x-apikey": trimmedKey,
        Accept: "application/json",
      },
      signal: AbortSignal.timeout(10000),
    });

    if (res.status === 404) {
      return {
        sha256: cleanHash,
        report_url: reportUrl,
        upload_url: uploadUrl,
        status: "not_found",
        malicious_count: 0,
        suspicious_count: 0,
        undetected_count: 0,
        harmless_count: 0,
        flagged_vendors: [],
        meaningful_name: null,
        summary: "VirusTotal has no report for this SHA-256 hash yet.",
        instructions,
      };
    }

    if (!res.ok) {
      return {
        sha256: cleanHash,
        report_url: reportUrl,
        upload_url: uploadUrl,
        status: "error",
        malicious_count: 0,
        suspicious_count: 0,
        undetected_count: 0,
        harmless_count: 0,
        flagged_vendors: [],
        meaningful_name: null,
        summary: `VirusTotal returned HTTP ${res.status}. Use the direct report link above.`,
        instructions,
      };
    }

    const payload = (await res.json()) as {
      data?: {
        attributes?: {
          meaningful_name?: string;
          last_analysis_stats?: {
            malicious?: number;
            suspicious?: number;
            undetected?: number;
            harmless?: number;
          };
          last_analysis_results?: Record<string, { category?: string; result?: string | null }>;
        };
      };
    };
    const attrs = payload.data?.attributes;
    const stats = attrs?.last_analysis_stats;
    const malicious = stats?.malicious ?? 0;
    const suspicious = stats?.suspicious ?? 0;
    const undetected = stats?.undetected ?? 0;
    const harmless = stats?.harmless ?? 0;
    const flagged: string[] = [];
    for (const [vendor, val] of Object.entries(attrs?.last_analysis_results || {})) {
      if (val.category === "malicious" || val.category === "suspicious") {
        flagged.push(`${vendor}: ${val.result || val.category}`);
        if (flagged.length >= 12) {
          break;
        }
      }
    }
    const total = malicious + suspicious + undetected + harmless;
    return {
      sha256: cleanHash,
      report_url: reportUrl,
      upload_url: uploadUrl,
      status: "ok",
      malicious_count: malicious,
      suspicious_count: suspicious,
      undetected_count: undetected,
      harmless_count: harmless,
      flagged_vendors: flagged,
      meaningful_name: attrs?.meaningful_name ?? null,
      summary: `${malicious} malicious, ${suspicious} suspicious out of ${total} VirusTotal engines.`,
      instructions,
    };
  } catch {
    return {
      sha256: cleanHash,
      report_url: reportUrl,
      upload_url: uploadUrl,
      status: "browser_cors_blocked",
      malicious_count: 0,
      suspicious_count: 0,
      undetected_count: 0,
      harmless_count: 0,
      flagged_vendors: [],
      meaningful_name: null,
      summary:
        "VirusTotal blocks direct browser cross-origin API fetches. Open the direct SHA-256 report link above, or use the VibeGuard Desktop app for inline API lookups.",
      instructions,
    };
  }
}
