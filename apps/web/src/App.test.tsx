import { describe, expect, it } from "vitest";
import { parseGitHubRepoUrl } from "./lib/githubFetch";
import { formatReportMarkdown } from "./lib/reportExport";
import { buildVirusTotalFileUrl, buildVirusTotalSearchUrl } from "./lib/virustotal";
import { UI_STRINGS } from "./strings";
import type { ScanReport } from "./types";

describe("VibeGuard browser helpers", () => {
  it("parses public GitHub repository URLs safely", () => {
    expect(parseGitHubRepoUrl("https://github.com/DontKwo/VibeGuard")).toEqual({
      owner: "DontKwo",
      repo: "VibeGuard",
      branch: undefined,
    });
    expect(parseGitHubRepoUrl("https://github.com/DontKwo/VibeGuard/tree/main")).toEqual({
      owner: "DontKwo",
      repo: "VibeGuard",
      branch: "main",
    });
    expect(parseGitHubRepoUrl("https://evil.example/DontKwo/gatekeeper")).toBeNull();
  });

  it("never uses the word Safe in verdict labels", () => {
    const values = Object.values(UI_STRINGS.verdicts);
    expect(values).toContain("No threats found");
    expect(values.some((label) => label.toLowerCase().includes("safe"))).toBe(false);
  });

  it("formats Markdown reports cleanly", () => {
    const report: ScanReport = {
      target_name: "sample.apk",
      verdict: "suspicious",
      reasons: ["Sensitive permissions requested"],
      detected_type: "android_apk",
      sha256: "abc",
      blake3: "def",
      size_bytes: 128,
      entropy: 4.5,
      findings: [
        {
          id: "APK_HIGH_RISK_PERMS",
          severity: "high",
          category: "android_permissions",
          title: "Sensitive Android permissions requested",
          detail: "Requests SYSTEM_ALERT_WINDOW",
          path: "sample.apk",
        },
      ],
      binary_info: null,
      android_info: null,
      truncated_reason: null,
      engine_profile: "browser_lite_wasm",
      origin_hint: null,
      build_files_detected: [],
    };
    const md = formatReportMarkdown(report);
    expect(md).toContain("# VibeGuard Scan Report: sample.apk");
    expect(md).toContain("Suspicious");
    expect(md).toContain("https://www.virustotal.com/gui/file/abc");
  });

  it("generates direct VirusTotal file and search links", () => {
    expect(buildVirusTotalFileUrl("ABCD")).toBe("https://www.virustotal.com/gui/file/abcd");
    expect(buildVirusTotalSearchUrl("https://github.com/DontKwo/VibeGuard")).toBe(
      "https://www.virustotal.com/gui/search/https%3A%2F%2Fgithub.com%2FDontKwo%2FVibeGuard",
    );
  });
});
