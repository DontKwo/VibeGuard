import { describe, expect, it } from "vitest";
import { sortProgramsBySeverity } from "./components/InstalledProgramsPanel";
import { parseGitHubRepoUrl } from "./lib/githubFetch";
import { formatReportMarkdown } from "./lib/reportExport";
import { buildVirusTotalFileUrl, buildVirusTotalSearchUrl } from "./lib/virustotal";
import { NATIVE_DOWNLOAD_LINKS, UI_STRINGS } from "./strings";
import type { InstalledAppCandidate, ScanReport } from "./types";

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

  it("includes Browser Web edition in download/access links and per-page guides", () => {
    expect(NATIVE_DOWNLOAD_LINKS.some((entry) => entry.platform.includes("Browser"))).toBe(true);
    expect(Object.values(UI_STRINGS.pageGuides).every((text) => text.startsWith("How to use:"))).toBe(true);
    expect(Object.values(UI_STRINGS.tooltips).every((text) => text.trim().length >= 12)).toBe(true);
  });

  it("sorts installed programs strictly by verdict severity", () => {
    const apps: InstalledAppCandidate[] = [
      { name: "UnscannedApp", executable_path: "u.exe", source: "Start Menu", resolved_via: null },
      { name: "CleanApp", executable_path: "c.exe", source: "ProgramFiles", resolved_via: null },
      { name: "BadApp", executable_path: "b.exe", source: "Start Menu", resolved_via: "b.lnk" },
      { name: "WarnApp", executable_path: "w.exe", source: "ProgramFiles", resolved_via: null },
    ];
    const mkReport = (verdict: ScanReport["verdict"]): ScanReport => ({
      target_name: "x",
      verdict,
      reasons: [],
      detected_type: "windows_pe",
      sha256: "",
      blake3: "",
      size_bytes: 10,
      entropy: 3.0,
      findings: [],
      binary_info: null,
      android_info: null,
      truncated_reason: null,
      engine_profile: "desktop_full",
      origin_hint: null,
      build_files_detected: [],
    });
    const sorted = sortProgramsBySeverity(apps, {
      "c.exe": mkReport("no_threats_found"),
      "b.exe": mkReport("known_malicious"),
      "w.exe": mkReport("suspicious"),
    });
    expect(sorted.map((a) => a.name)).toEqual(["BadApp", "WarnApp", "CleanApp", "UnscannedApp"]);
  });
});
