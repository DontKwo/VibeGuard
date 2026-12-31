import { describe, expect, it } from "vitest";
import { unzipSync } from "fflate";
import { toDurationSeconds } from "./components/DurationPicker";
import { sortProgramsBySeverity } from "./components/InstalledProgramsPanel";
import { parseGitHubRepoUrl, looksLikeDownloadableFileUrl } from "./lib/githubFetch";
import { normalizeExeKey } from "./lib/pathNorm";
import { formatReportMarkdown } from "./lib/reportExport";
import {
  buildVirusTotalFileUrl,
  buildVirusTotalSearchUrl,
  buildVirusTotalUrlReportLink,
  encodeVirusTotalUrlId,
  resolveVirusTotalTarget,
} from "./lib/virustotal";
import { createVirusTotalFolderZip, virusTotalFolderZipName } from "./lib/virusTotalUpload";
import {
  NATIVE_DOWNLOAD_LINKS,
  SANDBOX_STRENGTH_LABELS,
  SCAN_MODE_META,
  UI_STRINGS,
  defaultScanToolConfig,
} from "./strings";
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
    // Release downloads and asset URLs must scan as download URLs, never as source repo trees.
    const releaseUrls = [
      "https://github.com/DontKwo/VibeGuard/releases/latest/download/VibeGuard-Windows-Setup.exe",
      "https://github.com/DontKwo/VibeGuard/releases/download/v0.1.6/VibeGuard-Android.apk",
      "https://github.com/DontKwo/vaultpilot/releases/latest/download/VaultPilot-Windows.zip",
      "https://github.com/DontKwo/FOSSEverything/releases/latest/download/FOSSEverything-Windows-Installer.exe",
    ];
    for (const url of releaseUrls) {
      expect(parseGitHubRepoUrl(url)).toBeNull();
    }
    expect(parseGitHubRepoUrl("https://evil.example/DontKwo/gatekeeper")).toBeNull();
  });

  it("never uses the word Safe in verdict labels", () => {
    const values = Object.values(UI_STRINGS.verdicts);
    expect(values).toContain("No threats found");
    expect(values.some((label) => label.toLowerCase().includes("safe"))).toBe(false);
  });

  it("formats Markdown reports cleanly for files and URLs", () => {
    const report: ScanReport = {
      target_name: "sample.apk",
      verdict: "suspicious",
      reasons: ["Sensitive permissions requested"],
      detected_type: "android_apk",
      sha256: "a".repeat(64),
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
    expect(md).toContain(`https://www.virustotal.com/gui/file/${report.sha256}`);

    const urlReport: ScanReport = {
      ...report,
      target_name: "https://example.com",
      detected_type: "web_url",
      verdict: "no_threats_found",
    };
    const urlMd = formatReportMarkdown(urlReport);
    expect(urlMd).toContain("https://www.virustotal.com/gui/search/https%3A%2F%2Fexample.com");
    const repo = { ...report, detected_type: "source_repo" as const, target_name: "example/repo" };
    expect(formatReportMarkdown(repo)).not.toContain("virustotal.com/gui/file/");
    expect(formatReportMarkdown(repo, "https://github.com/example/repo")).toContain(
      "https://www.virustotal.com/gui/search/https%3A%2F%2Fgithub.com%2Fexample%2Frepo",
    );
  });

  it.each([
    ["https://example.com", "https%3A%2F%2Fexample.com"],
    ["https://downloads.example/setup.exe?os=win&arch=x64#latest", "https%3A%2F%2Fdownloads.example%2Fsetup.exe%3Fos%3Dwin%26arch%3Dx64%23latest"],
    ["https://github.com/example/repo/releases/download/v1/setup.exe", "https%3A%2F%2Fgithub.com%2Fexample%2Frepo%2Freleases%2Fdownload%2Fv1%2Fsetup.exe"],
    ["https://github.com/example/repo/tree/main", "https%3A%2F%2Fgithub.com%2Fexample%2Frepo%2Ftree%2Fmain"],
    ["https://example.com/café%20file.apk", "https%3A%2F%2Fexample.com%2Fcaf%C3%A9%2520file.apk"],
  ])("encodes %s as a single VirusTotal search path segment", (url: string, encoded: string): void => {
    const expected = `https://www.virustotal.com/gui/search/${encoded}`;
    expect(buildVirusTotalUrlReportLink(` ${url} `)).toBe(expected);
    expect(buildVirusTotalSearchUrl(url)).toBe(expected);
  });

  it("selects a real file hash or URL and never uses a tree summary as a file hash", () => {
    const hash = "A".repeat(64);
    const url = "https://github.com/example/repo";
    expect(encodeVirusTotalUrlId("https://example.com")).toBe("aHR0cHM6Ly9leGFtcGxlLmNvbQ");
    expect(buildVirusTotalFileUrl(hash)).toBe(`https://www.virustotal.com/gui/file/${hash.toLowerCase()}`);
    expect(resolveVirusTotalTarget({ detected_type: "windows_pe", target_name: "setup.exe", sha256: hash }, url))
      .toEqual({ kind: "file", value: hash.toLowerCase() });
    expect(resolveVirusTotalTarget({ detected_type: "source_repo", target_name: "repo", sha256: hash }, url))
      .toEqual({ kind: "url", value: url });
    expect(resolveVirusTotalTarget({ detected_type: "source_repo", target_name: "repo", sha256: hash })).toBeNull();
    expect(resolveVirusTotalTarget({ detected_type: "unknown_binary", target_name: "file", sha256: "" })).toBeNull();
  });

  it("packages only the scanned folder entries for manual or confirmed upload", async (): Promise<void> => {
    const zip = await createVirusTotalFolderZip([
      { path: "demo/nested/note.txt", data: [65, 66] },
      { path: "demo/test.exe", data: [77, 90, 0, 255] },
    ]);
    const files = unzipSync(zip);
    expect(Object.keys(files)).toEqual(["demo/nested/note.txt", "demo/test.exe"]);
    expect(Array.from(files["demo/test.exe"])).toEqual([77, 90, 0, 255]);
    expect(virusTotalFolderZipName("A folder / tests")).toBe("A_folder___tests.zip");
  });

  it.each(["../outside.txt", "/absolute.txt", "C:" + "/private.txt", "bad\\name", "__proto__", "x/../inside"])(
    "rejects unsafe upload ZIP entry %s", async (path: string): Promise<void> => {
      await expect(createVirusTotalFolderZip([{ path, data: [1] }])).rejects.toThrow("entry path");
    },
  );

  it("rejects empty, duplicate and over-budget upload ZIPs", async (): Promise<void> => {
    await expect(createVirusTotalFolderZip([])).rejects.toThrow("between 1 and 200");
    const entry = { path: "note.txt", data: [65] };
    await expect(createVirusTotalFolderZip([entry, entry])).rejects.toThrow("duplicate");
    await expect(createVirusTotalFolderZip(Array.from({ length: 201 }, (): typeof entry => entry)))
      .rejects.toThrow("between 1 and 200");
    await expect(createVirusTotalFolderZip([{ ...entry, data: new Array<number>(8 * 1024 * 1024 + 1) }]))
      .rejects.toThrow("8 MiB");
  });

  it("includes Browser Web edition, per-page guides, tooltips, scan modes, and human sandbox descriptions", () => {
    expect(NATIVE_DOWNLOAD_LINKS.some((entry) => entry.platform.includes("Browser"))).toBe(true);
    expect(Object.values(UI_STRINGS.pageGuides).every((text) => text.trim().length > 20)).toBe(true);
    expect(Object.values(UI_STRINGS.tooltips).every((text) => text.trim().length >= 12)).toBe(true);
    expect(Object.keys(UI_STRINGS.tabs)).toEqual(["check", "controls", "sandbox"]);
    expect(defaultScanToolConfig().depth).toBe("deep");
    expect(defaultScanToolConfig("quick").use_archive_unpack).toBe(false);
    expect(defaultScanToolConfig("deep").use_virustotal).toBe(true);
    expect(SCAN_MODE_META.deep.label).toBe("Deep Scan");
    expect(SANDBOX_STRENGTH_LABELS.app_container_restricted.title).not.toContain("_");
  });

  it("converts custom writable durations into seconds accurately", () => {
    expect(toDurationSeconds(45, "seconds")).toBe(45);
    expect(toDurationSeconds(15, "minutes")).toBe(900);
    expect(toDurationSeconds(2, "hours")).toBe(7200);
    expect(toDurationSeconds(10, "forever")).toBeNull();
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

  it("detects direct executable download URLs and normalizes executable paths", () => {
    expect(
      looksLikeDownloadableFileUrl(
        "https://github.com/DontKwo/VibeGuard/releases/latest/download/VibeGuard-Windows-Setup.exe",
      ),
    ).toBe(true);
    expect(looksLikeDownloadableFileUrl("https://github.com/DontKwo/VibeGuard")).toBe(false);
    expect(normalizeExeKey(' "Apps/Arduino IDE/Arduino IDE.exe" ')).toBe(
      "apps\\arduino ide\\arduino ide.exe",
    );
  });
});
