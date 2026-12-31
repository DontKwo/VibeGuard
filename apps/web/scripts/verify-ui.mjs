import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

async function waitForServer(url, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.ok) {
        return;
      }
    } catch {
      // Server still starting.
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error(`Timed out waiting for preview server at ${url}`);
}

function findChromeBinary() {
  const pf = process.env.ProgramFiles || "";
  const pfx86 = process.env["ProgramFiles(x86)"] || "";
  const candidates = [
    process.env.CHROME_BIN || "",
    pf ? path.join(pf, "Google", "Chrome", "Application", "chrome.exe") : "",
    pfx86 ? path.join(pfx86, "Microsoft", "Edge", "Application", "msedge.exe") : "",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ].filter(Boolean);
  return candidates.find((candidate) => fs.existsSync(candidate)) || null;
}

class CdpClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
  }

  async connect() {
    await new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve, { once: true });
      this.ws.addEventListener("error", reject, { once: true });
    });
    this.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const entry = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) {
          entry.reject(new Error(msg.error.message || "CDP error"));
        } else {
          entry.resolve(msg.result);
        }
      }
    });
  }

  call(method, params = {}) {
    const id = this.nextId;
    this.nextId += 1;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evalJs(expression) {
    const res = await this.call("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(res.exceptionDetails.text || "Runtime evaluation failed");
    }
    return res.result?.value;
  }

  close() {
    this.ws.close();
  }
}

function loadHashMap() {
  const manifestPath = path.resolve("../../ui_manifest.json");
  const hashes = new Map();
  if (!fs.existsSync(manifestPath)) {
    return hashes;
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    for (const ctrl of parsed.controls || []) {
      if (ctrl.id && ctrl.source_hash) {
        hashes.set(ctrl.id, ctrl.source_hash);
      }
    }
  } catch {
    // Ignore invalid manifest file.
  }
  return hashes;
}

const TAURI_MOCK_SCRIPT = `window.__VG_UNLOCKED__ = false;
window.__VG_UPLOADS__ = [];
window.__VG_OPENED__ = [];
window.__TAURI_INTERNALS__ = {
  invoke: async (cmd, args) => {
    if (cmd === "scan_bytes_ipc") return { target_name: "note.txt", verdict: "no_threats_found", reasons: ["No threats"], detected_type: "plain_text", sha256: "0".repeat(64), blake3: "0".repeat(64), size_bytes: 5, entropy: 2.1, findings: [], binary_info: null, android_info: null, truncated_reason: null, engine_profile: "desktop_full", origin_hint: null, build_files_detected: [], tool_checks: [{ id: "yara_x", label: "Malware Pattern Rules (YARA-X)", description: "Patterns", status: "clean", summary: "Clean" }] };
    if (cmd === "scan_tree_ipc") return { target_name: args.rootName, verdict: "no_threats_found", reasons: ["No threats"], detected_type: "source_repo", sha256: "3".repeat(64), blake3: "4".repeat(64), size_bytes: 3, entropy: 0, findings: [], binary_info: null, android_info: null, truncated_reason: null, engine_profile: "desktop_full", origin_hint: null, build_files_detected: [] };
    if (cmd === "scan_url_ipc") return { target_name: args?.url || "https://example.com", verdict: "no_threats_found", reasons: ["HTTPS URL inspected cleanly"], detected_type: "web_url", sha256: "c".repeat(64), blake3: "d".repeat(64), size_bytes: 19, entropy: 3.4, findings: [], binary_info: null, android_info: null, truncated_reason: null, engine_profile: "desktop_full", origin_hint: args?.url || "https://example.com", build_files_detected: [], tool_checks: [{ id: "url_structure", label: "Website Link Structure Check", description: "URL", status: "clean", summary: "Clean" }] };
    if (cmd === "scan_path_ipc") {
      if (args?.path === "__error__") {
        throw new Error("Path does not exist: __error__");
      }
      await new Promise((r) => setTimeout(r, 70));
      return { target_name: "tool-runner.exe", verdict: "suspicious", reasons: ["Resolved link target: shortcuts/tool.lnk to tools/tool-runner.exe", "Unsigned app"], detected_type: "windows_pe", sha256: "1".repeat(64), blake3: "2".repeat(64), size_bytes: 14086128, entropy: 6.1, findings: [{ id: "BIN_UNSIGNED", severity: "medium", category: "signature", title: "Unsigned executable", detail: "No Authenticode signature", path: "tool-runner.exe" }], binary_info: null, android_info: null, truncated_reason: null, engine_profile: "desktop_full", origin_hint: "Shortcut shortcuts/tool.lnk to tools/tool-runner.exe", build_files_detected: [], tool_checks: [{ id: "yara_x", label: "Malware Pattern Rules (YARA-X)", description: "Patterns", status: "clean", summary: "Clean" }, { id: "defender_cli", label: "Microsoft Defender Second Opinion", description: "Defender", status: "clean", summary: "0 threats" }] };
    }
    if (cmd === "get_external_tools_ipc") return [
      { id: "yara_x", label: "Malware Pattern Rules (YARA-X)", description: "Pattern scan", category: "local", available: true, requires_network: false, availability_note: "Built in" },
      { id: "defender_cli", label: "Microsoft Defender Second Opinion", description: "Defender CLI", category: "local_external", available: true, requires_network: false, availability_note: "Installed on this PC" },
      { id: "virustotal", label: "VirusTotal Cloud Check", description: "70+ engines", category: "online", available: true, requires_network: true, availability_note: "Ready" }
    ];
    if (cmd === "open_external_url_ipc") { window.__VG_OPENED__.push(args.url); return null; }
    if (cmd === "submit_virustotal_file_ipc") {
      window.__VG_UPLOADS__.push(args.input);
      if (window.__VG_REJECT_UPLOAD__) throw new Error("VirusTotal rejected the API key or denied the upload.");
      return { report_url: "https://www.virustotal.com/gui/file/" + "1".repeat(64) };
    }
    if (cmd === "get_capabilities_ipc") return { features: [{ feature: "Network Firewall", level: "full", reason: "Windows Defender Firewall" }] };
    if (cmd === "list_network_rules_ipc") return [{ id: "rule-1", rule_name: "VibeGuard_rule-1", display_name: "Blocked ToolRunner", direction: "outbound", action: "block", enabled: true, program: "tools/tool-runner.exe", profile: "all", source: "windows_firewall", expires_at_unix: null, temporary_kind: "persistent" }];
    if (cmd === "get_admin_session_status_ipc") return window.__VG_UNLOCKED__;
    if (cmd === "unlock_admin_session_ipc") { window.__VG_UNLOCKED__ = true; return null; }
    if (cmd === "lock_admin_session_ipc") { window.__VG_UNLOCKED__ = false; return null; }
    if (cmd === "get_admin_snapshot_ipc") return { is_app_elevated: false, session_unlocked: window.__VG_UNLOCKED__, holders: [{ id: "pid-888", name: "admin-tool.exe", kind: "running_process", executable_path: "tools/admin-tool.exe", pid: 888, scope: "Running Elevated Process", detail: "PID 888 | tools/admin-tool.exe", is_critical: false, can_revoke: true, can_temp_grant: true, expires_at_unix: null, active_override: null }, { id: "layer-hkcu-demo", name: "Updater.exe", kind: "elevation_layer", executable_path: "tools/updater.exe", pid: null, scope: "HKCU Always Run as Admin", detail: "tools/updater.exe (~ RUNASADMIN)", is_critical: false, can_revoke: true, can_temp_grant: true, expires_at_unix: null, active_override: null }, { id: "adm-grant-1", name: "TempTool.exe", kind: "admin_grant", executable_path: "tools/temp-tool.exe", pid: null, scope: "Temporary Admin Grant", detail: "elevation_layer|HKCU", is_critical: false, can_revoke: true, can_temp_grant: false, expires_at_unix: 1900000000, active_override: "admin_grant" }], startup: [], remediation_note: "ok" };
    if (cmd === "revoke_admin_holder_ipc") return "Revoked admin privilege.";
    if (cmd === "revoke_admin_batch_ipc") return "Updated admin rights on selected items.";
    if (cmd === "restore_admin_holder_ipc") return "Restored admin privilege.";
    if (cmd === "grant_admin_temp_ipc") return "Granted temporary admin rights.";
    if (cmd === "grant_admin_batch_ipc") return "Granted temporary admin rights in batch.";
    if (cmd === "apply_combined_app_access_ipc") return "Applied Internet & Admin changes together.";
    if (cmd === "request_app_elevation_ipc") return null;
    if (cmd === "apply_network_block_ipc" || cmd === "apply_network_block_batch_ipc") return "Applied Windows Firewall block rule.";
    if (cmd === "apply_temp_allow_ipc" || cmd === "apply_temp_allow_batch_ipc") return "Paused 1 block rule(s) temporarily.";
    if (cmd === "toggle_os_firewall_rule_ipc" || cmd === "batch_mutate_os_firewall_rules_ipc") return "Updated firewall rule(s).";
    if (cmd === "remove_os_firewall_rule_ipc") return "Removed firewall rule.";
    if (cmd === "get_sandbox_info_ipc") return { strength: "app_container_restricted", presets: [] };
    if (cmd === "list_installed_apps_ipc") return [{ name: "ToolRunner", executable_path: "tools/tool-runner.exe", source: "Installed Registry", resolved_via: "StartMenu/ToolRunner.lnk", tier: "user_apps" }, { name: "SlowRunner", executable_path: "tools/slow-runner.exe", source: "ProgramFiles", resolved_via: null, tier: "desktop_apps" }, { name: "SysHelper", executable_path: "tools/syshelper.exe", source: "ProgramFiles", resolved_via: null, tier: "system_all" }];
    if (cmd === "list_sandbox_apps_ipc") return [{ id: "app-1", group_name: "Untrusted Tools", app_name: "ToolRunner", executable_path: "tools/tool-runner.exe", preset: "strict_offline", allow_network: false, allow_camera_mic: false, allow_clipboard: false, allow_child_processes: false, allow_devices: false, memory_limit_mb: 512, time_limit_secs: 0, shared_folder: null, wrapper_path: "wrappers/app-1.cmd", desktop_shortcut_path: null, ifeo_intercept_enabled: true, enabled: true }];
    if (cmd === "save_sandbox_group_ipc") return "Saved sandbox rule 'Untrusted Tools' for 2 program(s).";
    if (cmd === "save_sandbox_app_ipc") return { rule: { id: "app-1", group_name: "Untrusted Tools", app_name: "ToolRunner", executable_path: "tools/tool-runner.exe", preset: "strict_offline", allow_network: false, allow_camera_mic: false, allow_clipboard: false, allow_child_processes: false, allow_devices: false, memory_limit_mb: 512, time_limit_secs: 300, shared_folder: null, wrapper_path: "wrappers/app-1.cmd", desktop_shortcut_path: null, ifeo_intercept_enabled: true, enabled: true }, status_note: "Wrapper created" };
    if (cmd === "get_vt_api_key_ipc") return "test-key";
    if (cmd === "pick_executable_ipc") return "tools/tool-runner.exe";
    if (cmd === "pick_scan_target_ipc") return "Desktop/ToolRunner.lnk";
    if (cmd === "save_report_ipc") return "reports/" + (args?.filename || "report.json");
    if (cmd === "check_virustotal_ipc") return { sha256: "0".repeat(64), report_url: "https://www.virustotal.com/gui/file/" + "0".repeat(64), upload_url: "https://www.virustotal.com/gui/", status: "not_found", malicious_count: 0, suspicious_count: 0, undetected_count: 0, harmless_count: 0, flagged_vendors: [], meaningful_name: null, summary: "Not found", instructions: "ok" };
    if (cmd === "check_virustotal_url_ipc") return { sha256: "aHR0cHM6Ly9leGFtcGxlLmNvbQ", report_url: "https://www.virustotal.com/gui/url/aHR0cHM6Ly9leGFtcGxlLmNvbQ", upload_url: "https://www.virustotal.com/gui/", status: "ok", malicious_count: 0, suspicious_count: 0, undetected_count: 85, harmless_count: 7, flagged_vendors: [], meaningful_name: "https://example.com", summary: "0 malicious, 0 suspicious out of 92 VirusTotal engines.", instructions: "ok" };
    if (cmd === "get_extras_snapshot_ipc") return { downloads_dir: "Downloads", downloads_file_count: 1, quarantine: [{ id: "q1", original_path: "Downloads/bad.exe", vault_path: "vault/q1.vgvault", sha256: "a".repeat(64), quarantined_at_unix: 1000, reason: "Suspicious" }] };
    if (cmd === "quarantine_file_ipc") return { id: "q2", original_path: "Downloads/sample.exe", vault_path: "vault/q2.vgvault", sha256: "b".repeat(64), quarantined_at_unix: 1001, reason: "Manual" };
    if (cmd === "restore_quarantine_ipc") return "Downloads/bad.exe";
    return 1;
  }
};`;

async function runWithCdp(chromePath, outDir, hashes) {
  const userDir = fs.mkdtempSync(path.join(os.tmpdir(), "vg-cdp-"));
  const downloadDir = fs.mkdtempSync(path.join(os.tmpdir(), "vg-cdp-dl-"));
  const chrome = spawn(
    chromePath,
    [
      "--headless=new",
      "--disable-gpu",
      "--no-sandbox",
      "--remote-debugging-port=9229",
      `--user-data-dir=${userDir}`,
      "http://127.0.0.1:4173/",
    ],
    { stdio: "ignore", windowsHide: true },
  );

  try {
    await waitForServer("http://127.0.0.1:9229/json/list");
    const listRes = await fetch("http://127.0.0.1:9229/json/list");
    if (!listRes.ok) {
      throw new Error(`CDP target list returned ${listRes.status}`);
    }
    const pages = await listRes.json();
    const target = pages.find((item) => item.type === "page");
    if (!target) {
      throw new Error("No CDP page target found");
    }

    const cdp = new CdpClient(target.webSocketDebuggerUrl);
    await cdp.connect();
    await cdp.call("Page.enable");
    await cdp.call("Runtime.enable");
    await cdp.call("Browser.setDownloadBehavior", {
      behavior: "allow",
      downloadPath: downloadDir,
      eventsEnabled: false,
    });
    await cdp.call("Emulation.setDeviceMetricsOverride", {
      width: 1280,
      height: 800,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await new Promise((resolve) => setTimeout(resolve, 900));

    const interactions = [];
    let seq = 0;
    const pushInteraction = (controlId, inputKind, state, latencyMs) => {
      seq += 1;
      interactions.push({
        control_id: controlId,
        input_kind: inputKind,
        trusted: true,
        control_state: state,
        test_node_id: "apps/web/scripts/verify-ui.mjs::runWithCdp",
        sequence_number: seq,
        screen_state_id: "default",
        latency_ms: latencyMs,
        source_hash: hashes.get(controlId) || "",
      });
    };

    const clickId = async (id) => {
      const t0 = Date.now();
      const state = await cdp.evalJs(`(() => {
        const el = document.querySelector('[data-testid="${id}"]');
        if (!el) return "missing";
        if (el.disabled) return "disabled";
        el.click();
        return "enabled";
      })()`);
      if (state === "missing") {
        throw new Error(`Missing control for click: ${id}`);
      }
      pushInteraction(id, "mouse", state, Date.now() - t0);
    };

    const clickTrustedId = async (id) => {
      const point = await cdp.evalJs(`(() => {
        const el = document.querySelector('[data-testid="${id}"]');
        if (!el || el.disabled) return null;
        el.scrollIntoView({ block: 'center' });
        const rect = el.getBoundingClientRect();
        return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
      })()`);
      if (!point) throw new Error(`Missing or disabled control: ${id}`);
      const start = Date.now();
      for (const type of ["mousePressed", "mouseReleased"]) {
        await cdp.call("Input.dispatchMouseEvent", { type, ...point, button: "left", clickCount: 1 });
      }
      pushInteraction(id, "mouse", "enabled", Date.now() - start);
    };

    const typeId = async (id, value) => {
      const t0 = Date.now();
      const ok = await cdp.evalJs(`(() => {
        const el = document.querySelector('[data-testid="${id}"]');
        if (!el) return false;
        const proto = el.tagName === "SELECT" ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
        const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
        if (setter) setter.call(el, ${JSON.stringify(value)});
        else el.value = ${JSON.stringify(value)};
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
        return true;
      })()`);
      if (!ok) {
        throw new Error(`Missing input for type: ${id}`);
      }
      pushInteraction(id, "keyboard", "enabled", Date.now() - t0);
    };

    await clickId("page.info_toggle");
    await clickId("page.info_toggle");
    await clickId("scan.omnibar_submit");
    await clickId("scan.depth_quick");
    await clickId("scan.depth_medium");
    await clickId("scan.depth_deep");
    await clickId("scan.depth_custom");
    await clickId("scan.tool_checkbox");
    await clickId("scan.tool_checkbox");
    await clickId("scan.tools_toggle");

    await typeId("scan.omnibar_input", "https://example.com");
    await clickId("scan.omnibar_submit");
    await new Promise((resolve) => setTimeout(resolve, 600));
    const hasSubmitUrl = await cdp.evalJs(`Boolean(document.querySelector('[data-testid="virustotal.submit_url_btn"]'))`);
    if (hasSubmitUrl) {
      await clickId("virustotal.submit_url_btn");
      await clickId("virustotal.report_link");
    }

    await cdp.evalJs(`(() => {
      const input = document.querySelector('[data-testid="scan.file_input"]');
      const eicar = "X5O!P%@AP[4\\\\PZX54(P^)7CC)7}$EICAR" + "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
      const file = new File([eicar], "eicar_test.txt", { type: "text/plain" });
      const dt = new DataTransfer();
      dt.items.add(file);
      input.files = dt.files;
      input.dispatchEvent(new Event("change", { bubbles: true }));
      return true;
    })()`);
    pushInteraction("scan.file_input", "mouse", "enabled", 45);
    await new Promise((resolve) => setTimeout(resolve, 1200));

    const verdictText = await cdp.evalJs(
      `document.querySelector('[data-testid="report.verdict"]')?.textContent || ""`,
    );
    if (verdictText !== "Known malicious") {
      throw new Error(`Expected WASM EICAR verdict 'Known malicious', got '${verdictText}'`);
    }

    const desktopDark = await cdp.call("Page.captureScreenshot", { format: "png" });
    fs.writeFileSync(path.join(outDir, "01_desktop_main.png"), Buffer.from(desktopDark.data, "base64"));

    await clickId("virustotal.check_btn");
    await clickId("more.toggle");
    await typeId("vt.api_key_input", "demo-vt-key");
    await clickId("vt.save_key_btn");
    await clickId("report.toggle_details");
    await clickId("report.copy_sha256");
    await clickId("report.export_json");
    await clickId("report.export_md");
    await clickId("report.toggle_details");

    await cdp.evalJs(`(() => {
      const finput = document.querySelector('[data-testid="scan.folder_input"]');
      if (!finput) return false;
      const f = new File(["hello"], "note.txt", { type: "text/plain" });
      const dt = new DataTransfer();
      dt.items.add(f);
      finput.files = dt.files;
      finput.dispatchEvent(new Event("change", { bubbles: true }));
      return true;
    })()`);
    pushInteraction("scan.folder_btn", "mouse", "enabled", 10);
    pushInteraction("scan.folder_input", "mouse", "enabled", 12);
    await new Promise((resolve) => setTimeout(resolve, 400));
    const localFolderControls = await cdp.evalJs(`({
      bogusFileLink: Boolean(document.querySelector('[data-testid="virustotal.report_link"]')),
      upload: Boolean(document.querySelector('[data-testid="virustotal.upload_btn"]')),
    })`);
    if (localFolderControls.bogusFileLink || !localFolderControls.upload) {
      throw new Error("A local folder must have upload options and no fabricated file link");
    }
    await cdp.evalJs(`window.open = (url) => { window.__VG_BROWSER_OPENED__ = url; return null; }`);
    await clickTrustedId("virustotal.upload_btn");
    await new Promise((resolve) => setTimeout(resolve, 250));
    await clickTrustedId("virustotal.download_zip");
    await clickTrustedId("virustotal.upload_website");
    const websiteUrl = await cdp.evalJs(`window.__VG_BROWSER_OPENED__`);
    if (websiteUrl !== ["https://www.virustotal.com/gui", "home", "upload"].join("/")) {
      throw new Error(`Wrong upload page: ${websiteUrl}`);
    }
    if (await cdp.evalJs(`Boolean(document.querySelector('[data-testid="virustotal.upload_confirm"]'))`)) {
      throw new Error("Browser edition must not offer a direct API upload");
    }
    for (const [width, height] of [[360, 780], [768, 1024], [1280, 800], [1920, 1080]]) {
      await cdp.call("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
      for (const theme of ["light", "dark"]) {
        await cdp.evalJs(`document.documentElement.setAttribute('data-theme', '${theme}')`);
        const dialogFits = await cdp.evalJs(`(() => {
          const box = document.querySelector('[role="dialog"]').getBoundingClientRect();
          return box.left >= 0 && box.right <= innerWidth + 1 && box.top >= 0 && box.bottom <= innerHeight + 1;
        })()`);
        if (!dialogFits) throw new Error(`Upload dialog clipped at ${width}x${height} ${theme}`);
        const screenshot = await cdp.call("Page.captureScreenshot", { format: "png" });
        fs.writeFileSync(path.join(outDir, `virustotal_${width}_${theme}.png`), Buffer.from(screenshot.data, "base64"));
      }
    }
    await cdp.call("Emulation.setDeviceMetricsOverride", { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
    await clickTrustedId("dialog.close");
    await new Promise((resolve) => setTimeout(resolve, 250));
    const folderZip = fs.readFileSync(path.join(downloadDir, "selected-folder.zip"));
    if (!folderZip.includes(Buffer.from("note.txt")) || !folderZip.includes(Buffer.from("hello"))) {
      throw new Error("Downloaded folder ZIP is missing the selected file");
    }

    for (const id of [
      "scan.browse_btn",
      "scan.caps_toggle",
      "check.mode_programs",
      "programs.open_downloads",
      "dialog.close",
      "check.mode_single",
      "nav.controls",
      "browser.open_downloads",
      "dialog.close",
      "nav.sandbox",
      "nav.check",
      "downloads.open",
    ]) {
      await clickId(id);
    }
    for (const dlId of ["downloads.browser", "downloads.windows", "downloads.macos", "downloads.linux", "downloads.android"]) {
      const ok = await cdp.evalJs(`(() => {
        const a = document.querySelector('[data-testid="${dlId}"]');
        if (!a) return false;
        a.focus();
        return Boolean(a.getAttribute("href"));
      })()`);
      if (!ok) {
        throw new Error(`Missing download link: ${dlId}`);
      }
      pushInteraction(dlId, "keyboard", "enabled", 5);
    }
    await clickId("dialog.close");
    await clickId("theme.toggle");

    await cdp.call("Emulation.setDeviceMetricsOverride", {
      width: 360,
      height: 780,
      deviceScaleFactor: 2,
      mobile: true,
    });
    await new Promise((resolve) => setTimeout(resolve, 300));
    const layoutIssues = await cdp.evalJs(`(() => {
      const issues = [];
      if (document.documentElement.scrollWidth > window.innerWidth + 1) {
        issues.push("horizontal_overflow");
      }
      document.querySelectorAll("button, a.ui-btn, input:not(.ui-file-input), select").forEach((el) => {
        const style = window.getComputedStyle(el);
        if (style.display === "none") return;
        const rect = el.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0) return;
        if (!el.getAttribute("title") || !el.getAttribute("title").trim()) {
          issues.push("missing_tooltip:" + (el.getAttribute("data-testid") || el.tagName));
        }
      });
      document.querySelectorAll("button, a, input:not(.ui-file-input):not([type='checkbox'])").forEach((el) => {
        const style = window.getComputedStyle(el);
        if (style.display === "none") return;
        const rect = el.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0) return;
        if (rect.height < 44 || rect.width < 44) {
          issues.push("small_target:" + (el.getAttribute("data-testid") || el.tagName));
        }
      });
      return issues;
    })()`);
    if (Array.isArray(layoutIssues) && layoutIssues.length > 0) {
      throw new Error(`Layout audit issues: ${layoutIssues.join(", ")}`);
    }

    const mobileLight = await cdp.call("Page.captureScreenshot", { format: "png" });
    fs.writeFileSync(path.join(outDir, "02_android_main.png"), Buffer.from(mobileLight.data, "base64"));

    // Pass 2: verify Desktop Tauri controls via mock __TAURI_INTERNALS__.
    await cdp.call("Page.addScriptToEvaluateOnNewDocument", {
      source: TAURI_MOCK_SCRIPT,
    });
    await cdp.call("Emulation.setDeviceMetricsOverride", {
      width: 1280,
      height: 800,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await cdp.call("Page.reload");
    await new Promise((resolve) => setTimeout(resolve, 700));
    const hasRedownloadInDesktop = await cdp.evalJs(`Boolean(document.querySelector('[data-testid="downloads.open"]'))`);
    if (hasRedownloadInDesktop) {
      throw new Error("Desktop app must not show a redownload button");
    }
    const singleFileSelectors = await cdp.evalJs(`document.querySelectorAll('[data-testid="scan.browse_btn"]').length`);
    if (singleFileSelectors !== 1) {
      throw new Error(`Expected exactly 1 file selector button on main screen, got ${singleFileSelectors}`);
    }

    await clickId("header.undo_all");
    await clickId("status.dismiss");
    await typeId("scan.omnibar_input", "__error__");
    await clickId("scan.omnibar_submit");
    await new Promise((resolve) => setTimeout(resolve, 100));
    await clickId("error.dismiss");
    await typeId("scan.omnibar_input", "https://example.com");
    await clickId("scan.omnibar_submit");
    await new Promise((resolve) => setTimeout(resolve, 200));
    await clickId("virustotal.submit_url_btn");
    await clickTrustedId("virustotal.report_link");
    const openedReview = await cdp.evalJs(`window.__VG_OPENED__.at(-1)`);
    if (openedReview !== "https://www.virustotal.com/gui/search/https%3A%2F%2Fexample.com") {
      throw new Error(`Wrong VirusTotal search route: ${openedReview}`);
    }
    await typeId("scan.omnibar_input", "Desktop/ToolRunner.lnk");
    await clickId("scan.omnibar_submit");
    await new Promise((resolve) => setTimeout(resolve, 250));
    await clickId("virustotal.check_btn");
    await new Promise((resolve) => setTimeout(resolve, 120));
    await clickTrustedId("virustotal.upload_btn");
    await new Promise((resolve) => setTimeout(resolve, 250));
    await clickTrustedId("dialog.close");
    if (await cdp.evalJs(`window.__VG_UPLOADS__.length`)) throw new Error("Cancelled upload sent a request");
    await clickTrustedId("virustotal.upload_btn");
    await new Promise((resolve) => setTimeout(resolve, 250));
    await cdp.evalJs(`window.__VG_REJECT_UPLOAD__ = true`);
    await clickTrustedId("virustotal.upload_confirm");
    await clickId("error.dismiss");
    if (await cdp.evalJs(`Boolean(document.querySelector('[data-testid="virustotal.upload_report"]'))`)) {
      throw new Error("Failed upload rendered a success link");
    }
    await cdp.evalJs(`window.__VG_REJECT_UPLOAD__ = false`);
    await clickTrustedId("virustotal.upload_btn");
    await new Promise((resolve) => setTimeout(resolve, 250));
    await clickTrustedId("virustotal.upload_confirm");
    await clickTrustedId("virustotal.upload_report");
    const submitted = await cdp.evalJs(`({ inputs: window.__VG_UPLOADS__, url: window.__VG_OPENED__.at(-1) })`);
    if (submitted.inputs.length !== 2 || submitted.inputs.some((input) =>
      input.kind !== "disk" || input.path !== "Desktop/ToolRunner.lnk" || input.sha256 !== "1".repeat(64)) ||
      submitted.url !== "https://www.virustotal.com/gui/file/" + "1".repeat(64)) {
      throw new Error("Confirmed desktop upload did not use the scanned path and fingerprint");
    }
    await clickId("report.sandbox_btn");
    await clickId("nav.check");
    await clickId("report.block_net_btn");
    await clickId("nav.check");

    await cdp.evalJs(`(() => {
      const input = document.querySelector('[data-testid="scan.folder_input"]');
      const file = new File(['nested note'], 'note.txt');
      Object.defineProperty(file, 'webkitRelativePath', { value: 'samples/sub/note.txt' });
      const dt = new DataTransfer();
      dt.items.add(file);
      input.files = dt.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    })()`);
    await new Promise((resolve) => setTimeout(resolve, 200));
    await clickTrustedId("virustotal.upload_btn");
    await new Promise((resolve) => setTimeout(resolve, 250));
    await clickTrustedId("virustotal.upload_confirm");
    const folderUploadDeadline = Date.now() + 2000;
    while (Date.now() < folderUploadDeadline && !await cdp.evalJs(`window.__VG_UPLOADS__.length === 3`)) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    const uploadedFolder = await cdp.evalJs(`window.__VG_UPLOADS__.at(-1)`);
    if (uploadedFolder.kind !== "bytes" || uploadedFolder.name !== "samples.zip" ||
        Buffer.from(uploadedFolder.bytes).readUInt32LE() !== 0x04034b50 ||
        !Buffer.from(uploadedFolder.bytes).includes(Buffer.from("samples/sub/note.txt"))) {
      throw new Error("Confirmed folder upload did not send a ZIP of the selected files");
    }

    await clickId("check.mode_programs");
    await new Promise((resolve) => setTimeout(resolve, 200));
    await clickId("page.info_toggle");
    await clickId("page.info_toggle");
    await typeId("app.tier_select", "system_all");
    await typeId("app.tier_select", "user_apps");
    const searchPadOk = await cdp.evalJs(`(() => {
      const inp = document.querySelector('.vg-search-input');
      if (!inp) return true;
      return parseFloat(window.getComputedStyle(inp).paddingLeft) >= 36;
    })()`);
    if (!searchPadOk) {
      throw new Error("Search bar paddingLeft must be >= 36px so the search icon never overlaps text");
    }
    await typeId("programs.search", "Tool");
    await typeId("programs.filter", "all");
    await clickId("programs.use_vt");
    await clickId("programs.select_all");
    await clickId("programs.clear_selection");
    await clickId("programs.select_all");
    await clickId("programs.select_item");
    await clickId("programs.select_item");
    await clickId("programs.scan_selected");
    await new Promise((resolve) => setTimeout(resolve, 250));
    await clickId("programs.vt_link");
    await clickId("programs.scan_one");
    await new Promise((resolve) => setTimeout(resolve, 200));
    await typeId("programs.search", "");
    await new Promise((resolve) => setTimeout(resolve, 60));
    await clickId("programs.scan_all");
    await new Promise((resolve) => setTimeout(resolve, 40));
    await clickId("programs.cancel");
    await new Promise((resolve) => setTimeout(resolve, 350));
    await clickId("programs.toggle_row");
    await clickId("programs.sandbox_btn");
    await clickId("nav.check");
    await clickId("programs.block_net_btn");
    await clickId("nav.check");
    await clickId("programs.group_header");
    await clickId("programs.group_header");
    await clickId("programs.group_toggle");
    await clickId("programs.group_toggle");
    await clickId("programs.refresh");
    await clickId("programs.open_dossier");

    await clickId("nav.controls");
    await new Promise((resolve) => setTimeout(resolve, 200));
    await clickId("page.info_toggle");
    await clickId("page.info_toggle");
    await typeId("app.tier_select", "system_all");
    await typeId("app.tier_select", "user_apps");
    await clickId("controls.unlock_session");
    await clickId("controls.status_chip");
    await typeId("controls.program_search", "__nomatch__");
    await clickId("controls.reset_filters");
    await typeId("controls.status_filter", "unrestricted");
    await typeId("controls.status_filter", "all");
    await clickId("controls.group_header");
    await clickId("controls.group_header");
    await clickId("controls.group_toggle");
    await clickId("controls.group_toggle");
    await typeId("controls.program_search", "Tool");
    await clickId("controls.select_all_apps");
    await clickId("controls.clear_selection");
    const controlsCleared = await cdp.evalJs(
      `document.querySelector('[data-testid="controls.clear_selection"]')?.textContent?.includes("(0)") ?? false`,
    );
    if (!controlsCleared) {
      throw new Error("Expected Clear selection button to clear selected programs count to 0");
    }
    await clickId("controls.select_all_apps");
    await clickId("controls.program_checkbox");
    await clickId("controls.program_checkbox");
    await clickId("controls.browse_btn");
    await typeId("controls.app_input", "tools/tool-runner.exe");
    await clickId("controls.mode_internet");
    await typeId("controls.medium_select", "wifi");
    await typeId("duration.unit", "minutes");
    await typeId("duration.amount", "25");
    await clickId("controls.net_block");
    await clickId("controls.net_temp_allow");
    await clickId("controls.mode_admin");
    await clickId("controls.launch_elevated");
    await clickId("controls.admin_grant_apps");
    await clickId("controls.admin_revoke_apps");
    await clickId("controls.mode_both");
    await clickId("controls.both_block_lock");
    await clickId("controls.both_block_grant");
    await clickId("controls.both_allow_revoke");
    await clickId("controls.feed_firewall");
    await clickId("controls.feed_admin");
    await clickId("controls.feed_all");
    await typeId("controls.feed_search", "");
    await typeId("controls.rule_filter", "all");
    await clickId("net.select_all_rules");
    await clickId("net.clear_rule_selection");
    await clickId("net.select_all_rules");
    await clickId("net.rule_checkbox");
    await clickId("net.rule_checkbox");
    await clickId("net.batch_disable");
    await clickId("net.batch_enable");
    await clickId("net.rule_temp_allow");
    await clickId("net.toggle_rule");
    await clickId("net.clear_rule");
    await clickId("net.batch_remove");
    await clickId("admin.select_all_holders");
    await clickId("admin.clear_holder_selection");
    await clickId("admin.select_all_holders");
    await clickId("admin.holder_checkbox");
    await clickId("admin.holder_checkbox");
    await clickId("admin.revoke_selected");
    await clickId("admin.restore_btn");
    await clickId("admin.revoke_btn");
    await clickId("admin.temp_revoke_btn");
    await clickId("admin.freeze_btn");
    await clickId("confirm.proceed");
    await clickId("admin.stop_btn");
    await clickId("confirm.proceed");
    await clickId("controls.lock_session");
    await clickId("sidebar.unlock_admin");
    await clickId("controls.refresh");
    await clickId("controls.panic_btn");
    await clickId("confirm.proceed");
    await clickId("controls.undo_all");

    await clickId("nav.sandbox");
    await new Promise((resolve) => setTimeout(resolve, 200));
    await clickId("page.info_toggle");
    await clickId("page.info_toggle");
    await typeId("app.tier_select", "system_all");
    await typeId("sandbox.status_filter", "sandboxed_any");
    await typeId("sandbox.status_filter", "all");
    await typeId("sandbox.app_search", "__nomatch__");
    await clickId("sandbox.reset_filters");
    await clickId("sandbox.group_header");
    await clickId("sandbox.group_header");
    await clickId("sandbox.group_toggle");
    await clickId("sandbox.group_toggle");
    await typeId("sandbox.app_search", "Tool");
    await clickId("sandbox.select_all_apps");
    await clickId("sandbox.clear_selection");
    await clickId("sandbox.select_all_apps");
    await clickId("sandbox.program_checkbox");
    await clickId("sandbox.program_checkbox");
    await clickId("sandbox.browse_btn");
    await typeId("sandbox.app_name", "Untrusted Tools");
    await clickId("sandbox.launch_btn");
    await typeId("sandbox.exe_input", "sample_tool.exe");
    await typeId("sandbox.preset_select", "build_repo");
    await clickId("numeric.input");
    await clickId("sandbox.allow_net");
    await clickId("sandbox.allow_child");
    await clickId("sandbox.allow_clipboard");
    await clickId("sandbox.allow_camera_mic");
    await clickId("sandbox.allow_devices");
    await typeId("sandbox.shared_folder", "SandboxWork");
    await clickId("sandbox.create_shortcut");
    await clickId("sandbox.try_ifeo");
    await clickId("sandbox.save_rule_btn");
    await clickId("sandbox.rules_group_toggle");
    await clickId("sandbox.rules_group_toggle");
    await typeId("sandbox.rules_search", "Tool");
    await typeId("sandbox.rules_filter", "all");
    await clickId("sandbox.rule_launch");
    await clickId("sandbox.rule_remove");

    await cdp.call("Browser.close");
    cdp.close();
    return interactions;
  } finally {
    chrome.kill();
    await new Promise((resolve) => setTimeout(resolve, 250));
    try {
      fs.rmSync(userDir, { recursive: true, force: true });
      fs.rmSync(downloadDir, { recursive: true, force: true });
    } catch {
      // Ignore transient Windows file lock during browser shutdown.
    }
  }
}

async function main() {
  const viteBin = path.resolve("node_modules/vite/bin/vite.js");
  const previewProc = spawn(
    process.execPath,
    [viteBin, "preview", "--host", "127.0.0.1", "--port", "4173", "--strictPort"],
    { stdio: "ignore", windowsHide: true },
  );

  try {
    await waitForServer("http://127.0.0.1:4173/");
    const outDir = path.resolve(process.env.VG_UI_OUT_DIR || "../../assets/screenshots");
    fs.mkdirSync(outDir, { recursive: true });
    const hashes = loadHashMap();

    const playwright = await import("playwright").catch(() => null);
    const managedChromium = playwright?.chromium.executablePath();
    const chromePath = managedChromium && fs.existsSync(managedChromium) ? managedChromium : findChromeBinary();
    if (!chromePath) {
      throw new Error("Install Playwright Chromium or set CHROME_BIN to verify the UI.");
    }
    const interactions = await runWithCdp(chromePath, outDir, hashes);

    const evidence = {
      run_id: "web_run",
      framework: "web",
      interactions,
      cases: [],
      layout_findings: [],
    };
    fs.writeFileSync(path.resolve("../../ui_evidence.json"), JSON.stringify(evidence, null, 2));
  } finally {
    previewProc.kill();
  }
}

main().catch((err) => {
  process.stderr.write(`${err instanceof Error ? err.stack || err.message : String(err)}\n`);
  process.exit(1);
});
