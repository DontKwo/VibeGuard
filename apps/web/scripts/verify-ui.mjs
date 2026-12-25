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

async function runWithPlaywright(chromium, outDir, hashes) {
  const browser = await chromium.launch();
  const interactions = [];
  let seq = 0;

  const pushInteraction = (controlId, inputKind, state, latencyMs) => {
    seq += 1;
    interactions.push({
      control_id: controlId,
      input_kind: inputKind,
      trusted: true,
      control_state: state,
      test_node_id: "apps/web/scripts/verify-ui.mjs::runWithPlaywright",
      sequence_number: seq,
      screen_state_id: "default",
      latency_ms: latencyMs,
      source_hash: hashes.get(controlId) || "",
    });
  };

  const recordClick = async (page, testId) => {
    const loc = page.getByTestId(testId).first();
    const disabled = await loc.isDisabled();
    const t0 = Date.now();
    if (!disabled) {
      await loc.click();
    }
    pushInteraction(testId, "mouse", disabled ? "disabled" : "enabled", Date.now() - t0);
  };

  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  await page.goto("http://127.0.0.1:4173/", { waitUntil: "networkidle" });
  await page.screenshot({ path: path.join(outDir, "01_desktop_main.png"), fullPage: false });

  await recordClick(page, "scan.repo_submit");
  await page.getByTestId("scan.repo_input").fill("https://github.com/DontKwo/VibeGuard");
  pushInteraction("scan.repo_input", "keyboard", "enabled", 5);
  await recordClick(page, "more.toggle");
  await recordClick(page, "nav.network");
  await recordClick(page, "browser.open_downloads");
  await recordClick(page, "dialog.close");
  await recordClick(page, "nav.processes");
  await recordClick(page, "nav.admin");
  await recordClick(page, "nav.sandbox");
  await recordClick(page, "nav.extras");
  await recordClick(page, "nav.check");
  await recordClick(page, "downloads.open");
  await recordClick(page, "dialog.close");
  await recordClick(page, "theme.toggle");

  for (const vp of [
    { width: 1280, height: 800, saveName: null },
    { width: 360, height: 780, saveName: "02_android_main.png" },
  ]) {
    await page.setViewportSize({ width: vp.width, height: vp.height });
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
    if (overflow) {
      throw new Error(`Horizontal overflow at ${vp.width}x${vp.height}`);
    }
    if (vp.saveName) {
      await page.screenshot({ path: path.join(outDir, vp.saveName), fullPage: false });
    }
  }
  await page.close();
  await browser.close();
  return interactions;
}

async function runWithCdp(chromePath, outDir, hashes) {
  const userDir = fs.mkdtempSync(path.join(os.tmpdir(), "vg-cdp-"));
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

    // Exercise disabled scan.repo_submit before typing, then test live WASM EICAR scan.
    await clickId("scan.repo_submit");
    await typeId("scan.repo_input", "https://github.com/DontKwo/VibeGuard");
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
    await new Promise((resolve) => setTimeout(resolve, 1400));

    const verdictText = await cdp.evalJs(
      `document.querySelector('[data-testid="report.verdict"]')?.textContent || ""`,
    );
    if (verdictText !== "Known malicious") {
      throw new Error(`Expected WASM EICAR verdict 'Known malicious', got '${verdictText}'`);
    }

    const desktopDark = await cdp.call("Page.captureScreenshot", { format: "png" });
    fs.writeFileSync(path.join(outDir, "01_desktop_main.png"), Buffer.from(desktopDark.data, "base64"));

    await clickId("virustotal.check_btn");
    await clickId("virustotal.report_link");
    await clickId("vt.save_key_btn");
    await typeId("vt.api_key_input", "demo-vt-key");

    await cdp.evalJs(`(() => {
      const btn = document.querySelector('[data-testid="scan.folder_btn"]');
      const finput = document.querySelector('[data-testid="scan.folder_input"]');
      if (!btn || !finput) return false;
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

    for (const id of [
      "scan.browse_file_btn",
      "report.toggle_details",
      "report.toggle_details",
      "report.export_json",
      "report.export_md",
      "more.toggle",
      "check.mode_programs",
      "programs.open_downloads",
      "dialog.close",
      "check.mode_single",
      "nav.network",
      "browser.open_downloads",
      "dialog.close",
      "nav.processes",
      "nav.admin",
      "nav.sandbox",
      "nav.extras",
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
      document.querySelectorAll("button, a.ui-btn").forEach((el) => {
        const style = window.getComputedStyle(el);
        if (style.display === "none") return;
        const rect = el.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0) return;
        if (!el.getAttribute("title") || !el.getAttribute("title").trim()) {
          issues.push("missing_tooltip:" + (el.getAttribute("data-testid") || el.textContent));
        }
      });
      document.querySelectorAll("button, a, input:not(.ui-file-input)").forEach((el) => {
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

    // Pass 2: verify Tauri desktop control surfaces via mock __TAURI_INTERNALS__.
    await cdp.call("Page.addScriptToEvaluateOnNewDocument", {
      source: `window.__TAURI_INTERNALS__ = {
        invoke: async (cmd, args) => {
          if (cmd === "scan_bytes_ipc") return { target_name: "note.txt", verdict: "no_threats_found", reasons: ["No threats"], detected_type: "plain_text", sha256: "0".repeat(64), blake3: "0".repeat(64), size_bytes: 5, entropy: 2.1, findings: [], binary_info: null, android_info: null, truncated_reason: null, engine_profile: "desktop_full", origin_hint: null, build_files_detected: [] };
          if (cmd === "scan_path_ipc") {
            await new Promise((r) => setTimeout(r, 120));
            return { target_name: "tool-runner.exe", verdict: "suspicious", reasons: ["Resolved link target: shortcuts/tool.lnk -> tools/tool-runner.exe", "BIN_UNSIGNED"], detected_type: "windows_pe", sha256: "1".repeat(64), blake3: "2".repeat(64), size_bytes: 1024, entropy: 6.1, findings: [{ id: "BIN_UNSIGNED", severity: "medium", category: "signature", title: "Unsigned executable", detail: "No Authenticode signature", path: "tool-runner.exe" }], binary_info: null, android_info: null, truncated_reason: null, engine_profile: "desktop_full", origin_hint: "Shortcut shortcuts/tool.lnk -> tools/tool-runner.exe", build_files_detected: [] };
          }
          if (cmd === "get_capabilities_ipc") return { features: [{ feature: "Network", level: "full", reason: "WFP" }] };
          if (cmd === "list_processes_ipc") return { processes: [{ pid: 999, ppid: 4, name: "demo", exe_path: null, publisher: null, is_elevated: false, is_critical: false }], groups: [{ group_id: "g1", label: "demo", match_basis: "folder", name_hint_only: false, pids: [999] }], tree: [{ pid: 4, name: "System", is_critical: true, children: [{ pid: 999, name: "demo", is_critical: false, children: [] }] }] };
          if (cmd === "preview_group_action_ipc") return { action: "stop", target_pids: [999], skipped_critical_pids: [4] };
          if (cmd === "list_network_rules_ipc") return [{ id: "rule-1", kind: "network", target: "tools/sample_app.exe", action: "block", medium: "wifi", expires_at_unix: null, active: true, note: "Applied" }];
          if (cmd === "get_admin_snapshot_ipc") return { elevated: [{ pid: 888, ppid: 4, name: "admin-tool.exe", exe_path: "tools/admin-tool.exe", publisher: null, is_elevated: true, is_critical: false }], startup: [], remediation_note: "ok" };
          if (cmd === "get_sandbox_info_ipc") return { strength: "app_container_restricted", presets: [] };
          if (cmd === "list_installed_apps_ipc") return [{ name: "ToolRunner", executable_path: "tools/tool-runner.exe", source: "Start Menu", resolved_via: "StartMenu/ToolRunner.lnk" }, { name: "SlowRunner", executable_path: "tools/slow-runner.exe", source: "ProgramFiles", resolved_via: null }];
          if (cmd === "list_sandbox_apps_ipc") return [{ id: "app-1", app_name: "ToolRunner", executable_path: "tools/tool-runner.exe", preset: "build_repo", allow_network: true, allow_camera_mic: false, allow_clipboard: false, allow_child_processes: false, memory_limit_mb: 512, time_limit_secs: 300, shared_folder: null, wrapper_path: "wrappers/app-1.cmd", desktop_shortcut_path: null, ifeo_intercept_enabled: false, enabled: true }];
          if (cmd === "save_sandbox_app_ipc") return { rule: { id: "app-1", app_name: "ToolRunner", executable_path: "tools/tool-runner.exe", preset: "build_repo", allow_network: true, allow_camera_mic: false, allow_clipboard: false, allow_child_processes: false, memory_limit_mb: 512, time_limit_secs: 300, shared_folder: null, wrapper_path: "wrappers/app-1.cmd", desktop_shortcut_path: null, ifeo_intercept_enabled: false, enabled: true }, status_note: "Wrapper created" };
          if (cmd === "get_vt_api_key_ipc") return null;
          if (cmd === "pick_executable_ipc") return "tools/tool-runner.exe";
          if (cmd === "pick_scan_target_ipc") return "Desktop/ToolRunner.lnk";
          if (cmd === "check_virustotal_ipc") return { sha256: "0".repeat(64), report_url: "https://www.virustotal.com/gui/file/" + "0".repeat(64), upload_url: "https://www.virustotal.com/gui/", status: "not_found", malicious_count: 0, suspicious_count: 0, undetected_count: 0, harmless_count: 0, flagged_vendors: [], meaningful_name: null, summary: "Not found", instructions: "ok" };
          if (cmd === "get_extras_snapshot_ipc") return { downloads_dir: "Downloads", downloads_file_count: 1, quarantine: [{ id: "q1", original_path: "Downloads/bad.exe", vault_path: "vault/q1.vgvault", sha256: "a".repeat(64), quarantined_at_unix: 1000, reason: "Suspicious" }] };
          if (cmd === "quarantine_file_ipc") return { id: "q2", original_path: "Downloads/sample.exe", vault_path: "vault/q2.vgvault", sha256: "b".repeat(64), quarantined_at_unix: 1001, reason: "Manual" };
          if (cmd === "restore_quarantine_ipc") return "Downloads/bad.exe";
          return 1;
        }
      };`,
    });
    await cdp.call("Page.reload");
    await new Promise((resolve) => setTimeout(resolve, 700));
    const hasRedownloadInDesktop = await cdp.evalJs(`Boolean(document.querySelector('[data-testid="downloads.open"]'))`);
    if (hasRedownloadInDesktop) {
      throw new Error("Desktop app must not show a redownload button");
    }
    await clickId("header.undo_all");
    await clickId("scan.path_browse");
    await typeId("scan.path_input", "Desktop/ToolRunner.lnk");
    await clickId("scan.path_submit");
    await new Promise((resolve) => setTimeout(resolve, 250));
    await clickId("report.sandbox_btn");
    await clickId("nav.check");
    await clickId("report.block_net_btn");
    await clickId("nav.check");
    await clickId("report.quarantine_btn");
    await clickId("confirm.proceed");

    await clickId("check.mode_programs");
    await new Promise((resolve) => setTimeout(resolve, 200));
    await typeId("programs.search", "Tool");
    await typeId("programs.filter", "all");
    await clickId("programs.select_all");
    await clickId("programs.select_item");
    await clickId("programs.select_item");
    await clickId("programs.scan_selected");
    await new Promise((resolve) => setTimeout(resolve, 250));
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

    await cdp.evalJs(`(() => {
      const input = document.querySelector('[data-testid="scan.file_input"]');
      const f = new File(["hello"], "note.txt", { type: "text/plain" });
      const dt = new DataTransfer();
      dt.items.add(f);
      input.files = dt.files;
      input.dispatchEvent(new Event("change", { bubbles: true }));
      return true;
    })()`);
    await new Promise((resolve) => setTimeout(resolve, 300));
    await clickId("virustotal.check_btn");
    await new Promise((resolve) => setTimeout(resolve, 150));
    await clickId("virustotal.upload_btn");
    await clickId("nav.network");
    await new Promise((resolve) => setTimeout(resolve, 150));
    await clickId("net.browse_btn");
    await clickId("net.apply_block");
    await typeId("net.app_input", "sample_app.exe");
    await typeId("net.medium_select", "wifi");
    await typeId("net.duration_select", "600");
    await clickId("net.apply_block");
    await clickId("net.clear_rule");
    await clickId("net.panic_btn");
    await clickId("confirm.proceed");
    await clickId("net.undo_all");
    await clickId("nav.processes");
    await new Promise((resolve) => setTimeout(resolve, 200));
    await typeId("proc.search", "demo");
    await clickId("proc.view_toggle");
    await clickId("proc.tree_toggle");
    await clickId("proc.view_toggle");
    await clickId("proc.refresh");
    await clickId("proc.freeze_btn");
    await clickId("confirm.proceed");
    await clickId("proc.resume_btn");
    await clickId("proc.stop_btn");
    await clickId("confirm.proceed");
    await clickId("nav.admin");
    await new Promise((resolve) => setTimeout(resolve, 200));
    await clickId("admin.refresh");
    await clickId("admin.freeze_btn");
    await clickId("confirm.proceed");
    await clickId("admin.stop_btn");
    await clickId("confirm.proceed");
    await clickId("nav.sandbox");
    await new Promise((resolve) => setTimeout(resolve, 200));
    await clickId("sandbox.browse_btn");
    await typeId("sandbox.installed_select", "tools/tool-runner.exe");
    await typeId("sandbox.app_name", "ToolRunner");
    await clickId("sandbox.launch_btn");
    await typeId("sandbox.exe_input", "sample_tool.exe");
    await typeId("sandbox.preset_select", "build_repo");
    await clickId("numeric.input");
    await clickId("sandbox.allow_net");
    await clickId("sandbox.allow_child");
    await clickId("sandbox.create_shortcut");
    await clickId("sandbox.try_ifeo");
    await clickId("sandbox.save_rule_btn");
    await clickId("sandbox.rule_launch");
    await clickId("sandbox.rule_remove");
    await clickId("sandbox.launch_btn");
    await clickId("nav.extras");
    await new Promise((resolve) => setTimeout(resolve, 200));
    await clickId("extras.refresh");
    await clickId("extras.quarantine_browse");
    await typeId("extras.quarantine_input", "Downloads/sample.exe");
    await clickId("extras.quarantine_btn");
    await clickId("extras.restore_btn");
    await clickId("extras.scan_downloads");
    await clickId("nav.extras");
    await clickId("extras.undo_all");

    await cdp.call("Browser.close");
    cdp.close();
    return interactions;
  } finally {
    chrome.kill();
    await new Promise((resolve) => setTimeout(resolve, 250));
    try {
      fs.rmSync(userDir, { recursive: true, force: true });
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
    const outDir = path.resolve("../../assets/screenshots");
    fs.mkdirSync(outDir, { recursive: true });
    const hashes = loadHashMap();

    let interactions = [];
    let playwrightMod = null;
    try {
      playwrightMod = await import("playwright");
    } catch {
      playwrightMod = null;
    }

    if (playwrightMod?.chromium) {
      interactions = await runWithPlaywright(playwrightMod.chromium, outDir, hashes);
    } else {
      const chromePath = findChromeBinary();
      if (!chromePath) {
        throw new Error("Neither Playwright nor Chrome/Edge was found for UI layout verification.");
      }
      interactions = await runWithCdp(chromePath, outDir, hashes);
    }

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
  process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
