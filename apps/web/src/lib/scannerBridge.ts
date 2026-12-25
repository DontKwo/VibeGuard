import type {
  AdminSnapshot,
  ExtrasSnapshot,
  InstalledAppCandidate,
  PlatformCapability,
  QuarantineRecord,
  SandboxAppRule,
  SandboxInfo,
  SaveSandboxAppInput,
  SavedSandboxAppResult,
  ScanReport,
  SystemFirewallRule,
  VirtualFileInput,
  VirusTotalReview,
} from "../types";
import { browserCheckVirusTotalHash, browserCheckVirusTotalUrl } from "./virustotal";

const VT_STORAGE_KEY = "vibeguard_vt_api_key";

export interface RuntimeBridge {
  mode: "browser" | "desktop";
  scanBytes(name: string, bytes: Uint8Array): Promise<ScanReport>;
  scanLargeBrowserFile(file: File): Promise<ScanReport>;
  scanPath(path: string): Promise<ScanReport>;
  scanUrl(url: string): Promise<ScanReport>;
  scanTree(rootName: string, entries: VirtualFileInput[]): Promise<ScanReport>;
  openExternalUrl(url: string): Promise<void>;
  getCapabilities(): Promise<PlatformCapability[]>;
  applyNetworkBlock(ruleId: string, appPath: string, medium: string, durationSecs?: number | null): Promise<string>;
  applyTempAllow(ruleId: string, appPath: string, durationSecs?: number | null): Promise<string>;
  clearNetworkBlock(ruleId: string): Promise<string>;
  listNetworkRules(): Promise<SystemFirewallRule[]>;
  toggleOsFirewallRule(ruleName: string, enable: boolean): Promise<string>;
  removeOsFirewallRule(ruleName: string, policyId?: string | null): Promise<string>;
  setPanicLockdown(enable: boolean): Promise<string>;
  mutateGroup(action: "freeze" | "resume" | "stop", pids: number[]): Promise<number>;
  getAdminSnapshot(): Promise<AdminSnapshot>;
  revokeAdminHolder(
    kind: string,
    scope: string,
    target: string,
    pid?: number | null,
    durationSecs?: number | null,
  ): Promise<string>;
  restoreAdminHolder(overrideId: string, kind: string, scope: string, target: string): Promise<string>;
  grantAdminTemp(exePath: string, durationSecs?: number | null, launchNow?: boolean): Promise<string>;
  requestAppElevation(): Promise<void>;
  getSandboxInfo(): Promise<SandboxInfo>;
  launchSandboxed(executable: string, preset: string, allowNetwork: boolean): Promise<number>;
  getExtrasSnapshot(): Promise<ExtrasSnapshot>;
  quarantineFile(path: string, reason: string): Promise<QuarantineRecord>;
  restoreQuarantine(id: string): Promise<string>;
  undoAll(): Promise<number>;
  checkVirusTotal(sha256: string, apiKey?: string): Promise<VirusTotalReview>;
  checkVirusTotalUrl(url: string, apiKey?: string, submitIfMissing?: boolean): Promise<VirusTotalReview>;
  getVtApiKey(): Promise<string | null>;
  saveVtApiKey(apiKey: string): Promise<void>;
  pickExecutable(): Promise<string | null>;
  pickScanTarget(): Promise<string | null>;
  listInstalledApps(): Promise<InstalledAppCandidate[]>;
  listSandboxApps(): Promise<SandboxAppRule[]>;
  saveSandboxApp(input: SaveSandboxAppInput): Promise<SavedSandboxAppResult>;
  removeSandboxApp(id: string): Promise<void>;
  launchSandboxApp(id: string): Promise<number>;
}

interface TauriInternals {
  invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
}

function getTauriInternals(): TauriInternals | null {
  const win = window as unknown as { __TAURI_INTERNALS__?: TauriInternals };
  return win.__TAURI_INTERNALS__ ?? null;
}

class BrowserWorkerBridge implements RuntimeBridge {
  public readonly mode = "browser" as const;
  private worker: Worker | null = null;
  private seq = 0;
  private pending = new Map<
    string,
    { resolve: (val: unknown) => void; reject: (err: Error) => void }
  >();

  private ensureWorker(): Worker {
    if (this.worker) {
      return this.worker;
    }
    const worker = new Worker(new URL("../worker/scanWorker.ts", import.meta.url), {
      type: "module",
    });
    worker.onmessage = (ev: MessageEvent<{ id: string; ok: boolean; result?: unknown; error?: string }>): void => {
      const entry = this.pending.get(ev.data.id);
      if (!entry) {
        return;
      }
      this.pending.delete(ev.data.id);
      if (ev.data.ok) {
        entry.resolve(ev.data.result);
      } else {
        entry.reject(new Error(ev.data.error || "Worker scan failed"));
      }
    };
    worker.onerror = (ev: ErrorEvent): void => {
      for (const entry of this.pending.values()) {
        entry.reject(new Error(ev.message || "Web Worker execution error"));
      }
      this.pending.clear();
    };
    this.worker = worker;
    return worker;
  }

  private callWorker<T>(payload: Record<string, unknown>, transfer: Transferable[] = []): Promise<T> {
    const id = `req-${++this.seq}`;
    const worker = this.ensureWorker();
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, {
        resolve: (val: unknown) => resolve(val as T),
        reject,
      });
      worker.postMessage({ id, ...payload }, transfer);
    });
  }

  public scanBytes(name: string, bytes: Uint8Array): Promise<ScanReport> {
    const copy = new Uint8Array(bytes);
    return this.callWorker<ScanReport>({ op: "scan_bytes", name, bytes: copy }, [copy.buffer]);
  }

  public scanLargeBrowserFile(file: File): Promise<ScanReport> {
    return this.callWorker<ScanReport>({ op: "scan_large_file", name: file.name, file });
  }

  public async scanPath(): Promise<ScanReport> {
    throw new Error("Scanning local paths directly requires the Desktop app.");
  }

  public scanUrl(url: string): Promise<ScanReport> {
    return this.callWorker<ScanReport>({ op: "scan_url", url });
  }

  public scanTree(rootName: string, entries: VirtualFileInput[]): Promise<ScanReport> {
    return this.callWorker<ScanReport>({ op: "scan_tree", rootName, entries });
  }

  public async openExternalUrl(url: string): Promise<void> {
    window.open(url, "_blank", "noopener,noreferrer");
  }

  public async getCapabilities(): Promise<PlatformCapability[]> {
    return [
      {
        feature: "Local WebAssembly file, URL, APK, archive, and repo scanning",
        level: "partial",
        reason: "Runs locally in browser memory with zero uploads.",
      },
      {
        feature: "Per-app firewall rules and panic lockdown",
        level: "impossible",
        reason: "Browsers cannot inspect or edit operating system firewalls.",
      },
      {
        feature: "Admin elevation control and application sandboxes",
        level: "impossible",
        reason: "Browsers are isolated from OS process tokens and sandboxes.",
      },
    ];
  }

  public async applyNetworkBlock(): Promise<string> {
    throw new Error("Network control requires the Desktop or Android app.");
  }

  public async applyTempAllow(): Promise<string> {
    throw new Error("Temporary allow requires the Desktop app.");
  }

  public async clearNetworkBlock(): Promise<string> {
    throw new Error("Network control requires the Desktop or Android app.");
  }

  public async listNetworkRules(): Promise<SystemFirewallRule[]> {
    return [];
  }

  public async toggleOsFirewallRule(): Promise<string> {
    throw new Error("Firewall rules require the Desktop app.");
  }

  public async removeOsFirewallRule(): Promise<string> {
    throw new Error("Firewall rules require the Desktop app.");
  }

  public async setPanicLockdown(): Promise<string> {
    throw new Error("Panic lockdown requires the Desktop or Android app.");
  }

  public async mutateGroup(): Promise<number> {
    throw new Error("Process control requires the Desktop app.");
  }

  public async getAdminSnapshot(): Promise<AdminSnapshot> {
    return {
      is_app_elevated: false,
      holders: [],
      startup: [],
      remediation_note: "Admin inspection requires Desktop.",
    };
  }

  public async revokeAdminHolder(): Promise<string> {
    throw new Error("Admin control requires the Desktop app.");
  }

  public async restoreAdminHolder(): Promise<string> {
    throw new Error("Admin control requires the Desktop app.");
  }

  public async grantAdminTemp(): Promise<string> {
    throw new Error("Admin control requires the Desktop app.");
  }

  public async requestAppElevation(): Promise<void> {
    throw new Error("UAC elevation requires the Desktop app.");
  }

  public async getSandboxInfo(): Promise<SandboxInfo> {
    return { strength: "app_container_restricted", presets: [] };
  }

  public async launchSandboxed(): Promise<number> {
    throw new Error("Sandboxed launch requires the Desktop app.");
  }

  public async getExtrasSnapshot(): Promise<ExtrasSnapshot> {
    return { downloads_dir: null, downloads_file_count: 0, quarantine: [] };
  }

  public async quarantineFile(): Promise<QuarantineRecord> {
    throw new Error("Quarantine storage requires the Desktop app.");
  }

  public async restoreQuarantine(): Promise<string> {
    throw new Error("Quarantine storage requires the Desktop app.");
  }

  public async undoAll(): Promise<number> {
    return 0;
  }

  public async checkVirusTotal(sha256: string, apiKey?: string): Promise<VirusTotalReview> {
    const key = apiKey?.trim() || (await this.getVtApiKey()) || undefined;
    return browserCheckVirusTotalHash(sha256, key);
  }

  public async checkVirusTotalUrl(url: string, apiKey?: string): Promise<VirusTotalReview> {
    const key = apiKey?.trim() || (await this.getVtApiKey()) || undefined;
    return browserCheckVirusTotalUrl(url, key);
  }

  public async getVtApiKey(): Promise<string | null> {
    try {
      return window.localStorage.getItem(VT_STORAGE_KEY);
    } catch {
      return null;
    }
  }

  public async saveVtApiKey(apiKey: string): Promise<void> {
    try {
      const cleaned = apiKey.trim();
      if (cleaned) {
        window.localStorage.setItem(VT_STORAGE_KEY, cleaned);
      } else {
        window.localStorage.removeItem(VT_STORAGE_KEY);
      }
    } catch {
      // Storage unavailable
    }
  }

  public async pickExecutable(): Promise<string | null> {
    return null;
  }

  public async pickScanTarget(): Promise<string | null> {
    return null;
  }

  public async listInstalledApps(): Promise<InstalledAppCandidate[]> {
    return [];
  }

  public async listSandboxApps(): Promise<SandboxAppRule[]> {
    return [];
  }

  public async saveSandboxApp(): Promise<SavedSandboxAppResult> {
    throw new Error("Always-sandbox wrappers require the Desktop app.");
  }

  public async removeSandboxApp(): Promise<void> {
    throw new Error("Always-sandbox wrappers require the Desktop app.");
  }

  public async launchSandboxApp(): Promise<number> {
    throw new Error("Always-sandbox wrappers require the Desktop app.");
  }
}

class DesktopTauriBridge implements RuntimeBridge {
  public readonly mode = "desktop" as const;

  public constructor(private readonly tauri: TauriInternals) {}

  public scanBytes(name: string, bytes: Uint8Array): Promise<ScanReport> {
    return this.tauri.invoke<ScanReport>("scan_bytes_ipc", {
      name,
      bytes: Array.from(bytes),
      pathHint: null,
    });
  }

  public async scanLargeBrowserFile(file: File): Promise<ScanReport> {
    const buf = new Uint8Array(await file.arrayBuffer());
    return this.scanBytes(file.name, buf);
  }

  public scanPath(path: string): Promise<ScanReport> {
    return this.tauri.invoke<ScanReport>("scan_path_ipc", { path });
  }

  public scanUrl(url: string): Promise<ScanReport> {
    return this.tauri.invoke<ScanReport>("scan_url_ipc", { url });
  }

  public scanTree(rootName: string, entries: VirtualFileInput[]): Promise<ScanReport> {
    return this.tauri.invoke<ScanReport>("scan_tree_ipc", { rootName, entries });
  }

  public openExternalUrl(url: string): Promise<void> {
    return this.tauri.invoke<void>("open_external_url_ipc", { url });
  }

  public async getCapabilities(): Promise<PlatformCapability[]> {
    const res = await this.tauri.invoke<{ features: PlatformCapability[] }>("get_capabilities_ipc");
    return res.features;
  }

  public applyNetworkBlock(
    ruleId: string,
    appPath: string,
    medium: string,
    durationSecs?: number | null,
  ): Promise<string> {
    return this.tauri.invoke<string>("apply_network_block_ipc", {
      ruleId,
      appPath,
      medium,
      durationSecs: durationSecs ?? null,
    });
  }

  public applyTempAllow(
    ruleId: string,
    appPath: string,
    durationSecs?: number | null,
  ): Promise<string> {
    return this.tauri.invoke<string>("apply_temp_allow_ipc", {
      ruleId,
      appPath,
      durationSecs: durationSecs ?? null,
    });
  }

  public clearNetworkBlock(ruleId: string): Promise<string> {
    return this.tauri.invoke<string>("clear_network_block_ipc", { ruleId });
  }

  public listNetworkRules(): Promise<SystemFirewallRule[]> {
    return this.tauri.invoke<SystemFirewallRule[]>("list_network_rules_ipc");
  }

  public toggleOsFirewallRule(ruleName: string, enable: boolean): Promise<string> {
    return this.tauri.invoke<string>("toggle_os_firewall_rule_ipc", { ruleName, enable });
  }

  public removeOsFirewallRule(ruleName: string, policyId?: string | null): Promise<string> {
    return this.tauri.invoke<string>("remove_os_firewall_rule_ipc", {
      ruleName,
      policyId: policyId ?? null,
    });
  }

  public setPanicLockdown(enable: boolean): Promise<string> {
    return this.tauri.invoke<string>("set_panic_lockdown_ipc", { enable });
  }

  public mutateGroup(action: "freeze" | "resume" | "stop", pids: number[]): Promise<number> {
    return this.tauri.invoke<number>("mutate_group_ipc", { action, pids });
  }

  public getAdminSnapshot(): Promise<AdminSnapshot> {
    return this.tauri.invoke<AdminSnapshot>("get_admin_snapshot_ipc");
  }

  public revokeAdminHolder(
    kind: string,
    scope: string,
    target: string,
    pid?: number | null,
    durationSecs?: number | null,
  ): Promise<string> {
    return this.tauri.invoke<string>("revoke_admin_holder_ipc", {
      kind,
      scope,
      target,
      pid: pid ?? null,
      durationSecs: durationSecs ?? null,
    });
  }

  public restoreAdminHolder(
    overrideId: string,
    kind: string,
    scope: string,
    target: string,
  ): Promise<string> {
    return this.tauri.invoke<string>("restore_admin_holder_ipc", {
      overrideId,
      kind,
      scope,
      target,
    });
  }

  public grantAdminTemp(
    exePath: string,
    durationSecs?: number | null,
    launchNow = true,
  ): Promise<string> {
    return this.tauri.invoke<string>("grant_admin_temp_ipc", {
      exePath,
      durationSecs: durationSecs ?? null,
      launchNow,
    });
  }

  public requestAppElevation(): Promise<void> {
    return this.tauri.invoke<void>("request_app_elevation_ipc");
  }

  public getSandboxInfo(): Promise<SandboxInfo> {
    return this.tauri.invoke<SandboxInfo>("get_sandbox_info_ipc");
  }

  public launchSandboxed(executable: string, preset: string, allowNetwork: boolean): Promise<number> {
    return this.tauri.invoke<number>("launch_sandboxed_ipc", {
      executable,
      args: [],
      preset,
      allowNetwork,
    });
  }

  public getExtrasSnapshot(): Promise<ExtrasSnapshot> {
    return this.tauri.invoke<ExtrasSnapshot>("get_extras_snapshot_ipc");
  }

  public quarantineFile(path: string, reason: string): Promise<QuarantineRecord> {
    return this.tauri.invoke<QuarantineRecord>("quarantine_file_ipc", { path, reason });
  }

  public restoreQuarantine(id: string): Promise<string> {
    return this.tauri.invoke<string>("restore_quarantine_ipc", { id });
  }

  public undoAll(): Promise<number> {
    return this.tauri.invoke<number>("undo_all_ipc");
  }

  public checkVirusTotal(sha256: string, apiKey?: string): Promise<VirusTotalReview> {
    return this.tauri.invoke<VirusTotalReview>("check_virustotal_ipc", {
      sha256,
      apiKey: apiKey ?? null,
    });
  }

  public checkVirusTotalUrl(
    url: string,
    apiKey?: string,
    submitIfMissing = false,
  ): Promise<VirusTotalReview> {
    return this.tauri.invoke<VirusTotalReview>("check_virustotal_url_ipc", {
      url,
      apiKey: apiKey ?? null,
      submitIfMissing,
    });
  }

  public getVtApiKey(): Promise<string | null> {
    return this.tauri.invoke<string | null>("get_vt_api_key_ipc");
  }

  public saveVtApiKey(apiKey: string): Promise<void> {
    return this.tauri.invoke<void>("save_vt_api_key_ipc", { apiKey });
  }

  public pickExecutable(): Promise<string | null> {
    return this.tauri.invoke<string | null>("pick_executable_ipc");
  }

  public pickScanTarget(): Promise<string | null> {
    return this.tauri.invoke<string | null>("pick_scan_target_ipc");
  }

  public listInstalledApps(): Promise<InstalledAppCandidate[]> {
    return this.tauri.invoke<InstalledAppCandidate[]>("list_installed_apps_ipc");
  }

  public listSandboxApps(): Promise<SandboxAppRule[]> {
    return this.tauri.invoke<SandboxAppRule[]>("list_sandbox_apps_ipc");
  }

  public saveSandboxApp(input: SaveSandboxAppInput): Promise<SavedSandboxAppResult> {
    return this.tauri.invoke<SavedSandboxAppResult>("save_sandbox_app_ipc", { input });
  }

  public removeSandboxApp(id: string): Promise<void> {
    return this.tauri.invoke<void>("remove_sandbox_app_ipc", { id });
  }

  public launchSandboxApp(id: string): Promise<number> {
    return this.tauri.invoke<number>("launch_sandbox_app_ipc", { id });
  }
}

export function createRuntimeBridge(): RuntimeBridge {
  const tauri = getTauriInternals();
  if (tauri) {
    return new DesktopTauriBridge(tauri);
  }
  return new BrowserWorkerBridge();
}
