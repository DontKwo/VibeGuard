import type {
  AdminSnapshot,
  ExtrasSnapshot,
  GroupActionPreview,
  InstalledAppCandidate,
  NetworkRuleRecord,
  PlatformCapability,
  ProcessEntry,
  ProcessGroup,
  ProcessTreeNode,
  QuarantineRecord,
  SandboxAppRule,
  SandboxInfo,
  SaveSandboxAppInput,
  SavedSandboxAppResult,
  ScanReport,
  VirtualFileInput,
  VirusTotalReview,
} from "../types";
import { browserCheckVirusTotalHash } from "./virustotal";

const VT_STORAGE_KEY = "vibeguard_vt_api_key";

export interface RuntimeBridge {
  mode: "browser" | "desktop";
  scanBytes(name: string, bytes: Uint8Array): Promise<ScanReport>;
  scanPath(path: string): Promise<ScanReport>;
  scanTree(rootName: string, entries: VirtualFileInput[]): Promise<ScanReport>;
  getCapabilities(): Promise<PlatformCapability[]>;
  listProcesses(): Promise<{ processes: ProcessEntry[]; groups: ProcessGroup[]; tree: ProcessTreeNode[] }>;
  previewGroupAction(action: "freeze" | "resume" | "stop", pids: number[]): Promise<GroupActionPreview>;
  applyNetworkBlock(ruleId: string, appPath: string, medium: string, durationSecs?: number | null): Promise<string>;
  clearNetworkBlock(ruleId: string): Promise<string>;
  listNetworkRules(): Promise<NetworkRuleRecord[]>;
  setPanicLockdown(enable: boolean): Promise<string>;
  mutateGroup(action: "freeze" | "resume" | "stop", pids: number[]): Promise<number>;
  getAdminSnapshot(): Promise<AdminSnapshot>;
  getSandboxInfo(): Promise<SandboxInfo>;
  launchSandboxed(executable: string, preset: string, allowNetwork: boolean): Promise<number>;
  getExtrasSnapshot(): Promise<ExtrasSnapshot>;
  quarantineFile(path: string, reason: string): Promise<QuarantineRecord>;
  restoreQuarantine(id: string): Promise<string>;
  undoAll(): Promise<number>;
  checkVirusTotal(sha256: string, apiKey?: string): Promise<VirusTotalReview>;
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

  public async scanPath(): Promise<ScanReport> {
    throw new Error("Scanning local paths directly requires the Desktop app; use the file or folder picker in Browser mode.");
  }

  public scanTree(rootName: string, entries: VirtualFileInput[]): Promise<ScanReport> {
    return this.callWorker<ScanReport>({ op: "scan_tree", rootName, entries });
  }

  public async getCapabilities(): Promise<PlatformCapability[]> {
    return [
      {
        feature: "Local WebAssembly file, APK, archive, and repo scanning",
        level: "partial",
        reason: "Runs locally in browser memory with a lighter YARA-X ruleset; OS certificate store lookup is unavailable.",
      },
      {
        feature: "Per-app network blocking, timers, and panic button",
        level: "impossible",
        reason: "Browsers cannot inspect or filter operating system network traffic. Install Desktop or Android builds.",
      },
      {
        feature: "Process tree, group freeze/resume, and admin elevation control",
        level: "impossible",
        reason: "Browsers are sandboxed from OS process tables and privilege tokens.",
      },
      {
        feature: "Application sandboxes and download/USB watchers",
        level: "impossible",
        reason: "Sandboxed execution and background folder watchers require the native Desktop app.",
      },
    ];
  }

  public async listProcesses(): Promise<{ processes: ProcessEntry[]; groups: ProcessGroup[]; tree: ProcessTreeNode[] }> {
    return { processes: [], groups: [], tree: [] };
  }

  public async previewGroupAction(action: "freeze" | "resume" | "stop", pids: number[]): Promise<GroupActionPreview> {
    return { action, target_pids: pids, skipped_critical_pids: [] };
  }

  public async applyNetworkBlock(): Promise<string> {
    throw new Error("Network control requires the Desktop or Android app.");
  }

  public async clearNetworkBlock(): Promise<string> {
    throw new Error("Network control requires the Desktop or Android app.");
  }

  public async listNetworkRules(): Promise<NetworkRuleRecord[]> {
    return [];
  }

  public async setPanicLockdown(): Promise<string> {
    throw new Error("Panic lockdown requires the Desktop or Android app.");
  }

  public async mutateGroup(): Promise<number> {
    throw new Error("Process control requires the Desktop app.");
  }

  public async getAdminSnapshot(): Promise<AdminSnapshot> {
    return { elevated: [], startup: [], remediation_note: "Admin inspection requires Desktop." };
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
    throw new Error("Quarantine Vault requires the Desktop app.");
  }

  public async restoreQuarantine(): Promise<string> {
    throw new Error("Quarantine Vault requires the Desktop app.");
  }

  public async undoAll(): Promise<number> {
    return 0;
  }

  public async checkVirusTotal(sha256: string, apiKey?: string): Promise<VirusTotalReview> {
    const key = apiKey?.trim() || (await this.getVtApiKey()) || undefined;
    return browserCheckVirusTotalHash(sha256, key);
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

  public scanPath(path: string): Promise<ScanReport> {
    return this.tauri.invoke<ScanReport>("scan_path_ipc", { path });
  }

  public scanTree(rootName: string, entries: VirtualFileInput[]): Promise<ScanReport> {
    return this.tauri.invoke<ScanReport>("scan_tree_ipc", { rootName, entries });
  }

  public async getCapabilities(): Promise<PlatformCapability[]> {
    const res = await this.tauri.invoke<{ features: PlatformCapability[] }>("get_capabilities_ipc");
    return res.features;
  }

  public listProcesses(): Promise<{ processes: ProcessEntry[]; groups: ProcessGroup[]; tree: ProcessTreeNode[] }> {
    return this.tauri.invoke<{ processes: ProcessEntry[]; groups: ProcessGroup[]; tree: ProcessTreeNode[] }>(
      "list_processes_ipc",
    );
  }

  public previewGroupAction(action: "freeze" | "resume" | "stop", pids: number[]): Promise<GroupActionPreview> {
    return this.tauri.invoke<GroupActionPreview>("preview_group_action_ipc", { action, pids });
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

  public clearNetworkBlock(ruleId: string): Promise<string> {
    return this.tauri.invoke<string>("clear_network_block_ipc", { ruleId });
  }

  public listNetworkRules(): Promise<NetworkRuleRecord[]> {
    return this.tauri.invoke<NetworkRuleRecord[]>("list_network_rules_ipc");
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
