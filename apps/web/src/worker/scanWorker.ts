import type { ScanReport, VirtualFileInput } from "../types";

interface WasmScannerModule {
  default: () => Promise<unknown>;
  init_worker: () => void;
  engine_capabilities: () => unknown;
  scan_bytes: (name: string, data: Uint8Array) => ScanReport;
  scan_virtual_tree: (rootName: string, entries: VirtualFileInput[]) => ScanReport;
}

type WorkerRequest =
  | { id: string; op: "scan_bytes"; name: string; bytes: Uint8Array }
  | { id: string; op: "scan_tree"; rootName: string; entries: VirtualFileInput[] }
  | { id: string; op: "capabilities" };

let loadedModule: WasmScannerModule | null = null;

async function ensureWasm(): Promise<WasmScannerModule> {
  if (loadedModule) {
    return loadedModule;
  }
  const mod = (await import("vibeguard-wasm")) as unknown as WasmScannerModule;
  await mod.default();
  mod.init_worker();
  loadedModule = mod;
  return mod;
}

self.onmessage = async (event: MessageEvent<WorkerRequest>): Promise<void> => {
  const req = event.data;
  try {
    const wasm = await ensureWasm();
    if (req.op === "capabilities") {
      const caps = wasm.engine_capabilities();
      self.postMessage({ id: req.id, ok: true, result: caps });
      return;
    }
    if (req.op === "scan_bytes") {
      const report = wasm.scan_bytes(req.name, req.bytes);
      self.postMessage({ id: req.id, ok: true, result: report });
      return;
    }
    const report = wasm.scan_virtual_tree(req.rootName, req.entries);
    self.postMessage({ id: req.id, ok: true, result: report });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    self.postMessage({ id: req.id, ok: false, error: message });
  }
};
