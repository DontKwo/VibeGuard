import type { ScanReport, ScanToolConfig, VirtualFileInput } from "../types";

interface WasmScannerModule {
  default: () => Promise<unknown>;
  init_worker: () => void;
  engine_capabilities: () => unknown;
  scan_bytes: (name: string, data: Uint8Array) => ScanReport;
  scan_bytes_configured?: (name: string, data: Uint8Array, config: ScanToolConfig) => ScanReport;
  scan_url: (rawUrl: string) => ScanReport;
  scan_virtual_tree: (rootName: string, entries: VirtualFileInput[]) => ScanReport;
  scan_virtual_tree_configured?: (
    rootName: string,
    entries: VirtualFileInput[],
    config: ScanToolConfig,
  ) => ScanReport;
  WasmSha256Stream: new () => {
    update: (chunk: Uint8Array) => void;
    finalize_hex: () => string;
  };
}

type WorkerRequest =
  | { id: string; op: "scan_bytes"; name: string; bytes: Uint8Array; config?: ScanToolConfig }
  | { id: string; op: "scan_large_file"; name: string; file: File; config?: ScanToolConfig }
  | { id: string; op: "scan_url"; url: string }
  | { id: string; op: "scan_tree"; rootName: string; entries: VirtualFileInput[]; config?: ScanToolConfig }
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
      const report =
        req.config && wasm.scan_bytes_configured
          ? wasm.scan_bytes_configured(req.name, req.bytes, req.config)
          : wasm.scan_bytes(req.name, req.bytes);
      self.postMessage({ id: req.id, ok: true, result: report });
      return;
    }
    if (req.op === "scan_large_file") {
      const file = req.file;
      const chunkSize = 4 * 1024 * 1024;
      const headerLimit = 64 * 1024 * 1024;
      const hasher = new wasm.WasmSha256Stream();
      let headerBytes = new Uint8Array(0);
      for (let offset = 0; offset < file.size; offset += chunkSize) {
        const end = Math.min(file.size, offset + chunkSize);
        const buf = new Uint8Array(await file.slice(offset, end).arrayBuffer());
        hasher.update(buf);
        if (offset < headerLimit && headerBytes.length < headerLimit) {
          const remain = headerLimit - headerBytes.length;
          const take = buf.subarray(0, Math.min(buf.length, remain));
          const merged = new Uint8Array(headerBytes.length + take.length);
          merged.set(headerBytes, 0);
          merged.set(take, headerBytes.length);
          headerBytes = merged;
        }
      }
      const fullSha = hasher.finalize_hex();
      const report =
        req.config && wasm.scan_bytes_configured
          ? wasm.scan_bytes_configured(req.name, headerBytes, req.config)
          : wasm.scan_bytes(req.name, headerBytes);
      report.sha256 = fullSha;
      report.size_bytes = file.size;
      report.truncated_reason = `Header and signature inspection covered first 64 MB in browser memory; full SHA-256 computed across ${file.size.toLocaleString()} bytes.`;
      self.postMessage({ id: req.id, ok: true, result: report });
      return;
    }
    if (req.op === "scan_url") {
      const report = wasm.scan_url(req.url);
      self.postMessage({ id: req.id, ok: true, result: report });
      return;
    }
    const report =
      req.config && wasm.scan_virtual_tree_configured
        ? wasm.scan_virtual_tree_configured(req.rootName, req.entries, req.config)
        : wasm.scan_virtual_tree(req.rootName, req.entries);
    self.postMessage({ id: req.id, ok: true, result: report });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    self.postMessage({ id: req.id, ok: false, error: message });
  }
};
