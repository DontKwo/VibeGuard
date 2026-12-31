/// <reference types="vite/client" />

declare module "vibeguard-wasm" {
  export default function init(): Promise<unknown>;
  export function init_worker(): void;
  export function engine_capabilities(): unknown;
  export function scan_bytes(name: string, data: Uint8Array): unknown;
  export function scan_url(rawUrl: string): unknown;
  export function scan_virtual_tree(rootName: string, entries: unknown): unknown;
  export class WasmSha256Stream {
    public update(chunk: Uint8Array): void;
    public finalize_hex(): string;
  }
}
