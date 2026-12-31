import type { VirtualFileInput } from "../types";

export const VT_MAX_PICKED_BYTES = 8 * 1024 * 1024;
export const VT_MAX_DISK_BYTES = 32_000_000;

export type VirusTotalLocalTarget =
  | { kind: "disk"; name: string; path: string; sha256: string; size: number }
  | { kind: "file"; name: string; file: File; sha256: string }
  | { kind: "folder"; name: string; entries: VirtualFileInput[] }
  | { kind: "folder_on_disk"; name: string };

export type VirusTotalUploadInput =
  | { kind: "disk"; path: string; sha256: string }
  | { kind: "bytes"; name: string; bytes: number[]; sha256?: string };

export async function createVirusTotalFolderZip(entries: VirtualFileInput[]): Promise<Uint8Array<ArrayBuffer>> {
  if (entries.length === 0 || entries.length > 200) {
    throw new Error("Select between 1 and 200 files to prepare a VirusTotal ZIP.");
  }
  let size = 0;
  const files: Record<string, Uint8Array> = Object.create(null) as Record<string, Uint8Array>;
  for (const { path, data } of entries) {
    size += data.length;
    if (size > VT_MAX_PICKED_BYTES) {
      throw new Error("The scanned files exceed the 8 MiB ZIP preparation limit. ZIP your folder manually instead.");
    }
    if (path.length > 1024 || /[\\:\u0000-\u001f]/.test(path) ||
        path.split("/").some((part: string): boolean => !part || part === "__proto__" || /[. ]$/.test(part)) ||
        Object.hasOwn(files, path)) {
      throw new Error("The folder has an unsupported or duplicate ZIP entry path.");
    }
    files[path] = Uint8Array.from(data);
  }
  const { zipSync } = await import("fflate");
  return new Uint8Array(zipSync(files, { level: 0, mtime: new Date(1980, 0, 1) }));
}

export function virusTotalFolderZipName(folderName: string): string {
  return `${folderName.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 100) || "vibeguard-folder"}.zip`;
}
