/** Normalizes executable file paths across Windows slashes and casing for matching rules cleanly. */
export function normalizeExeKey(rawPath: string | null | undefined): string {
  if (!rawPath) {
    return "";
  }
  return rawPath.trim().replace(/^"+|"+$/g, "").replace(/\//g, "\\").toLowerCase();
}
