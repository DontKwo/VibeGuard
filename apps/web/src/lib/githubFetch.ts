import type { VirtualFileInput } from "../types";

export interface GitHubRepoRef {
  owner: string;
  repo: string;
  branch?: string;
}

const MAX_REPO_FILES = 120;
const MAX_SINGLE_FILE_BYTES = 512 * 1024;
const MAX_TOTAL_BYTES = 8 * 1024 * 1024;

export function parseGitHubRepoUrl(rawUrl: string): GitHubRepoRef | null {
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.hostname !== "github.com" && parsed.hostname !== "www.github.com") {
    return null;
  }
  const parts = parsed.pathname.split("/").filter(Boolean);
  if (parts.length < 2) {
    return null;
  }
  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/i, "");
  if (parts.length === 2) {
    return { owner, repo, branch: undefined };
  }
  if (parts.length >= 4 && parts[2] === "tree") {
    return { owner, repo, branch: parts[3] };
  }
  // Release asset downloads, blobs, issues, and PR links should not scan as source repo trees.
  return null;
}

const DIRECT_FILE_SUFFIXES = [
  ".exe",
  ".msi",
  ".scr",
  ".bat",
  ".cmd",
  ".ps1",
  ".vbs",
  ".hta",
  ".apk",
  ".apks",
  ".xapk",
  ".ipa",
  ".dmg",
  ".pkg",
  ".deb",
  ".rpm",
  ".appimage",
  ".sh",
  ".zip",
  ".tar.gz",
  ".tgz",
  ".7z",
  ".rar",
  ".dll",
];

export function looksLikeDownloadableFileUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl.trim());
    const lowerPath = parsed.pathname.toLowerCase();
    return DIRECT_FILE_SUFFIXES.some((ext) => lowerPath.endsWith(ext));
  } catch {
    return false;
  }
}

export async function fetchDownloadUrlInBrowser(
  rawUrl: string,
  onProgress?: (status: string) => void,
): Promise<{ fileName: string; bytes: Uint8Array } | null> {
  if (!looksLikeDownloadableFileUrl(rawUrl)) {
    return null;
  }
  onProgress?.("Downloading linked file privately for inspection...");
  try {
    const res = await fetch(rawUrl, { signal: AbortSignal.timeout(15000) });
    if (!res.ok) {
      return null;
    }
    const ct = (res.headers.get("content-type") || "").toLowerCase();
    if (ct.includes("text/html") || ct.includes("application/xhtml+xml")) {
      return null;
    }
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.byteLength === 0 || buf.byteLength > 256 * 1024 * 1024) {
      return null;
    }
    const parsed = new URL(rawUrl);
    const leaf = decodeURIComponent(parsed.pathname.split("/").pop() || "downloaded.bin") || "downloaded.bin";
    return { fileName: leaf, bytes: buf };
  } catch {
    // Third-party host blocked browser CORS; caller falls back to URL inspection.
    return null;
  }
}

export async function fetchPublicGitHubRepo(
  rawUrl: string,
  onProgress?: (status: string) => void,
): Promise<{ rootName: string; entries: VirtualFileInput[]; truncatedNote: string | null }> {
  onProgress?.("Checking public repository metadata...");
  const parsed = parseGitHubRepoUrl(rawUrl);
  if (!parsed) {
    throw new Error("Enter a valid public https://github.com/owner/repo URL.");
  }

  let branch = parsed.branch;
  if (!branch) {
    let metaRes: Response;
    try {
      metaRes = await fetch(`https://api.github.com/repos/${parsed.owner}/${parsed.repo}`, {
        signal: AbortSignal.timeout(10000),
      });
    } catch (err) {
      throw new Error(`Network request failed: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (!metaRes.ok) {
      throw new Error(`GitHub API returned status ${metaRes.status} for repository metadata.`);
    }
    const metaJson = (await metaRes.json()) as { default_branch?: string };
    branch = metaJson.default_branch || "main";
  }

  let treeRes: Response;
  try {
    treeRes = await fetch(
      `https://api.github.com/repos/${parsed.owner}/${parsed.repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
      { signal: AbortSignal.timeout(10000) },
    );
  } catch (err) {
    throw new Error(`GitHub tree request failed: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!treeRes.ok) {
    throw new Error(`GitHub tree API returned status ${treeRes.status}.`);
  }
  const treeJson = (await treeRes.json()) as {
    truncated?: boolean;
    tree?: Array<{ path?: string; type?: string; size?: number }>;
  };

  const blobs = (treeJson.tree || []).filter(
    (node) => node.type === "blob" && typeof node.path === "string" && (node.size ?? 0) <= MAX_SINGLE_FILE_BYTES,
  );

  const selected = blobs.slice(0, MAX_REPO_FILES);
  const entries: VirtualFileInput[] = [];
  let totalBytes = 0;
  let truncatedNote: string | null = treeJson.truncated
    ? "Repository tree was truncated by GitHub API limits."
    : null;

  if (blobs.length > MAX_REPO_FILES) {
    truncatedNote = `Inspected first ${MAX_REPO_FILES} of ${blobs.length} files to stay within browser memory limits.`;
  }

  for (const item of selected) {
    if (!item.path) {
      continue;
    }
    const rawEndpoint = `https://raw.githubusercontent.com/${parsed.owner}/${parsed.repo}/${encodeURIComponent(branch)}/${item.path}`;
    try {
      const fileRes = await fetch(rawEndpoint, { signal: AbortSignal.timeout(8000) });
      if (!fileRes.ok) {
        continue;
      }
      const buf = new Uint8Array(await fileRes.arrayBuffer());
      if (totalBytes + buf.byteLength > MAX_TOTAL_BYTES) {
        truncatedNote = "Stopped fetching additional files after reaching browser 8 MB repo cap.";
        break;
      }
      totalBytes += buf.byteLength;
      entries.push({ path: item.path, data: Array.from(buf) });
    } catch {
      truncatedNote = "One or more repository files failed to fetch in browser.";
    }
  }

  return {
    rootName: `${parsed.owner}/${parsed.repo}@${branch}`,
    entries,
    truncatedNote,
  };
}
