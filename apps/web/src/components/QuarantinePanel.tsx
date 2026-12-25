import React from "react";
import { FolderSearch, FolderSync, RefreshCw, RotateCcw, Trash2 } from "lucide-react";
import { UI_STRINGS } from "../strings";
import type { ExtrasSnapshot } from "../types";

export function QuarantinePanel({
  snapshot,
  quarantinePath,
  onChangeQuarantinePath,
  onBrowseFile,
  onQuarantineFile,
  onRestoreItem,
  onScanDownloads,
  onRefresh,
}: {
  snapshot: ExtrasSnapshot | null;
  quarantinePath: string;
  onChangeQuarantinePath: (val: string) => void;
  onBrowseFile: () => Promise<void>;
  onQuarantineFile: () => Promise<void>;
  onRestoreItem: (id: string) => Promise<void>;
  onScanDownloads: (dir: string) => void;
  onRefresh: () => Promise<void>;
}): React.ReactElement {
  return (
    <div className="space-y-6">
      <p className="m-0 text-sm text-[var(--ui-muted)] ui-selectable-text">
        {UI_STRINGS.pageGuides.quarantine}
      </p>

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5">
        <div className="space-y-1">
          <strong className="text-sm font-semibold">Downloads Quick-Check</strong>
          <div className="vg-mono text-xs text-[var(--ui-muted)] ui-selectable-text">
            {snapshot?.downloads_dir || "Downloads folder unavailable"} ({snapshot?.downloads_file_count ?? 0} recent files)
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {snapshot?.downloads_dir && (
            <button
              type="button"
              data-testid="quarantine.scan_downloads"
              className="ui-btn-primary"
              title={UI_STRINGS.tooltips.quarantineScanDownloads}
              onClick={(): void => onScanDownloads(snapshot.downloads_dir || "")}
            >
              <FolderSync className="h-4 w-4" aria-hidden="true" />
              <span>Scan Downloads</span>
            </button>
          )}
          <button
            type="button"
            data-testid="quarantine.refresh"
            title={UI_STRINGS.tooltips.quarantineRefresh}
            onClick={(): void => {
              void onRefresh();
            }}
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-4">
        <strong className="text-sm font-semibold">
          Encrypted Quarantine Storage ({snapshot?.quarantine.length ?? 0})
        </strong>

        <div className="flex flex-wrap items-center gap-2">
          <input
            id="quarantine.file_input"
            data-testid="quarantine.file_input"
            aria-label="File path to quarantine"
            placeholder="Select or paste file path to move into non-executable storage..."
            value={quarantinePath}
            onChange={(ev: React.ChangeEvent<HTMLInputElement>): void =>
              onChangeQuarantinePath(ev.target.value)
            }
            className="min-w-56 flex-1"
          />
          <button
            type="button"
            data-testid="quarantine.browse_btn"
            title={UI_STRINGS.tooltips.netBrowse}
            onClick={(): void => {
              void onBrowseFile();
            }}
          >
            <FolderSearch className="h-4 w-4" aria-hidden="true" />
            <span>Browse...</span>
          </button>
          <button
            type="button"
            data-testid="quarantine.add_btn"
            className="ui-btn-danger"
            disabled={!quarantinePath.trim()}
            title={UI_STRINGS.tooltips.quarantineFileBtn}
            onClick={(): void => {
              void onQuarantineFile();
            }}
          >
            <Trash2 className="h-4 w-4" aria-hidden="true" />
            <span>Quarantine file</span>
          </button>
        </div>

        {(snapshot?.quarantine || []).length === 0 ? (
          <p className="text-sm text-[var(--ui-muted)] ui-selectable-text">
            No files currently in quarantine.
          </p>
        ) : (
          <div className="divide-y divide-[var(--ui-border)]">
            {(snapshot?.quarantine || []).map((q) => (
              <div key={q.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                <div className="min-w-0 flex-1 space-y-1">
                  <strong className="text-sm break-all ui-selectable-text">{q.original_path}</strong>
                  <div className="vg-mono text-xs text-[var(--ui-muted)] ui-selectable-text">
                    SHA-256: {q.sha256} | Reason: {q.reason}
                  </div>
                </div>
                <button
                  type="button"
                  data-testid="quarantine.restore_btn"
                  title={UI_STRINGS.tooltips.quarantineRestoreBtn}
                  onClick={(): void => {
                    void onRestoreItem(q.id);
                  }}
                >
                  <RotateCcw className="h-4 w-4" aria-hidden="true" />
                  <span>Restore</span>
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
