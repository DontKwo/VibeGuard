import React from "react";
import { FolderSearch, FolderSync, Lock, RefreshCw, RotateCcw, Trash2 } from "lucide-react";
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
      <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-2">
        <div className="flex items-center gap-2">
          <Lock className="h-4 w-4 text-[var(--ui-accent)]" aria-hidden="true" />
          <strong className="text-sm font-semibold">Why Safe Vault Is Different From Checking Files</strong>
        </div>
        <p className="m-0 text-sm text-[var(--ui-muted)] ui-selectable-text">
          {UI_STRINGS.pageGuides.quarantine}
        </p>
      </div>

      <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <strong className="text-sm font-semibold">
              Locked Files in Safe Vault ({snapshot?.quarantine.length ?? 0})
            </strong>
            <div className="text-xs text-[var(--ui-muted)]">
              Files moved here cannot execute on double-click until you click Restore.
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {snapshot?.downloads_dir && (
              <button
                type="button"
                data-testid="quarantine.scan_downloads"
                title={UI_STRINGS.tooltips.quarantineScanDownloads}
                onClick={(): void => onScanDownloads(snapshot.downloads_dir || "")}
              >
                <FolderSync className="h-4 w-4" aria-hidden="true" />
                <span>Check Downloads Folder ({snapshot.downloads_file_count})</span>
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

        <div className="flex flex-wrap items-center gap-2">
          <input
            id="quarantine.file_input"
            data-testid="quarantine.file_input"
            aria-label="File path to lock inside Safe Vault"
            placeholder="Pick or paste any questionable file to lock away..."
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
            <span>Lock File in Vault</span>
          </button>
        </div>

        {(snapshot?.quarantine || []).length === 0 ? (
          <p className="text-sm text-[var(--ui-muted)] ui-selectable-text">
            Your Safe Vault is empty. Any suspicious file you quarantine will be safely stored here.
          </p>
        ) : (
          <div className="divide-y divide-[var(--ui-border)]">
            {(snapshot?.quarantine || []).map((q) => (
              <div key={q.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                <div className="min-w-0 flex-1 space-y-1">
                  <strong className="text-sm break-all ui-selectable-text">{q.original_path}</strong>
                  <div className="text-xs text-[var(--ui-muted)] ui-selectable-text">
                    Locked reason: {q.reason}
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
                  <span>Restore File</span>
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
