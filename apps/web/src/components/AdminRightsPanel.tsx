import React, { useMemo, useState } from "react";
import {
  Clock,
  FolderSearch,
  Pause,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Square,
  UserCheck,
} from "lucide-react";
import { UI_STRINGS } from "../strings";
import type { AdminHolderEntry, AdminSnapshot, InstalledAppCandidate } from "../types";

export function AdminRightsPanel({
  snapshot,
  installedApps,
  onRefresh,
  onRequestElevation,
  onBrowseExecutable,
  onRevokeHolder,
  onRestoreHolder,
  onGrantTempAdmin,
  onFreezePid,
  onStopPid,
}: {
  snapshot: AdminSnapshot | null;
  installedApps: InstalledAppCandidate[];
  onRefresh: () => Promise<void>;
  onRequestElevation: () => Promise<void>;
  onBrowseExecutable: () => Promise<string | null>;
  onRevokeHolder: (holder: AdminHolderEntry, durationSecs: number | null) => Promise<void>;
  onRestoreHolder: (holder: AdminHolderEntry) => Promise<void>;
  onGrantTempAdmin: (exePath: string, durationSecs: number | null, launchNow: boolean) => Promise<void>;
  onFreezePid: (pid: number, name: string) => Promise<void>;
  onStopPid: (pid: number, name: string) => Promise<void>;
}): React.ReactElement {
  const [grantExePath, setGrantExePath] = useState<string>("");
  const [grantDuration, setGrantDuration] = useState<string>("600");
  const [revokeDuration, setRevokeDuration] = useState<string>("3600");
  const [launchElevatedNow, setLaunchElevatedNow] = useState<boolean>(true);
  const [holderSearch, setHolderSearch] = useState<string>("");
  const [appSearch, setAppSearch] = useState<string>("");

  const matchingPrograms = useMemo(() => {
    const q = appSearch.trim().toLowerCase();
    const list = q
      ? installedApps.filter(
          (a) =>
            a.name.toLowerCase().includes(q) || a.executable_path.toLowerCase().includes(q),
        )
      : installedApps;
    return list.slice(0, 60);
  }, [installedApps, appSearch]);

  const filteredHolders = useMemo(() => {
    const list = snapshot?.holders || [];
    const q = holderSearch.trim().toLowerCase();
    if (!q) {
      return list;
    }
    return list.filter((h) =>
      `${h.name} ${h.scope} ${h.detail} ${h.executable_path || ""}`.toLowerCase().includes(q),
    );
  }, [snapshot, holderSearch]);

  return (
    <div className="space-y-6">
      <p className="m-0 text-sm text-[var(--ui-muted)] ui-selectable-text">
        {UI_STRINGS.pageGuides.admin}
      </p>

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-4">
        <div className="flex items-center gap-3">
          <div
            className="flex h-10 w-10 items-center justify-center rounded-xl"
            style={{
              backgroundColor: snapshot?.is_app_elevated ? "var(--ui-success-soft)" : "var(--ui-warn-soft)",
              color: snapshot?.is_app_elevated ? "var(--ui-success)" : "var(--ui-warn)",
            }}
          >
            <UserCheck className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <strong className="text-sm">
              {snapshot?.is_app_elevated
                ? "Running with Administrator Rights"
                : "Running as Standard User (auto-prompts UAC when needed)"}
            </strong>
            <div className="text-xs text-[var(--ui-muted)] ui-selectable-text">
              {(snapshot?.holders || []).length} admin-capable or elevated items discovered
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!snapshot?.is_app_elevated && (
            <button
              type="button"
              data-testid="admin.elevate"
              className="ui-btn-primary"
              title={UI_STRINGS.tooltips.adminElevate}
              onClick={(): void => {
                void onRequestElevation();
              }}
            >
              <ShieldAlert className="h-4 w-4" aria-hidden="true" />
              <span>Elevate VibeGuard (UAC)</span>
            </button>
          )}
          <button
            type="button"
            data-testid="admin.refresh"
            title={UI_STRINGS.tooltips.adminRefresh}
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
        <strong className="text-sm font-semibold">Temporarily Grant Admin Rights</strong>

        <div className="grid gap-2 md:grid-cols-2">
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--ui-muted)]"
              aria-hidden="true"
            />
            <input
              id="admin.program_search"
              data-testid="admin.program_search"
              type="search"
              value={appSearch}
              aria-label="Search installed programs to grant temporary admin"
              placeholder="Search installed programs..."
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setAppSearch(ev.target.value)}
              className="w-full pl-9"
            />
          </div>
          <select
            id="admin.installed_select"
            data-testid="admin.installed_select"
            aria-label="Choose installed program for temporary admin"
            value=""
            onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void => {
              if (ev.target.value) {
                setGrantExePath(ev.target.value);
              }
            }}
          >
            <option value="">Pick from {matchingPrograms.length} installed program(s)...</option>
            {matchingPrograms.map((app) => (
              <option key={app.executable_path} value={app.executable_path}>
                {app.name} ({app.executable_path})
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            id="admin.grant_input"
            data-testid="admin.grant_input"
            type="text"
            aria-label="Executable path for temporary admin grant"
            placeholder="Executable path to grant temporary elevation..."
            value={grantExePath}
            onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setGrantExePath(ev.target.value)}
            className="min-w-56 flex-1"
          />
          <button
            type="button"
            data-testid="admin.grant_browse"
            title={UI_STRINGS.tooltips.netBrowse}
            onClick={(): void => {
              void onBrowseExecutable().then((picked) => {
                if (picked) {
                  setGrantExePath(picked);
                }
              });
            }}
          >
            <FolderSearch className="h-4 w-4" aria-hidden="true" />
            <span>Browse...</span>
          </button>
          <select
            id="admin.grant_duration"
            data-testid="admin.grant_duration"
            aria-label="Temporary grant duration"
            value={grantDuration}
            onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void => setGrantDuration(ev.target.value)}
          >
            <option value="600">Grant for 10 minutes</option>
            <option value="3600">Grant for 1 hour</option>
            <option value="14400">Grant for 4 hours</option>
            <option value="">Grant until manually revoked</option>
          </select>
          <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--ui-muted)]">
            <input
              id="admin.launch_elevated"
              data-testid="admin.launch_elevated"
              type="checkbox"
              checked={launchElevatedNow}
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void =>
                setLaunchElevatedNow(ev.target.checked)
              }
              className="h-5 w-5"
            />
            <span>Launch elevated now</span>
          </label>
          <button
            type="button"
            data-testid="admin.grant_btn"
            className="ui-btn-primary"
            disabled={!grantExePath.trim()}
            title={UI_STRINGS.tooltips.adminTempGrant}
            onClick={(): void => {
              const secs = grantDuration ? Number(grantDuration) : null;
              void onGrantTempAdmin(grantExePath.trim(), secs, launchElevatedNow);
            }}
          >
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            <span>Grant Admin</span>
          </button>
        </div>
      </div>

      <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <strong className="text-sm font-semibold">Apps, Processes & Tasks with Admin Rights</strong>
          <div className="flex flex-wrap items-center gap-2">
            <select
              id="admin.revoke_duration"
              data-testid="admin.revoke_duration"
              aria-label="Temporary revoke duration"
              value={revokeDuration}
              onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void => setRevokeDuration(ev.target.value)}
            >
              <option value="600">Temp revoke: 10 min</option>
              <option value="3600">Temp revoke: 1 hour</option>
              <option value="14400">Temp revoke: 4 hours</option>
            </select>
          </div>
        </div>

        <div className="relative">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--ui-muted)]"
            aria-hidden="true"
          />
          <input
            id="admin.holder_search"
            data-testid="admin.holder_search"
            type="search"
            value={holderSearch}
            aria-label="Filter items holding admin privileges"
            placeholder="Filter elevated processes, compat flags, or scheduled tasks..."
            onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setHolderSearch(ev.target.value)}
            className="w-full pl-9"
          />
        </div>

        {filteredHolders.length === 0 ? (
          <p className="text-sm text-[var(--ui-muted)] ui-selectable-text">
            No matching elevated processes, Always-Admin flags, or elevated scheduled tasks found.
          </p>
        ) : (
          <div className="divide-y divide-[var(--ui-border)]">
            {filteredHolders.slice(0, 60).map((holder) => (
              <div
                key={holder.id}
                className="flex flex-wrap items-center justify-between gap-3 py-3"
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <strong className="text-sm">{holder.name}</strong>
                    <span className="rounded-md bg-[var(--ui-surface-2)] px-2 py-0.5 text-xs text-[var(--ui-muted)]">
                      {holder.scope}
                    </span>
                    {holder.is_critical && (
                      <span
                        className="rounded-md px-2 py-0.5 text-xs font-semibold"
                        style={{ backgroundColor: "var(--ui-warn-soft)", color: "var(--ui-warn)" }}
                      >
                        Protected OS Process
                      </span>
                    )}
                    {holder.expires_at_unix && (
                      <span
                        className="rounded-md px-2 py-0.5 text-xs font-semibold"
                        style={{ backgroundColor: "var(--ui-accent-soft)", color: "var(--ui-accent)" }}
                      >
                        Expires {new Date(holder.expires_at_unix * 1000).toLocaleTimeString()}
                      </span>
                    )}
                  </div>
                  <div className="vg-mono text-xs text-[var(--ui-muted)] ui-selectable-text">
                    {holder.detail}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {holder.active_override ? (
                    <button
                      type="button"
                      data-testid="admin.restore_btn"
                      title={UI_STRINGS.tooltips.adminRestore}
                      onClick={(): void => {
                        void onRestoreHolder(holder);
                      }}
                    >
                      <RotateCcw className="h-4 w-4" aria-hidden="true" />
                      <span>
                        {holder.kind === "admin_grant" ? "Revoke now" : "Restore admin"}
                      </span>
                    </button>
                  ) : (
                    <>
                      {holder.can_revoke && (
                        <button
                          type="button"
                          data-testid="admin.revoke_btn"
                          className="ui-btn-danger"
                          disabled={holder.is_critical}
                          title={UI_STRINGS.tooltips.adminRevoke}
                          onClick={(): void => {
                            void onRevokeHolder(holder, null);
                          }}
                        >
                          <ShieldOff className="h-4 w-4" aria-hidden="true" />
                          <span>
                            {holder.kind === "running_process"
                              ? "Restart as Standard"
                              : "Revoke Admin"}
                          </span>
                        </button>
                      )}
                      {holder.can_revoke && holder.kind !== "running_process" && (
                        <button
                          type="button"
                          data-testid="admin.temp_revoke_btn"
                          title={UI_STRINGS.tooltips.adminTempRevoke}
                          onClick={(): void => {
                            void onRevokeHolder(holder, Number(revokeDuration) || 3600);
                          }}
                        >
                          <Clock className="h-4 w-4" aria-hidden="true" />
                          <span>Temp revoke</span>
                        </button>
                      )}
                      {holder.kind === "running_process" && holder.pid !== null && (
                        <>
                          <button
                            type="button"
                            data-testid="admin.freeze_btn"
                            disabled={holder.is_critical}
                            title={UI_STRINGS.tooltips.adminFreeze}
                            onClick={(): void => {
                              if (holder.pid !== null) {
                                void onFreezePid(holder.pid, holder.name);
                              }
                            }}
                          >
                            <Pause className="h-4 w-4" aria-hidden="true" />
                            <span>Freeze</span>
                          </button>
                          <button
                            type="button"
                            data-testid="admin.stop_btn"
                            className="ui-btn-danger"
                            disabled={holder.is_critical}
                            title={UI_STRINGS.tooltips.adminStop}
                            onClick={(): void => {
                              if (holder.pid !== null) {
                                void onStopPid(holder.pid, holder.name);
                              }
                            }}
                          >
                            <Square className="h-4 w-4" aria-hidden="true" />
                            <span>Stop</span>
                          </button>
                        </>
                      )}
                    </>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {(snapshot?.startup || []).length > 0 && (
        <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-2">
          <strong className="text-sm font-semibold">
            Automatic Startup Entries ({snapshot?.startup.length ?? 0})
          </strong>
          <div className="divide-y divide-[var(--ui-border)]">
            {(snapshot?.startup || []).slice(0, 20).map((entry) => (
              <div key={`${entry.source}-${entry.name}`} className="py-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <strong>{entry.name}</strong>
                  <span className="rounded-md bg-[var(--ui-surface-2)] px-2 py-0.5 text-[var(--ui-muted)]">
                    {entry.source}
                  </span>
                  {entry.runs_elevated && (
                    <span
                      className="rounded-md px-2 py-0.5 font-semibold"
                      style={{ backgroundColor: "var(--ui-warn-soft)", color: "var(--ui-warn)" }}
                    >
                      System HKLM / Elevated
                    </span>
                  )}
                </div>
                <div className="vg-mono mt-0.5 text-[var(--ui-muted)] ui-selectable-text">
                  {entry.command}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
