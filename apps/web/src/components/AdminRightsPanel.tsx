import React, { useMemo, useState } from "react";
import {
  Clock,
  FolderSearch,
  Lock,
  Pause,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  ShieldOff,
  Square,
  Unlock,
  UserCheck,
} from "lucide-react";
import { UI_STRINGS } from "../strings";
import type {
  AdminHolderEntry,
  AdminSnapshot,
  AppDiscoveryTier,
  BatchAdminRevokeItem,
  InstalledAppCandidate,
} from "../types";
import { AppTierSelect } from "./AppTierSelect";
import { DurationPicker, toDurationSeconds, type DurationUnit } from "./DurationPicker";
import { InfoGuideButton, RubberBandScroll } from "./MotionPrimitives";

function friendlyHolderScope(scope: string): string {
  if (scope.includes("Running Elevated")) {
    return "Running as Admin";
  }
  if (scope.includes("Always Run as Admin")) {
    return "Always opens as Admin";
  }
  if (scope.includes("Background Task") || scope.includes("Scheduled Task")) {
    return "Admin Background Task";
  }
  if (scope === "Temporary Admin Grant") {
    return "Temporary Admin Grant";
  }
  if (scope === "Temporarily Revoked Admin") {
    return "Admin Temporarily Paused";
  }
  return scope;
}

export function AdminRightsPanel({
  snapshot,
  installedApps,
  appTier,
  tierCounts,
  onChangeAppTier,
  sessionUnlocked,
  onRefresh,
  onUnlockSession,
  onLockSession,
  onBrowseExecutable,
  onRevokeHolder,
  onRevokeBatch,
  onRestoreHolder,
  onGrantTempAdmin,
  onGrantBatch,
  onCombinedGrantAndNet,
  onFreezePid,
  onStopPid,
}: {
  snapshot: AdminSnapshot | null;
  installedApps: InstalledAppCandidate[];
  appTier: AppDiscoveryTier;
  tierCounts: Record<AppDiscoveryTier, number>;
  onChangeAppTier: (next: AppDiscoveryTier) => void;
  sessionUnlocked: boolean;
  onRefresh: () => Promise<void>;
  onUnlockSession: () => Promise<void>;
  onLockSession: () => Promise<void>;
  onBrowseExecutable: () => Promise<string | null>;
  onRevokeHolder: (holder: AdminHolderEntry, durationSecs: number | null) => Promise<void>;
  onRevokeBatch: (items: BatchAdminRevokeItem[], durationSecs: number | null) => Promise<void>;
  onRestoreHolder: (holder: AdminHolderEntry) => Promise<void>;
  onGrantTempAdmin: (exePath: string, durationSecs: number | null, launchNow: boolean) => Promise<void>;
  onGrantBatch: (exePaths: string[], durationSecs: number | null) => Promise<void>;
  onCombinedGrantAndNet: (
    exePaths: string[],
    netAction: "none" | "block" | "allow",
    adminAction: "none" | "grant" | "revoke",
    durationSecs: number | null,
  ) => Promise<void>;
  onFreezePid: (pid: number, name: string) => Promise<void>;
  onStopPid: (pid: number, name: string) => Promise<void>;
}): React.ReactElement {
  const [grantExePath, setGrantExePath] = useState<string>("");
  const [appSearch, setAppSearch] = useState<string>("");
  const [selectedPrograms, setSelectedPrograms] = useState<Set<string>>(new Set());
  const [durationAmount, setDurationAmount] = useState<number>(15);
  const [durationUnit, setDurationUnit] = useState<DurationUnit>("minutes");
  const [launchElevatedNow, setLaunchElevatedNow] = useState<boolean>(true);
  const [alsoNetworkAction, setAlsoNetworkAction] = useState<"none" | "block" | "allow">("none");

  const [holderSearch, setHolderSearch] = useState<string>("");
  const [selectedHolderIds, setSelectedHolderIds] = useState<Set<string>>(new Set());

  const matchingPrograms = useMemo(() => {
    const q = appSearch.trim().toLowerCase();
    return q
      ? installedApps.filter(
          (a) =>
            a.name.toLowerCase().includes(q) || a.executable_path.toLowerCase().includes(q),
        )
      : installedApps;
  }, [installedApps, appSearch]);

  const grantTargetPaths = useMemo(() => {
    const list = Array.from(selectedPrograms);
    const manual = grantExePath.trim();
    if (manual && !list.includes(manual)) {
      list.unshift(manual);
    }
    return list;
  }, [selectedPrograms, grantExePath]);

  const allProgramsSelected =
    matchingPrograms.length > 0 &&
    matchingPrograms.every((a) => selectedPrograms.has(a.executable_path));

  const toggleAllPrograms = (): void => {
    const next = new Set(selectedPrograms);
    if (allProgramsSelected) {
      for (const a of matchingPrograms) {
        next.delete(a.executable_path);
      }
    } else {
      for (const a of matchingPrograms) {
        next.add(a.executable_path);
      }
    }
    setSelectedPrograms(next);
  };

  const toggleOneProgram = (exePath: string): void => {
    setSelectedPrograms((prev) => {
      const next = new Set(prev);
      if (next.has(exePath)) {
        next.delete(exePath);
      } else {
        next.add(exePath);
      }
      return next;
    });
  };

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

  const selectableHolders = useMemo(
    () => filteredHolders.filter((h) => h.can_revoke && !h.is_critical && !h.active_override),
    [filteredHolders],
  );

  const allHoldersSelected =
    selectableHolders.length > 0 &&
    selectableHolders.every((h) => selectedHolderIds.has(h.id));

  const toggleAllHolders = (): void => {
    const next = new Set(selectedHolderIds);
    if (allHoldersSelected) {
      for (const h of selectableHolders) {
        next.delete(h.id);
      }
    } else {
      for (const h of selectableHolders) {
        next.add(h.id);
      }
    }
    setSelectedHolderIds(next);
  };

  const toggleOneHolder = (id: string): void => {
    setSelectedHolderIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
  };

  const chosenDurationSecs = toDurationSeconds(durationAmount, durationUnit);
  const isUnlocked = Boolean(snapshot?.is_app_elevated || sessionUnlocked);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <InfoGuideButton guide={UI_STRINGS.pageGuides.admin} id="admin.info_toggle" />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-4">
        <div className="flex items-center gap-3">
          <div
            className="flex h-10 w-10 items-center justify-center rounded-xl"
            style={{
              backgroundColor: isUnlocked ? "var(--ui-success-soft)" : "var(--ui-warn-soft)",
              color: isUnlocked ? "var(--ui-success)" : "var(--ui-warn)",
            }}
          >
            <UserCheck className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <strong className="text-sm">
              {isUnlocked
                ? "Admin Session Unlocked: Changes apply immediately without extra prompts"
                : "Standard Mode: Unlock Admin once or confirm when making a change"}
            </strong>
            <div className="text-xs text-[var(--ui-muted)] ui-selectable-text">
              {(snapshot?.holders || []).length} apps or background tasks currently have Admin access
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!isUnlocked ? (
            <button
              type="button"
              data-testid="admin.elevate"
              className="ui-btn-primary"
              title={UI_STRINGS.tooltips.adminElevate}
              onClick={(): void => {
                void onUnlockSession();
              }}
            >
              <Unlock className="h-4 w-4" aria-hidden="true" />
              <span>Unlock Admin Once</span>
            </button>
          ) : (
            !snapshot?.is_app_elevated && (
              <button
                type="button"
                data-testid="admin.lock_session"
                title={UI_STRINGS.tooltips.sessionLock}
                onClick={(): void => {
                  void onLockSession();
                }}
              >
                <Lock className="h-4 w-4" aria-hidden="true" />
                <span>Lock Admin Session</span>
              </button>
            )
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

      <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-4">
        <DurationPicker
          label="How long should temporary Admin grants or pauses stay active?"
          amount={durationAmount}
          unit={durationUnit}
          showPresets={false}
          onChangeAmount={setDurationAmount}
          onChangeUnit={setDurationUnit}
        />
      </div>

      <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <strong className="text-sm font-semibold">
            1. Give Temporary Admin Rights to Apps ({installedApps.length} shown)
          </strong>
          <AppTierSelect
            tier={appTier}
            counts={tierCounts}
            onChangeTier={onChangeAppTier}
            id="admin.tier_select"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-52 flex-1">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--ui-muted)]"
              aria-hidden="true"
            />
            <input
              id="admin.program_search"
              data-testid="admin.program_search"
              type="search"
              value={appSearch}
              aria-label="Search installed programs"
              title={UI_STRINGS.tooltips.adminProgramSearch}
              placeholder="Search installed programs..."
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setAppSearch(ev.target.value)}
              className="vg-search-input w-full"
            />
          </div>
          <button
            type="button"
            data-testid="admin.select_all_programs"
            title={UI_STRINGS.tooltips.adminSelectAllPrograms}
            onClick={toggleAllPrograms}
          >
            <span>
              {allProgramsSelected ? "Clear selection" : `Select all (${matchingPrograms.length})`}
            </span>
          </button>
        </div>

        <RubberBandScroll className="max-h-48 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface-2)]/30 divide-y divide-[var(--ui-border)]">
          {matchingPrograms.map((app) => {
            const checked = selectedPrograms.has(app.executable_path);
            return (
              <label
                key={app.executable_path}
                className="flex cursor-pointer items-center gap-3 px-3 py-2 text-xs hover:bg-[var(--ui-surface-2)]"
              >
                <input
                  type="checkbox"
                  data-testid="admin.program_checkbox"
                  checked={checked}
                  aria-label={`Select ${app.name} for temporary admin`}
                  title={`Include or exclude ${app.name} when applying temporary Admin rights`}
                  onChange={(): void => toggleOneProgram(app.executable_path)}
                  className="h-5 w-5 shrink-0"
                />
                <div className="min-w-0 flex-1">
                  <div className="font-medium text-[var(--ui-text)]">{app.name}</div>
                  <div className="vg-mono truncate text-xs text-[var(--ui-muted)]">
                    {app.executable_path}
                  </div>
                </div>
              </label>
            );
          })}
        </RubberBandScroll>

        <div className="flex flex-wrap items-center gap-2">
          <input
            id="admin.grant_input"
            data-testid="admin.grant_input"
            type="text"
            aria-label="Or enter a program path manually"
            title={UI_STRINGS.tooltips.adminGrantInput}
            placeholder="Or paste/browse a program file path..."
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
        </div>

        <div className="grid gap-4 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface-2)]/40 p-3 md:grid-cols-2">
          <div className="space-y-2">
            <label
              htmlFor="admin.combined_net"
              className="block text-xs font-medium text-[var(--ui-muted)]"
            >
              Also change Internet access at the same time (optional)
            </label>
            <select
              id="admin.combined_net"
              data-testid="admin.combined_net"
              title={UI_STRINGS.tooltips.adminCombinedNet}
              value={alsoNetworkAction}
              onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void =>
                setAlsoNetworkAction(ev.target.value as "none" | "block" | "allow")
              }
              className="w-full"
            >
              <option value="none">Leave Internet access as it is</option>
              <option value="block">Also Block Internet for these apps</option>
              <option value="allow">Also Temporarily Allow Internet for these apps</option>
            </select>
          </div>
          <label
            className="flex cursor-pointer items-center gap-2 text-xs text-[var(--ui-muted)]"
            title={UI_STRINGS.tooltips.adminLaunchElevated}
          >
            <input
              id="admin.launch_elevated"
              data-testid="admin.launch_elevated"
              type="checkbox"
              title={UI_STRINGS.tooltips.adminLaunchElevated}
              checked={launchElevatedNow}
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void =>
                setLaunchElevatedNow(ev.target.checked)
              }
              className="h-5 w-5"
            />
            <span>Open the app right away if selecting a single app</span>
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            data-testid="admin.grant_btn"
            className="ui-btn-primary"
            disabled={grantTargetPaths.length === 0}
            title={UI_STRINGS.tooltips.adminTempGrant}
            onClick={(): void => {
              if (alsoNetworkAction !== "none") {
                void onCombinedGrantAndNet(
                  grantTargetPaths,
                  alsoNetworkAction,
                  "grant",
                  chosenDurationSecs,
                );
              } else if (grantTargetPaths.length === 1) {
                void onGrantTempAdmin(grantTargetPaths[0], chosenDurationSecs, launchElevatedNow);
              } else {
                void onGrantBatch(grantTargetPaths, chosenDurationSecs);
              }
            }}
          >
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            <span>
              {grantTargetPaths.length > 1
                ? `Give Admin to Selected (${grantTargetPaths.length})`
                : "Give Admin Rights"}
            </span>
          </button>
        </div>
      </div>

      <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <strong className="text-sm font-semibold">
              2. Programs & Background Tasks Currently Holding Admin Rights
            </strong>
            <div className="text-xs text-[var(--ui-muted)]">
              Select one or many items to remove Admin rights permanently or pause them on the timer above.
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-52 flex-1">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--ui-muted)]"
              aria-hidden="true"
            />
            <input
              id="admin.holder_search"
              data-testid="admin.holder_search"
              type="search"
              value={holderSearch}
              aria-label="Filter items with admin rights"
              title={UI_STRINGS.tooltips.adminHolderSearch}
              placeholder="Search running apps or tasks..."
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setHolderSearch(ev.target.value)}
              className="vg-search-input w-full"
            />
          </div>
          {selectableHolders.length > 0 && (
            <>
              <button
                type="button"
                data-testid="admin.select_all_holders"
                title={UI_STRINGS.tooltips.adminSelectAllHolders}
                onClick={toggleAllHolders}
              >
                <span>
                  {allHoldersSelected
                    ? "Clear selection"
                    : `Select all actionable (${selectableHolders.length})`}
                </span>
              </button>
              <button
                type="button"
                data-testid="admin.revoke_selected"
                className="ui-btn-danger"
                disabled={selectedHolderIds.size === 0}
                title={UI_STRINGS.tooltips.adminRevokeSelected}
                onClick={(): void => {
                  const chosen: BatchAdminRevokeItem[] = filteredHolders
                    .filter((h) => selectedHolderIds.has(h.id))
                    .map((h) => ({
                      kind: h.kind,
                      scope: h.scope,
                      target: h.executable_path || h.detail,
                      pid: h.pid,
                    }));
                  void onRevokeBatch(chosen, chosenDurationSecs);
                }}
              >
                <ShieldOff className="h-4 w-4" aria-hidden="true" />
                <span>Revoke Selected ({selectedHolderIds.size})</span>
              </button>
            </>
          )}
        </div>

        {filteredHolders.length === 0 ? (
          <p className="text-sm text-[var(--ui-muted)] ui-selectable-text">
            No matching apps or active tasks currently hold Admin rights.
          </p>
        ) : (
          <div className="divide-y divide-[var(--ui-border)]">
            {filteredHolders.slice(0, 120).map((holder) => {
              const selectable = holder.can_revoke && !holder.is_critical && !holder.active_override;
              return (
                <div
                  key={holder.id}
                  className="flex flex-wrap items-center justify-between gap-3 py-2.5 md:flex-nowrap"
                >
                  <div className="flex min-w-0 flex-1 items-center gap-2.5">
                    {selectable && (
                      <label className="vg-check-target" title={`Select ${holder.name}`}>
                        <input
                          type="checkbox"
                          data-testid="admin.holder_checkbox"
                          checked={selectedHolderIds.has(holder.id)}
                          aria-label={`Select ${holder.name}`}
                          title={`Select ${holder.name} for batch Admin change`}
                          onChange={(): void => toggleOneHolder(holder.id)}
                        />
                      </label>
                    )}
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <strong className="truncate text-sm">{holder.name}</strong>
                        <span className="shrink-0 rounded-md bg-[var(--ui-surface-2)] px-2 py-0.5 text-xs text-[var(--ui-muted)]">
                          {friendlyHolderScope(holder.scope)}
                        </span>
                        {holder.is_critical && (
                          <span
                            className="shrink-0 rounded-md px-2 py-0.5 text-xs font-semibold"
                            style={{ backgroundColor: "var(--ui-warn-soft)", color: "var(--ui-warn)" }}
                          >
                            Protected Windows Process
                          </span>
                        )}
                        {holder.expires_at_unix && (
                          <span
                            className="shrink-0 rounded-md px-2 py-0.5 text-xs font-semibold"
                            style={{ backgroundColor: "var(--ui-accent-soft)", color: "var(--ui-accent)" }}
                          >
                            Ends {new Date(holder.expires_at_unix * 1000).toLocaleTimeString()}
                          </span>
                        )}
                      </div>
                      {holder.executable_path && (
                        <div
                          className="vg-mono truncate text-xs text-[var(--ui-muted)] ui-selectable-text"
                          title={holder.executable_path}
                        >
                          {holder.executable_path}
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-2">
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
                          {holder.kind === "admin_grant" ? "Remove Admin Now" : "Restore Admin"}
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
                                ? "Restart Without Admin"
                                : "Remove Admin"}
                            </span>
                          </button>
                        )}
                        {holder.can_revoke && holder.kind !== "running_process" && (
                          <button
                            type="button"
                            data-testid="admin.temp_revoke_btn"
                            title={UI_STRINGS.tooltips.adminTempRevoke}
                            onClick={(): void => {
                              void onRevokeHolder(holder, chosenDurationSecs ?? 3600);
                            }}
                          >
                            <Clock className="h-4 w-4" aria-hidden="true" />
                            <span>Pause Admin</span>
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
                              <span>Pause App</span>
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
                              <span>Close App</span>
                            </button>
                          </>
                        )}
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
