import React, { useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Clock,
  FolderSearch,
  Globe,
  Layers,
  Lock,
  Pause,
  Power,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Square,
  Trash2,
  Unlock,
  UserCheck,
} from "lucide-react";
import { normalizeExeKey } from "../lib/pathNorm";
import { UI_STRINGS } from "../strings";
import type {
  AdminHolderEntry,
  AdminSnapshot,
  AppDiscoveryTier,
  BatchAdminRevokeItem,
  InstalledAppCandidate,
  SystemFirewallRule,
} from "../types";
import { AppTierSelect } from "./AppTierSelect";
import { DurationPicker, type DurationUnit, toDurationSeconds } from "./DurationPicker";
import { ExpandMorph, InfoGuideButton, RubberBandScroll } from "./MotionPrimitives";

export type ControlTargetMode = "internet" | "admin" | "both";

export type ControlStatusFilter =
  | "all"
  | "blocked_any"
  | "net_blocked"
  | "admin_blocked"
  | "both_blocked"
  | "holding_admin"
  | "timed"
  | "unrestricted";

export type SimilarityBucket =
  | "both_blocked"
  | "net_blocked"
  | "admin_blocked"
  | "holding_admin"
  | "timed"
  | "unrestricted";

const BUCKET_ORDER: SimilarityBucket[] = [
  "both_blocked",
  "net_blocked",
  "admin_blocked",
  "holding_admin",
  "timed",
  "unrestricted",
];

const BUCKET_META: Record<SimilarityBucket, { label: string; bg: string; fg: string }> = {
  both_blocked: {
    label: "Blocked in Both (Internet & Admin)",
    bg: "var(--ui-danger-soft)",
    fg: "var(--ui-danger)",
  },
  net_blocked: {
    label: "Internet Blocked",
    bg: "var(--ui-danger-soft)",
    fg: "var(--ui-danger)",
  },
  admin_blocked: {
    label: "Admin Rights Restricted / Paused",
    bg: "var(--ui-warn-soft)",
    fg: "var(--ui-warn)",
  },
  holding_admin: {
    label: "Running or Set as Always-Admin",
    bg: "var(--ui-accent-soft)",
    fg: "var(--ui-accent)",
  },
  timed: {
    label: "Temporary Timer Active",
    bg: "var(--ui-accent-soft)",
    fg: "var(--ui-accent)",
  },
  unrestricted: {
    label: "Not Blocked (Normal Access)",
    bg: "var(--ui-surface-2)",
    fg: "var(--ui-muted)",
  },
};

interface AppControlStatus {
  netBlocked: boolean;
  netTempAllowed: boolean;
  adminRestricted: boolean;
  holdingAdmin: boolean;
  hasTimed: boolean;
  bucket: SimilarityBucket;
}

function friendlyHolderScope(scope: string): string {
  if (scope.includes("Running")) {
    return "Running with Admin";
  }
  if (scope.includes("HKCU")) {
    return "Always Admin (Your Account)";
  }
  if (scope.includes("HKLM")) {
    return "Always Admin (All Users)";
  }
  if (scope.includes("Background Task")) {
    return "Background Admin Task";
  }
  if (scope.includes("Temporary")) {
    return "Temporary Admin Rule";
  }
  return scope;
}

/** Consolidated Internet Control + Admin Rights management view with similarity grouping & filtering. */
export function AppControlsPanel({
  initialMode = "both",
  appPath,
  onChangeAppPath,
  medium,
  onChangeMedium,
  installedApps,
  appTier,
  tierCounts,
  onChangeAppTier,
  rules,
  snapshot,
  sessionUnlocked,
  onRefreshAll,
  onUnlockSession,
  onLockSession,
  onBrowseExe,
  onApplyCombined,
  onApplyBlockBatch,
  onApplyTempAllowBatch,
  onGrantTempAdmin,
  onGrantBatch,
  onToggleRule,
  onBatchMutateRules,
  onRemoveRule,
  onRevokeHolder,
  onRevokeBatch,
  onRestoreHolder,
  onFreezePid,
  onStopPid,
  onPanicLockdown,
  onUndoAll,
}: {
  initialMode?: ControlTargetMode;
  appPath: string;
  onChangeAppPath: (val: string) => void;
  medium: string;
  onChangeMedium: (val: string) => void;
  installedApps: InstalledAppCandidate[];
  appTier: AppDiscoveryTier;
  tierCounts: Record<AppDiscoveryTier, number>;
  onChangeAppTier: (next: AppDiscoveryTier) => void;
  rules: SystemFirewallRule[];
  snapshot: AdminSnapshot | null;
  sessionUnlocked: boolean;
  onRefreshAll: () => Promise<void>;
  onUnlockSession: () => Promise<void>;
  onLockSession: () => Promise<void>;
  onBrowseExe: () => Promise<void>;
  onApplyCombined: (
    appPaths: string[],
    networkAction: "none" | "block" | "allow",
    adminAction: "none" | "grant" | "revoke",
    durationSecs: number | null,
  ) => Promise<void>;
  onApplyBlockBatch: (appPaths: string[], secs: number | null) => Promise<void>;
  onApplyTempAllowBatch: (appPaths: string[], secs: number | null) => Promise<void>;
  onGrantTempAdmin: (exePath: string, durationSecs: number | null, launchNow: boolean) => Promise<void>;
  onGrantBatch: (exePaths: string[], durationSecs: number | null) => Promise<void>;
  onToggleRule: (ruleName: string, enable: boolean) => Promise<void>;
  onBatchMutateRules: (ruleNames: string[], mode: "enable" | "disable" | "remove") => Promise<void>;
  onRemoveRule: (ruleName: string, policyId: string) => Promise<void>;
  onRevokeHolder: (holder: AdminHolderEntry, durationSecs: number | null) => Promise<void>;
  onRevokeBatch: (items: BatchAdminRevokeItem[], durationSecs: number | null) => Promise<void>;
  onRestoreHolder: (holder: AdminHolderEntry) => Promise<void>;
  onFreezePid: (pid: number, name: string) => Promise<void>;
  onStopPid: (pid: number, name: string) => Promise<void>;
  onPanicLockdown: () => void;
  onUndoAll: () => Promise<void>;
}): React.ReactElement {
  const [controlMode, setControlMode] = useState<ControlTargetMode>(initialMode);
  const [appSearch, setAppSearch] = useState<string>("");
  const [statusFilter, setStatusFilter] = useState<ControlStatusFilter>("all");
  const [groupedBySimilarity, setGroupedBySimilarity] = useState<boolean>(true);
  const [expandedBuckets, setExpandedBuckets] = useState<Record<SimilarityBucket, boolean>>({
    both_blocked: true,
    net_blocked: true,
    admin_blocked: true,
    holding_admin: true,
    timed: true,
    unrestricted: true,
  });
  const [selectedPrograms, setSelectedPrograms] = useState<Set<string>>(new Set());
  const [durationAmount, setDurationAmount] = useState<number>(15);
  const [durationUnit, setDurationUnit] = useState<DurationUnit>("minutes");
  const [launchElevatedNow, setLaunchElevatedNow] = useState<boolean>(true);

  const [activeFeedTab, setActiveFeedTab] = useState<"all" | "firewall" | "admin">("all");
  const [feedSearch, setFeedSearch] = useState<string>("");
  const [ruleFilter, setRuleFilter] = useState<"all" | "block" | "timed">("block");
  const [selectedRules, setSelectedRules] = useState<Set<string>>(new Set());
  const [selectedHolderIds, setSelectedHolderIds] = useState<Set<string>>(new Set());

  // Build normalized lookup maps so every installed app accurately reflects Internet + Admin status.
  const statusByNormExe = useMemo(() => {
    const netBlockedSet = new Set<string>();
    const netTempAllowSet = new Set<string>();
    const timedSet = new Set<string>();
    for (const rule of rules) {
      const key = normalizeExeKey(rule.program);
      if (!key) {
        continue;
      }
      if (rule.enabled && rule.action === "block") {
        netBlockedSet.add(key);
      }
      if (rule.temporary_kind === "temporary_allow") {
        netTempAllowSet.add(key);
        timedSet.add(key);
      }
      if (rule.expires_at_unix) {
        timedSet.add(key);
      }
    }

    const adminRestrictedSet = new Set<string>();
    const holdingAdminSet = new Set<string>();
    for (const holder of snapshot?.holders || []) {
      const key = normalizeExeKey(holder.executable_path);
      if (!key) {
        continue;
      }
      if (holder.expires_at_unix) {
        timedSet.add(key);
      }
      if (holder.active_override === "admin_revoke" || holder.active_override === "revoked") {
        adminRestrictedSet.add(key);
      } else {
        holdingAdminSet.add(key);
      }
    }

    return { netBlockedSet, netTempAllowSet, adminRestrictedSet, holdingAdminSet, timedSet };
  }, [rules, snapshot]);

  const getStatusForApp = useMemo(() => {
    const { netBlockedSet, netTempAllowSet, adminRestrictedSet, holdingAdminSet, timedSet } =
      statusByNormExe;
    return (app: InstalledAppCandidate): AppControlStatus => {
      const key = normalizeExeKey(app.executable_path);
      const netBlocked = netBlockedSet.has(key);
      const netTempAllowed = netTempAllowSet.has(key);
      const adminRestricted = adminRestrictedSet.has(key);
      const holdingAdmin = holdingAdminSet.has(key);
      const hasTimed = timedSet.has(key);

      let bucket: SimilarityBucket = "unrestricted";
      if (netBlocked && adminRestricted) {
        bucket = "both_blocked";
      } else if (netBlocked) {
        bucket = "net_blocked";
      } else if (adminRestricted) {
        bucket = "admin_blocked";
      } else if (holdingAdmin) {
        bucket = "holding_admin";
      } else if (hasTimed) {
        bucket = "timed";
      }
      return { netBlocked, netTempAllowed, adminRestricted, holdingAdmin, hasTimed, bucket };
    };
  }, [statusByNormExe]);

  const bucketCounts = useMemo(() => {
    const counts: Record<SimilarityBucket, number> = {
      both_blocked: 0,
      net_blocked: 0,
      admin_blocked: 0,
      holding_admin: 0,
      timed: 0,
      unrestricted: 0,
    };
    for (const app of installedApps) {
      counts[getStatusForApp(app).bucket] += 1;
    }
    return counts;
  }, [installedApps, getStatusForApp]);

  const matchingPrograms = useMemo(() => {
    const q = appSearch.trim().toLowerCase();
    return installedApps.filter((app) => {
      if (q) {
        const hay = `${app.name} ${app.executable_path} ${app.source}`.toLowerCase();
        if (!hay.includes(q)) {
          return false;
        }
      }
      const st = getStatusForApp(app);
      switch (statusFilter) {
        case "blocked_any":
          return st.netBlocked || st.adminRestricted;
        case "net_blocked":
          return st.netBlocked;
        case "admin_blocked":
          return st.adminRestricted;
        case "both_blocked":
          return st.netBlocked && st.adminRestricted;
        case "holding_admin":
          return st.holdingAdmin;
        case "timed":
          return st.hasTimed;
        case "unrestricted":
          return st.bucket === "unrestricted";
        case "all":
          return true;
      }
    });
  }, [installedApps, appSearch, statusFilter, getStatusForApp]);

  const targetPaths = useMemo(() => {
    const list = Array.from(selectedPrograms);
    const manual = appPath.trim();
    if (manual && !list.includes(manual)) {
      list.unshift(manual);
    }
    return list;
  }, [selectedPrograms, appPath]);

  const selectAllMatching = (): void => {
    setSelectedPrograms((prev) => {
      const next = new Set(prev);
      for (const app of matchingPrograms) {
        next.add(app.executable_path);
      }
      return next;
    });
  };

  const clearProgramSelection = (): void => {
    setSelectedPrograms(new Set());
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

  const chosenSecs = toDurationSeconds(durationAmount, durationUnit);
  const isUnlocked = Boolean(snapshot?.is_app_elevated || sessionUnlocked);
  const totalBlockedNet = rules.filter((r) => r.enabled && r.action === "block").length;
  const timedNetCount = rules.filter((r) => r.source === "vibeguard" || Boolean(r.temporary_kind)).length;

  const filteredRules = useMemo(() => {
    const q = feedSearch.trim().toLowerCase();
    return rules.filter((r) => {
      if (ruleFilter === "block" && r.action !== "block") {
        return false;
      }
      if (ruleFilter === "timed" && r.source !== "vibeguard" && !r.temporary_kind) {
        return false;
      }
      if (!q) {
        return true;
      }
      const hay = `${r.display_name} ${r.rule_name} ${r.program || ""} ${r.source}`.toLowerCase();
      return hay.includes(q);
    });
  }, [rules, ruleFilter, feedSearch]);

  const filteredHolders = useMemo(() => {
    const list = snapshot?.holders || [];
    const q = feedSearch.trim().toLowerCase();
    if (!q) {
      return list;
    }
    return list.filter((h) =>
      `${h.name} ${h.scope} ${h.detail} ${h.executable_path || ""}`.toLowerCase().includes(q),
    );
  }, [snapshot, feedSearch]);

  const selectableHolders = useMemo(
    () => filteredHolders.filter((h) => h.can_revoke && !h.is_critical && !h.active_override),
    [filteredHolders],
  );

  const selectAllRules = (): void => {
    setSelectedRules((prev) => {
      const next = new Set(prev);
      for (const r of filteredRules) {
        next.add(r.rule_name);
      }
      return next;
    });
  };

  const clearRuleSelection = (): void => {
    setSelectedRules(new Set());
  };

  const selectAllHolders = (): void => {
    setSelectedHolderIds((prev) => {
      const next = new Set(prev);
      for (const h of selectableHolders) {
        next.add(h.id);
      }
      return next;
    });
  };

  const clearHolderSelection = (): void => {
    setSelectedHolderIds(new Set());
  };

  const renderProgramRow = (app: InstalledAppCandidate): React.ReactElement => {
    const checked = selectedPrograms.has(app.executable_path);
    const st = getStatusForApp(app);
    return (
      <label
        key={app.executable_path}
        className="flex cursor-pointer items-center gap-3 px-3 py-2.5 text-xs hover:bg-[var(--ui-surface-2)]/70"
      >
        <input
          type="checkbox"
          data-testid="controls.program_checkbox"
          checked={checked}
          aria-label={`Select ${app.name}`}
          title={`Select or unselect ${app.name}`}
          onChange={(): void => toggleOneProgram(app.executable_path)}
          className="h-5 w-5 shrink-0"
        />
        <div className="min-w-0 flex-1 space-y-0.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-semibold text-[var(--ui-text)]">{app.name}</span>
            {st.netBlocked && (
              <span
                className="rounded-md px-1.5 py-0.5 text-xs font-semibold"
                style={{ backgroundColor: "var(--ui-danger-soft)", color: "var(--ui-danger)" }}
              >
                Internet blocked
              </span>
            )}
            {st.netTempAllowed && (
              <span
                className="rounded-md px-1.5 py-0.5 text-xs font-semibold"
                style={{ backgroundColor: "var(--ui-success-soft)", color: "var(--ui-success)" }}
              >
                Temp internet allowed
              </span>
            )}
            {st.adminRestricted && (
              <span
                className="rounded-md px-1.5 py-0.5 text-xs font-semibold"
                style={{ backgroundColor: "var(--ui-warn-soft)", color: "var(--ui-warn)" }}
              >
                Admin restricted
              </span>
            )}
            {st.holdingAdmin && (
              <span
                className="rounded-md px-1.5 py-0.5 text-xs font-semibold"
                style={{ backgroundColor: "var(--ui-accent-soft)", color: "var(--ui-accent)" }}
              >
                Admin active
              </span>
            )}
          </div>
          <div className="vg-mono truncate text-xs text-[var(--ui-muted)]">
            {app.executable_path}
          </div>
        </div>
      </label>
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <InfoGuideButton guide={UI_STRINGS.pageGuides.controls} id="controls.info_toggle" />
      </div>

      {/* Top session & safety banner */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-4">
        <div className="flex items-center gap-3">
          <div
            className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl"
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
                : "Standard Mode: Unlock Admin once or confirm each change"}
            </strong>
            <div className="flex flex-wrap gap-2 pt-0.5 text-xs text-[var(--ui-muted)] ui-selectable-text">
              <span>Internet blocked rules: {totalBlockedNet}</span>
              <span>| Admin items: {(snapshot?.holders || []).length}</span>
              <span>| Blocked in both: {bucketCounts.both_blocked}</span>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!isUnlocked ? (
            <button
              type="button"
              data-testid="controls.unlock_session"
              className="ui-btn-primary"
              title={UI_STRINGS.tooltips.sessionUnlock}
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
                data-testid="controls.lock_session"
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
            data-testid="controls.refresh"
            title={UI_STRINGS.tooltips.controlsRefresh}
            onClick={(): void => {
              void onRefreshAll();
            }}
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            data-testid="controls.panic_btn"
            className="ui-btn-danger"
            title={UI_STRINGS.tooltips.netPanic}
            onClick={onPanicLockdown}
          >
            <ShieldAlert className="h-4 w-4" aria-hidden="true" />
            <span>Block All Internet</span>
          </button>
          <button
            type="button"
            data-testid="controls.undo_all"
            title={UI_STRINGS.tooltips.netUndoAll}
            onClick={(): void => {
              void onUndoAll();
            }}
          >
            <RotateCcw className="h-4 w-4" aria-hidden="true" />
            <span>Undo All</span>
          </button>
        </div>
      </div>

      {/* Unified App Picker + Status Filter + Similarity Grouping + Action Composer */}
      <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <strong className="text-sm font-semibold">
              1. Pick Programs & Filter by Blocked Status ({matchingPrograms.length} of {installedApps.length})
            </strong>
            <div className="text-xs text-[var(--ui-muted)]">
              Filter by Internet blocked, Admin blocked, blocked in both, or normal unrestricted apps.
            </div>
          </div>
          <AppTierSelect
            tier={appTier}
            counts={tierCounts}
            onChangeTier={onChangeAppTier}
            id="controls.tier_select"
          />
        </div>

        {/* Clickable similarity summary chips */}
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          {(
            [
              ["all", `All (${installedApps.length})`],
              [
                "blocked_any",
                `Blocked in any way (${bucketCounts.both_blocked + bucketCounts.net_blocked + bucketCounts.admin_blocked})`,
              ],
              ["net_blocked", `Internet blocked (${bucketCounts.both_blocked + bucketCounts.net_blocked})`],
              ["admin_blocked", `Admin blocked (${bucketCounts.both_blocked + bucketCounts.admin_blocked})`],
              ["both_blocked", `Both blocked (${bucketCounts.both_blocked})`],
              ["holding_admin", `Running as Admin (${bucketCounts.holding_admin})`],
              ["unrestricted", `Not blocked (${bucketCounts.unrestricted})`],
            ] as Array<[ControlStatusFilter, string]>
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              data-testid="controls.status_chip"
              data-filter={key}
              title={`Filter list to: ${label}`}
              onClick={(): void => setStatusFilter(key)}
              className={
                statusFilter === key
                  ? "ui-btn-primary text-xs"
                  : "bg-[var(--ui-surface-2)]/60 text-xs text-[var(--ui-muted)]"
              }
            >
              <span>{label}</span>
            </button>
          ))}
        </div>

        {/* Search, filter dropdown, group toggle, and working Select all + Clear selection */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-52 flex-1">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--ui-muted)]"
              aria-hidden="true"
            />
            <input
              id="controls.program_search"
              data-testid="controls.program_search"
              type="search"
              value={appSearch}
              aria-label="Search installed programs"
              title={UI_STRINGS.tooltips.controlsProgramSearch}
              placeholder="Search apps by name or location..."
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setAppSearch(ev.target.value)}
              className="vg-search-input w-full"
            />
          </div>
          <select
            id="controls.status_filter"
            data-testid="controls.status_filter"
            aria-label="Filter programs by control status"
            title={UI_STRINGS.tooltips.controlsStatusFilter}
            value={statusFilter}
            onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void =>
              setStatusFilter(ev.target.value as ControlStatusFilter)
            }
          >
            <option value="all">All apps ({installedApps.length})</option>
            <option value="blocked_any">
              Blocked in some way ({bucketCounts.both_blocked + bucketCounts.net_blocked + bucketCounts.admin_blocked})
            </option>
            <option value="net_blocked">
              Internet blocked ({bucketCounts.both_blocked + bucketCounts.net_blocked})
            </option>
            <option value="admin_blocked">
              Admin restricted ({bucketCounts.both_blocked + bucketCounts.admin_blocked})
            </option>
            <option value="both_blocked">Blocked in BOTH ({bucketCounts.both_blocked})</option>
            <option value="holding_admin">Currently holding Admin ({bucketCounts.holding_admin})</option>
            <option value="timed">Temporary timer active ({bucketCounts.timed})</option>
            <option value="unrestricted">Not blocked ({bucketCounts.unrestricted})</option>
          </select>
          <button
            type="button"
            data-testid="controls.group_toggle"
            title={UI_STRINGS.tooltips.controlsGroupToggle}
            onClick={(): void => setGroupedBySimilarity((prev) => !prev)}
          >
            <Layers className="h-4 w-4" aria-hidden="true" />
            <span>{groupedBySimilarity ? "Flat list" : "Group by status"}</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            data-testid="controls.select_all_apps"
            disabled={matchingPrograms.length === 0}
            title={UI_STRINGS.tooltips.netSelectAllApps}
            onClick={selectAllMatching}
          >
            <span>Select all ({matchingPrograms.length})</span>
          </button>
          <button
            type="button"
            data-testid="controls.clear_selection"
            disabled={selectedPrograms.size === 0}
            title={UI_STRINGS.tooltips.clearSelection}
            onClick={clearProgramSelection}
          >
            <span>Clear selection ({selectedPrograms.size})</span>
          </button>
        </div>

        {matchingPrograms.length === 0 ? (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface-2)]/40 p-4 text-xs">
            <span className="text-[var(--ui-muted)]">
              No programs matched this filter or search query.
            </span>
            <button
              type="button"
              data-testid="controls.reset_filters"
              title="Reset search and status filters to show all apps"
              onClick={(): void => {
                setAppSearch("");
                setStatusFilter("all");
              }}
            >
              <span>Reset filters</span>
            </button>
          </div>
        ) : groupedBySimilarity ? (
          <RubberBandScroll className="max-h-72 space-y-2 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface-2)]/20 p-2">
            {BUCKET_ORDER.map((bucket) => {
              const items = matchingPrograms.filter((app) => getStatusForApp(app).bucket === bucket);
              if (items.length === 0) {
                return null;
              }
              const meta = BUCKET_META[bucket];
              const isOpen = expandedBuckets[bucket];
              return (
                <div
                  key={bucket}
                  className="overflow-hidden rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface)]"
                >
                  <button
                    type="button"
                    data-testid="controls.group_header"
                    data-bucket={bucket}
                    aria-expanded={isOpen}
                    title={`Show or hide ${meta.label}`}
                    onClick={(): void =>
                      setExpandedBuckets((prev) => ({ ...prev, [bucket]: !prev[bucket] }))
                    }
                    className="flex w-full items-center justify-between rounded-none border-0 bg-[var(--ui-surface-2)]/70 px-3 py-2.5"
                  >
                    <span className="flex items-center gap-2 text-xs font-semibold">
                      {isOpen ? (
                        <ChevronDown className="h-4 w-4 text-[var(--ui-muted)]" aria-hidden="true" />
                      ) : (
                        <ChevronRight className="h-4 w-4 text-[var(--ui-muted)]" aria-hidden="true" />
                      )}
                      <span>{meta.label}</span>
                      <span
                        className="rounded-md px-2 py-0.5 text-xs font-semibold"
                        style={{ backgroundColor: meta.bg, color: meta.fg }}
                      >
                        {items.length}
                      </span>
                    </span>
                  </button>
                  <ExpandMorph open={isOpen}>
                    <div className="divide-y divide-[var(--ui-border)]">
                      {items.map((app) => renderProgramRow(app))}
                    </div>
                  </ExpandMorph>
                </div>
              );
            })}
          </RubberBandScroll>
        ) : (
          <RubberBandScroll className="max-h-64 divide-y divide-[var(--ui-border)] rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface-2)]/30">
            {matchingPrograms.map((app) => renderProgramRow(app))}
          </RubberBandScroll>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <input
            id="controls.app_input"
            data-testid="controls.app_input"
            type="text"
            aria-label="Or enter a program path manually"
            title={UI_STRINGS.tooltips.netManualApp}
            placeholder="Or paste/browse any program .exe path..."
            value={appPath}
            onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => onChangeAppPath(ev.target.value)}
            className="min-w-56 flex-1"
          />
          <button
            type="button"
            data-testid="controls.browse_btn"
            title={UI_STRINGS.tooltips.netBrowse}
            onClick={(): void => {
              void onBrowseExe();
            }}
          >
            <FolderSearch className="h-4 w-4" aria-hidden="true" />
            <span>Browse...</span>
          </button>
        </div>

        {/* Control mode switch + duration + target controls */}
        <div className="space-y-4 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface-2)]/40 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <strong className="text-xs font-semibold">
              What would you like to control for the selected {targetPaths.length || 0} app(s)?
            </strong>
            <div
              className="inline-flex rounded-xl bg-[var(--ui-surface)] p-1 border border-[var(--ui-border)]"
              role="tablist"
              aria-label="Choose what to control"
            >
              <button
                type="button"
                role="tab"
                aria-selected={controlMode === "internet"}
                data-testid="controls.mode_internet"
                title={UI_STRINGS.tooltips.controlsModeNet}
                onClick={(): void => setControlMode("internet")}
                className={
                  controlMode === "internet"
                    ? "ui-btn-primary rounded-lg border-0 text-xs"
                    : "border-0 text-xs text-[var(--ui-muted)]"
                }
              >
                <Globe className="h-4 w-4" aria-hidden="true" />
                <span>Internet Only</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={controlMode === "admin"}
                data-testid="controls.mode_admin"
                title={UI_STRINGS.tooltips.controlsModeAdmin}
                onClick={(): void => setControlMode("admin")}
                className={
                  controlMode === "admin"
                    ? "ui-btn-primary rounded-lg border-0 text-xs"
                    : "border-0 text-xs text-[var(--ui-muted)]"
                }
              >
                <UserCheck className="h-4 w-4" aria-hidden="true" />
                <span>Admin Only</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={controlMode === "both"}
                data-testid="controls.mode_both"
                title={UI_STRINGS.tooltips.controlsModeBoth}
                onClick={(): void => setControlMode("both")}
                className={
                  controlMode === "both"
                    ? "ui-btn-primary rounded-lg border-0 text-xs"
                    : "border-0 text-xs text-[var(--ui-muted)]"
                }
              >
                <Lock className="h-4 w-4" aria-hidden="true" />
                <span>Both Internet & Admin</span>
              </button>
            </div>
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            <DurationPicker
              label="How long should this rule stay active?"
              amount={durationAmount}
              unit={durationUnit}
              onChangeAmount={setDurationAmount}
              onChangeUnit={setDurationUnit}
            />

            {controlMode !== "admin" ? (
              <div className="space-y-1.5">
                <label
                  htmlFor="controls.medium_select"
                  className="block text-xs font-medium text-[var(--ui-muted)]"
                >
                  Which internet connections should this apply to?
                </label>
                <select
                  id="controls.medium_select"
                  data-testid="controls.medium_select"
                  aria-label="Network connection type"
                  title={UI_STRINGS.tooltips.netMediumSelect}
                  value={medium}
                  onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void =>
                    onChangeMedium(ev.target.value)
                  }
                  className="w-full"
                >
                  <option value="all">All connections (Wi-Fi + Wired)</option>
                  <option value="wifi">Wi-Fi only</option>
                  <option value="wired">Wired Ethernet only</option>
                  <option value="mobile_data">Mobile data</option>
                </select>
              </div>
            ) : (
              <label
                className="flex cursor-pointer items-center gap-2 text-xs text-[var(--ui-muted)]"
                title={UI_STRINGS.tooltips.adminLaunchElevated}
              >
                <input
                  id="controls.launch_elevated"
                  data-testid="controls.launch_elevated"
                  type="checkbox"
                  title={UI_STRINGS.tooltips.adminLaunchElevated}
                  checked={launchElevatedNow}
                  onChange={(ev: React.ChangeEvent<HTMLInputElement>): void =>
                    setLaunchElevatedNow(ev.target.checked)
                  }
                  className="h-5 w-5"
                />
                <span>Open the app right away if only 1 app is selected</span>
              </label>
            )}
          </div>

          {/* Action buttons matched cleanly to selected mode */}
          <div className="flex flex-wrap items-center gap-2">
            {controlMode === "internet" && (
              <>
                <button
                  type="button"
                  data-testid="controls.net_block"
                  className="ui-btn-primary"
                  disabled={targetPaths.length === 0}
                  title={UI_STRINGS.tooltips.netBlock}
                  onClick={(): void => {
                    void onApplyBlockBatch(targetPaths, chosenSecs);
                  }}
                >
                  <Lock className="h-4 w-4" aria-hidden="true" />
                  <span>
                    {chosenSecs
                      ? `Block Internet (${targetPaths.length}) on Timer`
                      : `Block Internet Permanently (${targetPaths.length})`}
                  </span>
                </button>
                <button
                  type="button"
                  data-testid="controls.net_temp_allow"
                  disabled={targetPaths.length === 0}
                  title={UI_STRINGS.tooltips.netTempAllow}
                  onClick={(): void => {
                    void onApplyTempAllowBatch(targetPaths, chosenSecs);
                  }}
                >
                  <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                  <span>Temporarily Allow Internet ({targetPaths.length})</span>
                </button>
              </>
            )}

            {controlMode === "admin" && (
              <>
                <button
                  type="button"
                  data-testid="controls.admin_revoke_apps"
                  className="ui-btn-danger"
                  disabled={targetPaths.length === 0}
                  title={UI_STRINGS.tooltips.adminRevoke}
                  onClick={(): void => {
                    void onApplyCombined(targetPaths, "none", "revoke", chosenSecs);
                  }}
                >
                  <ShieldOff className="h-4 w-4" aria-hidden="true" />
                  <span>Remove Admin Rights ({targetPaths.length})</span>
                </button>
                <button
                  type="button"
                  data-testid="controls.admin_grant_apps"
                  className="ui-btn-primary"
                  disabled={targetPaths.length === 0}
                  title={UI_STRINGS.tooltips.adminTempGrant}
                  onClick={(): void => {
                    if (targetPaths.length === 1) {
                      void onGrantTempAdmin(targetPaths[0], chosenSecs, launchElevatedNow);
                    } else {
                      void onGrantBatch(targetPaths, chosenSecs);
                    }
                  }}
                >
                  <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                  <span>Give Admin Rights ({targetPaths.length})</span>
                </button>
              </>
            )}

            {controlMode === "both" && (
              <>
                <button
                  type="button"
                  data-testid="controls.both_block_lock"
                  className="ui-btn-primary"
                  disabled={targetPaths.length === 0}
                  title={UI_STRINGS.tooltips.controlsBothBlockLock}
                  onClick={(): void => {
                    void onApplyCombined(targetPaths, "block", "revoke", chosenSecs);
                  }}
                >
                  <Lock className="h-4 w-4" aria-hidden="true" />
                  <span>Block Internet + Remove Admin ({targetPaths.length})</span>
                </button>
                <button
                  type="button"
                  data-testid="controls.both_block_grant"
                  disabled={targetPaths.length === 0}
                  title={UI_STRINGS.tooltips.controlsBothBlockGrant}
                  onClick={(): void => {
                    void onApplyCombined(targetPaths, "block", "grant", chosenSecs);
                  }}
                >
                  <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                  <span>Block Internet + Give Admin ({targetPaths.length})</span>
                </button>
                <button
                  type="button"
                  data-testid="controls.both_allow_revoke"
                  disabled={targetPaths.length === 0}
                  title={UI_STRINGS.tooltips.controlsBothAllowRevoke}
                  onClick={(): void => {
                    void onApplyCombined(targetPaths, "allow", "revoke", chosenSecs);
                  }}
                >
                  <Clock className="h-4 w-4" aria-hidden="true" />
                  <span>Temp Allow Internet + Remove Admin ({targetPaths.length})</span>
                </button>
              </>
            )}
          </div>
        </div>
      </div>

      {/* Section 2: Active Internet Rules & Admin Holders */}
      <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <strong className="text-sm font-semibold">
              2. Active Firewall Rules & Programs Running with Admin
            </strong>
            <div className="text-xs text-[var(--ui-muted)]">
              Review, pause, restore, or remove active blocks and background Admin tasks.
            </div>
          </div>

          <div
            className="inline-flex rounded-xl bg-[var(--ui-surface-2)] p-1"
            role="tablist"
            aria-label="Active controls feed filter"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeFeedTab === "all"}
              data-testid="controls.feed_all"
              title="Show both firewall rules and admin tasks"
              onClick={(): void => setActiveFeedTab("all")}
              className={
                activeFeedTab === "all"
                  ? "ui-btn-primary rounded-lg border-0 text-xs"
                  : "border-0 text-xs text-[var(--ui-muted)]"
              }
            >
              <span>All ({rules.length + (snapshot?.holders || []).length})</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeFeedTab === "firewall"}
              data-testid="controls.feed_firewall"
              title="Show only Windows Firewall app rules"
              onClick={(): void => setActiveFeedTab("firewall")}
              className={
                activeFeedTab === "firewall"
                  ? "ui-btn-primary rounded-lg border-0 text-xs"
                  : "border-0 text-xs text-[var(--ui-muted)]"
              }
            >
              <span>Internet Rules ({rules.length})</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeFeedTab === "admin"}
              data-testid="controls.feed_admin"
              title="Show only running apps and tasks holding Admin"
              onClick={(): void => setActiveFeedTab("admin")}
              className={
                activeFeedTab === "admin"
                  ? "ui-btn-primary rounded-lg border-0 text-xs"
                  : "border-0 text-xs text-[var(--ui-muted)]"
              }
            >
              <span>Admin Tasks ({(snapshot?.holders || []).length})</span>
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-48 flex-1">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--ui-muted)]"
              aria-hidden="true"
            />
            <input
              id="controls.feed_search"
              data-testid="controls.feed_search"
              type="search"
              value={feedSearch}
              aria-label="Filter active rules and admin tasks"
              title={UI_STRINGS.tooltips.netRuleSearch}
              placeholder="Search active rules or elevated tasks..."
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setFeedSearch(ev.target.value)}
              className="vg-search-input w-full"
            />
          </div>
          {activeFeedTab !== "admin" && (
            <select
              id="controls.rule_filter"
              data-testid="controls.rule_filter"
              aria-label="Show firewall rule type"
              title={UI_STRINGS.tooltips.netRuleFilter}
              value={ruleFilter}
              onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void =>
                setRuleFilter(ev.target.value as "all" | "block" | "timed")
              }
            >
              <option value="block">Blocked apps ({rules.filter((r) => r.action === "block").length})</option>
              <option value="timed">Timed & VibeGuard ({timedNetCount})</option>
              <option value="all">All firewall rules ({rules.length})</option>
            </select>
          )}
        </div>

        {activeFeedTab !== "admin" && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <strong className="text-xs font-semibold text-[var(--ui-muted)]">
                Internet Firewall Rules ({filteredRules.length})
              </strong>
              {filteredRules.length > 0 && (
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <button
                    type="button"
                    data-testid="net.select_all_rules"
                    title={UI_STRINGS.tooltips.netSelectAllRules}
                    onClick={selectAllRules}
                  >
                    <span>Select all ({filteredRules.length})</span>
                  </button>
                  <button
                    type="button"
                    data-testid="net.clear_rule_selection"
                    disabled={selectedRules.size === 0}
                    title={UI_STRINGS.tooltips.clearSelection}
                    onClick={clearRuleSelection}
                  >
                    <span>Clear selection ({selectedRules.size})</span>
                  </button>
                  <button
                    type="button"
                    data-testid="net.batch_enable"
                    disabled={selectedRules.size === 0}
                    title={UI_STRINGS.tooltips.netBatchRuleEnable}
                    onClick={(): void => {
                      void onBatchMutateRules(Array.from(selectedRules), "enable");
                    }}
                  >
                    <span>Enable ({selectedRules.size})</span>
                  </button>
                  <button
                    type="button"
                    data-testid="net.batch_disable"
                    disabled={selectedRules.size === 0}
                    title={UI_STRINGS.tooltips.netBatchRuleDisable}
                    onClick={(): void => {
                      void onBatchMutateRules(Array.from(selectedRules), "disable");
                    }}
                  >
                    <span>Pause ({selectedRules.size})</span>
                  </button>
                  <button
                    type="button"
                    data-testid="net.batch_remove"
                    className="ui-btn-danger"
                    disabled={selectedRules.size === 0}
                    title={UI_STRINGS.tooltips.netBatchRuleRemove}
                    onClick={(): void => {
                      void onBatchMutateRules(Array.from(selectedRules), "remove");
                    }}
                  >
                    <span>Delete ({selectedRules.size})</span>
                  </button>
                </div>
              )}
            </div>

            {filteredRules.length === 0 ? (
              <p className="text-xs text-[var(--ui-muted)] ui-selectable-text">
                No matching internet firewall rules.
              </p>
            ) : (
              <div className="divide-y divide-[var(--ui-border)] rounded-xl border border-[var(--ui-border)] px-3">
                {filteredRules.slice(0, 120).map((rule) => (
                  <div
                    key={`${rule.source}-${rule.rule_name}`}
                    className="flex flex-wrap items-center justify-between gap-3 py-2.5"
                  >
                    <div className="flex min-w-0 flex-1 items-start gap-2.5">
                      <label className="vg-check-target" title={`Select ${rule.display_name || rule.rule_name}`}>
                        <input
                          type="checkbox"
                          data-testid="net.rule_checkbox"
                          checked={selectedRules.has(rule.rule_name)}
                          aria-label={`Select firewall rule ${rule.display_name || rule.rule_name}`}
                          title={`Select rule ${rule.display_name || rule.rule_name}`}
                          onChange={(): void => {
                            setSelectedRules((prev) => {
                              const next = new Set(prev);
                              if (next.has(rule.rule_name)) {
                                next.delete(rule.rule_name);
                              } else {
                                next.add(rule.rule_name);
                              }
                              return next;
                            });
                          }}
                        />
                      </label>
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <strong className="text-sm">{rule.display_name || rule.rule_name}</strong>
                          <span
                            className="rounded-md px-2 py-0.5 text-xs font-semibold"
                            style={{
                              backgroundColor:
                                rule.action === "block" ? "var(--ui-danger-soft)" : "var(--ui-success-soft)",
                              color: rule.action === "block" ? "var(--ui-danger)" : "var(--ui-success)",
                            }}
                          >
                            {rule.action === "block" ? "Blocked" : "Allowed"} ({rule.direction})
                          </span>
                          <span className="rounded-md bg-[var(--ui-surface-2)] px-2 py-0.5 text-xs text-[var(--ui-muted)]">
                            {rule.enabled ? "Active" : "Paused"}
                          </span>
                          {rule.expires_at_unix && (
                            <span className="text-xs text-[var(--ui-muted)]">
                              Ends {new Date(rule.expires_at_unix * 1000).toLocaleTimeString()}
                            </span>
                          )}
                        </div>
                        {rule.program && (
                          <div className="vg-mono truncate text-xs text-[var(--ui-muted)] ui-selectable-text">
                            {rule.program}
                          </div>
                        )}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      {rule.action === "block" && rule.enabled && rule.program && (
                        <button
                          type="button"
                          data-testid="net.rule_temp_allow"
                          title={UI_STRINGS.tooltips.netTempAllow}
                          onClick={(): void => {
                            const prog = rule.program || "";
                            onChangeAppPath(prog);
                            void onApplyTempAllowBatch([prog], chosenSecs ?? 600);
                          }}
                        >
                          <Clock className="h-4 w-4" aria-hidden="true" />
                          <span>Temp Allow</span>
                        </button>
                      )}
                      {rule.temporary_kind !== "temporary_allow" && (
                        <button
                          type="button"
                          data-testid="net.toggle_rule"
                          title={UI_STRINGS.tooltips.netToggleRule}
                          onClick={(): void => {
                            void onToggleRule(rule.rule_name, !rule.enabled);
                          }}
                        >
                          <Power className="h-4 w-4" aria-hidden="true" />
                          <span>{rule.enabled ? "Pause" : "Turn On"}</span>
                        </button>
                      )}
                      <button
                        type="button"
                        data-testid="net.clear_rule"
                        className="ui-btn-danger"
                        title={UI_STRINGS.tooltips.netRemoveRule}
                        onClick={(): void => {
                          void onRemoveRule(rule.rule_name, rule.id);
                        }}
                      >
                        {rule.temporary_kind === "temporary_allow" ? (
                          <>
                            <ShieldOff className="h-4 w-4" aria-hidden="true" />
                            <span>Block Again</span>
                          </>
                        ) : (
                          <>
                            <Trash2 className="h-4 w-4" aria-hidden="true" />
                            <span>Delete</span>
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {activeFeedTab !== "firewall" && (
          <div className="space-y-3 border-t border-[var(--ui-border)] pt-4 first:border-t-0 first:pt-0">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <strong className="text-xs font-semibold text-[var(--ui-muted)]">
                Programs & Background Tasks Holding Admin ({filteredHolders.length})
              </strong>
              {selectableHolders.length > 0 && (
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <button
                    type="button"
                    data-testid="admin.select_all_holders"
                    title={UI_STRINGS.tooltips.adminSelectAllHolders}
                    onClick={selectAllHolders}
                  >
                    <span>Select all ({selectableHolders.length})</span>
                  </button>
                  <button
                    type="button"
                    data-testid="admin.clear_holder_selection"
                    disabled={selectedHolderIds.size === 0}
                    title={UI_STRINGS.tooltips.clearSelection}
                    onClick={clearHolderSelection}
                  >
                    <span>Clear selection ({selectedHolderIds.size})</span>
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
                      void onRevokeBatch(chosen, chosenSecs);
                    }}
                  >
                    <ShieldOff className="h-4 w-4" aria-hidden="true" />
                    <span>Remove Admin Selected ({selectedHolderIds.size})</span>
                  </button>
                </div>
              )}
            </div>

            {filteredHolders.length === 0 ? (
              <p className="text-xs text-[var(--ui-muted)] ui-selectable-text">
                No matching elevated apps or background tasks found.
              </p>
            ) : (
              <div className="divide-y divide-[var(--ui-border)] rounded-xl border border-[var(--ui-border)] px-3">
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
                              onChange={(): void => {
                                setSelectedHolderIds((prev) => {
                                  const next = new Set(prev);
                                  if (next.has(holder.id)) {
                                    next.delete(holder.id);
                                  } else {
                                    next.add(holder.id);
                                  }
                                  return next;
                                });
                              }}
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
                                  void onRevokeHolder(holder, chosenSecs ?? 3600);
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
        )}
      </div>
    </div>
  );
}
