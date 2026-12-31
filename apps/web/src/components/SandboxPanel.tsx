import React, { useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  FolderSearch,
  Layers,
  Lock,
  Play,
  Plus,
  Search,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { normalizeExeKey } from "../lib/pathNorm";
import { SANDBOX_STRENGTH_LABELS, UI_STRINGS } from "../strings";
import type {
  AppDiscoveryTier,
  InstalledAppCandidate,
  SandboxAppRule,
  SandboxInfo,
} from "../types";
import { AppTierSelect } from "./AppTierSelect";
import {
  ExpandMorph,
  InfoGuideButton,
  RubberBandScroll,
  WheelSafeNumberInput,
  useConfirmPulse,
} from "./MotionPrimitives";

type SandboxStatusFilter = "all" | "sandboxed_any" | "permanent_exe" | "shortcut_only" | "unsandboxed";
type SandboxBucket = "permanent_exe" | "shortcut_only" | "unsandboxed";

const SANDBOX_BUCKET_ORDER: SandboxBucket[] = ["permanent_exe", "shortcut_only", "unsandboxed"];

const SANDBOX_BUCKET_META: Record<SandboxBucket, { label: string; bg: string; fg: string }> = {
  permanent_exe: {
    label: "Normal .EXE Permanently Wrapped",
    bg: "var(--ui-success-soft)",
    fg: "var(--ui-success)",
  },
  shortcut_only: {
    label: "Safe Shortcut Wrapper Ready",
    bg: "var(--ui-accent-soft)",
    fg: "var(--ui-accent)",
  },
  unsandboxed: {
    label: "Not Sandboxed Yet",
    bg: "var(--ui-surface-2)",
    fg: "var(--ui-muted)",
  },
};

export function SandboxPanel({
  sandboxInfo,
  installedApps,
  appTier,
  tierCounts,
  onChangeAppTier,
  sandboxApps,
  sandboxExe,
  onChangeExe,
  sandboxGroupName,
  onChangeGroupName,
  sandboxPreset,
  onChangePreset,
  allowNet,
  onChangeAllowNet,
  allowCameraMic,
  onChangeAllowCameraMic,
  allowClipboard,
  onChangeAllowClipboard,
  allowChild,
  onChangeAllowChild,
  allowDevices,
  onChangeAllowDevices,
  sharedFolder,
  onChangeSharedFolder,
  createShortcut,
  onChangeCreateShortcut,
  tryIfeo,
  onChangeTryIfeo,
  memoryMb,
  onChangeMemoryMb,
  timeLimitSecs,
  onChangeTimeLimitSecs,
  onBrowseExe,
  onLaunchOnce,
  onSaveGroup,
  onLaunchRule,
  onRemoveRule,
}: {
  sandboxInfo: SandboxInfo | null;
  installedApps: InstalledAppCandidate[];
  appTier: AppDiscoveryTier;
  tierCounts: Record<AppDiscoveryTier, number>;
  onChangeAppTier: (next: AppDiscoveryTier) => void;
  sandboxApps: SandboxAppRule[];
  sandboxExe: string;
  onChangeExe: (val: string) => void;
  sandboxGroupName: string;
  onChangeGroupName: (val: string) => void;
  sandboxPreset: string;
  onChangePreset: (val: string) => void;
  allowNet: boolean;
  onChangeAllowNet: (val: boolean) => void;
  allowCameraMic: boolean;
  onChangeAllowCameraMic: (val: boolean) => void;
  allowClipboard: boolean;
  onChangeAllowClipboard: (val: boolean) => void;
  allowChild: boolean;
  onChangeAllowChild: (val: boolean) => void;
  allowDevices: boolean;
  onChangeAllowDevices: (val: boolean) => void;
  sharedFolder: string;
  onChangeSharedFolder: (val: string) => void;
  createShortcut: boolean;
  onChangeCreateShortcut: (val: boolean) => void;
  tryIfeo: boolean;
  onChangeTryIfeo: (val: boolean) => void;
  memoryMb: number;
  onChangeMemoryMb: (val: number) => void;
  timeLimitSecs: number;
  onChangeTimeLimitSecs: (val: number) => void;
  onBrowseExe: () => Promise<void>;
  onLaunchOnce: () => Promise<void>;
  onSaveGroup: (targets: Array<{ app_name: string; executable_path: string }>) => Promise<void>;
  onLaunchRule: (rule: SandboxAppRule) => Promise<void>;
  onRemoveRule: (rule: SandboxAppRule) => Promise<void>;
}): React.ReactElement {
  const [appSearch, setAppSearch] = useState<string>("");
  const [statusFilter, setStatusFilter] = useState<SandboxStatusFilter>("all");
  const [groupedApps, setGroupedApps] = useState<boolean>(true);
  const [expandedBuckets, setExpandedBuckets] = useState<Record<SandboxBucket, boolean>>({
    permanent_exe: true,
    shortcut_only: true,
    unsandboxed: true,
  });
  const [rulesSearch, setRulesSearch] = useState<string>("");
  const [rulesFilter, setRulesFilter] = useState<
    "all" | "permanent_exe" | "shortcut_only" | "net_blocked" | "net_allowed"
  >("all");
  const [groupRulesBySimilarity, setGroupRulesBySimilarity] = useState<boolean>(false);
  const [selectedPrograms, setSelectedPrograms] = useState<Set<string>>(new Set());
  const { pulseProps, triggerPulse } = useConfirmPulse();

  const strengthMeta =
    SANDBOX_STRENGTH_LABELS[sandboxInfo?.strength || "app_container_restricted"] ||
    SANDBOX_STRENGTH_LABELS.app_container_restricted;

  const sandboxByNormExe = useMemo(() => {
    const map = new Map<string, SandboxAppRule>();
    for (const rule of sandboxApps) {
      const key = normalizeExeKey(rule.executable_path);
      if (key) {
        map.set(key, rule);
      }
    }
    return map;
  }, [sandboxApps]);

  const bucketForApp = useMemo(() => {
    return (app: InstalledAppCandidate): SandboxBucket => {
      const rule = sandboxByNormExe.get(normalizeExeKey(app.executable_path));
      if (!rule) {
        return "unsandboxed";
      }
      return rule.ifeo_intercept_enabled ? "permanent_exe" : "shortcut_only";
    };
  }, [sandboxByNormExe]);

  const appBucketCounts = useMemo(() => {
    const tally: Record<SandboxBucket, number> = {
      permanent_exe: 0,
      shortcut_only: 0,
      unsandboxed: 0,
    };
    for (const app of installedApps) {
      tally[bucketForApp(app)] += 1;
    }
    return tally;
  }, [installedApps, bucketForApp]);

  const matchingApps = useMemo(() => {
    const q = appSearch.trim().toLowerCase();
    return installedApps.filter((a) => {
      if (q) {
        const hay = `${a.name} ${a.executable_path}`.toLowerCase();
        if (!hay.includes(q)) {
          return false;
        }
      }
      const bucket = bucketForApp(a);
      switch (statusFilter) {
        case "sandboxed_any":
          return bucket !== "unsandboxed";
        case "permanent_exe":
          return bucket === "permanent_exe";
        case "shortcut_only":
          return bucket === "shortcut_only";
        case "unsandboxed":
          return bucket === "unsandboxed";
        case "all":
          return true;
      }
    });
  }, [installedApps, appSearch, statusFilter, bucketForApp]);

  const selectAllVisible = (): void => {
    setSelectedPrograms((prev) => {
      const next = new Set(prev);
      for (const app of matchingApps) {
        next.add(app.executable_path);
      }
      return next;
    });
  };

  const clearSelection = (): void => {
    setSelectedPrograms(new Set());
  };

  const toggleOneApp = (exePath: string): void => {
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

  const combinedTargets = useMemo(() => {
    const out: Array<{ app_name: string; executable_path: string }> = [];
    for (const app of installedApps) {
      if (selectedPrograms.has(app.executable_path)) {
        out.push({ app_name: app.name, executable_path: app.executable_path });
      }
    }
    const manual = sandboxExe.trim();
    if (manual && !out.some((item) => item.executable_path === manual)) {
      const parts = manual.split(/[/\\]/);
      const stem = (parts[parts.length - 1] || "App").replace(/\.[^.]+$/, "");
      out.unshift({ app_name: stem || "App", executable_path: manual });
    }
    return out;
  }, [installedApps, selectedPrograms, sandboxExe]);

  const filteredSavedRules = useMemo(() => {
    const q = rulesSearch.trim().toLowerCase();
    return sandboxApps.filter((rule) => {
      if (q) {
        const hay = `${rule.app_name} ${rule.group_name || ""} ${rule.executable_path} ${rule.preset}`.toLowerCase();
        if (!hay.includes(q)) {
          return false;
        }
      }
      switch (rulesFilter) {
        case "permanent_exe":
          return rule.ifeo_intercept_enabled;
        case "shortcut_only":
          return !rule.ifeo_intercept_enabled;
        case "net_blocked":
          return !rule.allow_network;
        case "net_allowed":
          return rule.allow_network;
        case "all":
          return true;
      }
    });
  }, [sandboxApps, rulesSearch, rulesFilter]);

  const groupedSavedRules = useMemo(() => {
    const map = new Map<string, SandboxAppRule[]>();
    for (const rule of filteredSavedRules) {
      const key = groupRulesBySimilarity
        ? `${rule.allow_network ? "Internet Allowed" : "Internet Blocked"} | ${rule.ifeo_intercept_enabled ? "Normal .EXE Wrapped" : "Shortcut Wrapper"} | ${rule.memory_limit_mb} MB`
        : rule.group_name?.trim() || rule.app_name;
      const list = map.get(key) || [];
      list.push(rule);
      map.set(key, list);
    }
    return Array.from(map.entries());
  }, [filteredSavedRules, groupRulesBySimilarity]);

  const renderAppRow = (app: InstalledAppCandidate): React.ReactElement => {
    const checked = selectedPrograms.has(app.executable_path);
    const existingRule = sandboxByNormExe.get(normalizeExeKey(app.executable_path));
    return (
      <label
        key={app.executable_path}
        className="flex cursor-pointer items-center gap-3 px-3 py-2 text-xs hover:bg-[var(--ui-surface-2)]"
      >
        <input
          type="checkbox"
          data-testid="sandbox.program_checkbox"
          checked={checked}
          aria-label={`Add ${app.name} to sandbox rule`}
          title={`Include or exclude ${app.name} from this sandbox group`}
          onChange={(): void => toggleOneApp(app.executable_path)}
          className="h-5 w-5 shrink-0"
        />
        <div className="min-w-0 flex-1 space-y-0.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-medium text-[var(--ui-text)]">{app.name}</span>
            {existingRule && (
              <span
                className="rounded-md px-1.5 py-0.5 text-xs font-semibold"
                style={{
                  backgroundColor: existingRule.ifeo_intercept_enabled
                    ? "var(--ui-success-soft)"
                    : "var(--ui-accent-soft)",
                  color: existingRule.ifeo_intercept_enabled
                    ? "var(--ui-success)"
                    : "var(--ui-accent)",
                }}
              >
                {existingRule.ifeo_intercept_enabled
                  ? `Wrapped (${existingRule.group_name || existingRule.app_name})`
                  : `Shortcut (${existingRule.group_name || existingRule.app_name})`}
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

  const applyPreset = (preset: string): void => {
    onChangePreset(preset);
    if (preset === "strict_offline") {
      onChangeAllowNet(false);
      onChangeAllowCameraMic(false);
      onChangeAllowClipboard(false);
      onChangeAllowChild(false);
      onChangeAllowDevices(false);
      onChangeMemoryMb(512);
      onChangeTimeLimitSecs(0);
    } else if (preset === "build_repo") {
      onChangeAllowNet(false);
      onChangeAllowCameraMic(false);
      onChangeAllowClipboard(false);
      onChangeAllowChild(true);
      onChangeAllowDevices(false);
      onChangeMemoryMb(2048);
      onChangeTimeLimitSecs(900);
    } else {
      onChangeAllowNet(true);
      onChangeAllowCameraMic(false);
      onChangeAllowClipboard(true);
      onChangeAllowChild(true);
      onChangeAllowDevices(false);
      onChangeMemoryMb(1024);
      onChangeTimeLimitSecs(1800);
    }
  };

  return (
    <div className="space-y-6">
      <InfoGuideButton guide={UI_STRINGS.pageGuides.sandbox} id="sandbox.info_toggle" />

      <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-4 space-y-1.5">
        <div className="flex items-center gap-2 text-sm">
          <Lock className="h-4 w-4 text-[var(--ui-accent)]" aria-hidden="true" />
          <strong>{strengthMeta.title}</strong>
        </div>
        <p className="m-0 text-xs text-[var(--ui-muted)] ui-selectable-text">{strengthMeta.detail}</p>
      </div>

      <form
        {...pulseProps}
        onSubmit={(ev: React.FormEvent<HTMLFormElement>): void => {
          ev.preventDefault();
          void onLaunchOnce().then(() => triggerPulse());
        }}
        className={`${pulseProps.className} rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-5`}
      >
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <strong className="text-sm font-semibold">
              Step 1: Pick One or Many Programs to Put Inside This Sandbox ({installedApps.length} shown)
            </strong>
            <AppTierSelect
              tier={appTier}
              counts={tierCounts}
              onChangeTier={onChangeAppTier}
              id="sandbox.tier_select"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-52 flex-1">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--ui-muted)]"
                aria-hidden="true"
              />
              <input
                id="sandbox.app_search"
                data-testid="sandbox.app_search"
                type="search"
                value={appSearch}
                aria-label="Search installed programs to sandbox"
                title={UI_STRINGS.tooltips.sandboxAppSearch}
                placeholder="Search installed programs..."
                onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setAppSearch(ev.target.value)}
                className="vg-search-input w-full"
              />
            </div>
            <select
              id="sandbox.status_filter"
              data-testid="sandbox.status_filter"
              aria-label="Filter programs by sandbox status"
              title={UI_STRINGS.tooltips.sandboxStatusFilter}
              value={statusFilter}
              onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void =>
                setStatusFilter(ev.target.value as SandboxStatusFilter)
              }
            >
              <option value="all">All apps ({installedApps.length})</option>
              <option value="sandboxed_any">
                Already sandboxed ({appBucketCounts.permanent_exe + appBucketCounts.shortcut_only})
              </option>
              <option value="permanent_exe">
                Permanent .EXE wrapped ({appBucketCounts.permanent_exe})
              </option>
              <option value="shortcut_only">
                Shortcut wrapper only ({appBucketCounts.shortcut_only})
              </option>
              <option value="unsandboxed">Not sandboxed yet ({appBucketCounts.unsandboxed})</option>
            </select>
            <button
              type="button"
              data-testid="sandbox.group_toggle"
              title={UI_STRINGS.tooltips.sandboxGroupToggle}
              onClick={(): void => setGroupedApps((prev) => !prev)}
            >
              <Layers className="h-4 w-4" aria-hidden="true" />
              <span>{groupedApps ? "Flat list" : "Group by status"}</span>
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              data-testid="sandbox.select_all_apps"
              disabled={matchingApps.length === 0}
              title={UI_STRINGS.tooltips.sandboxSelectAllApps}
              onClick={selectAllVisible}
            >
              <span>Select all ({matchingApps.length})</span>
            </button>
            <button
              type="button"
              data-testid="sandbox.clear_selection"
              disabled={selectedPrograms.size === 0}
              title={UI_STRINGS.tooltips.clearSelection}
              onClick={clearSelection}
            >
              <span>Clear selection ({selectedPrograms.size})</span>
            </button>
          </div>

          {matchingApps.length === 0 ? (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface-2)]/30 p-3 text-xs">
              <span className="text-[var(--ui-muted)]">No programs matched your sandbox filter.</span>
              <button
                type="button"
                data-testid="sandbox.reset_filters"
                title="Reset sandbox app filters"
                onClick={(): void => {
                  setAppSearch("");
                  setStatusFilter("all");
                }}
              >
                <span>Reset filters</span>
              </button>
            </div>
          ) : groupedApps ? (
            <RubberBandScroll className="max-h-60 space-y-2 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface-2)]/20 p-2">
              {SANDBOX_BUCKET_ORDER.map((bucket) => {
                const items = matchingApps.filter((app) => bucketForApp(app) === bucket);
                if (items.length === 0) {
                  return null;
                }
                const meta = SANDBOX_BUCKET_META[bucket];
                const isOpen = expandedBuckets[bucket];
                return (
                  <div
                    key={bucket}
                    className="overflow-hidden rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface)]"
                  >
                    <button
                      type="button"
                      data-testid="sandbox.group_header"
                      data-bucket={bucket}
                      aria-expanded={isOpen}
                      title={`Expand or collapse ${meta.label}`}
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
                        {items.map((app) => renderAppRow(app))}
                      </div>
                    </ExpandMorph>
                  </div>
                );
              })}
            </RubberBandScroll>
          ) : (
            <RubberBandScroll className="max-h-48 divide-y divide-[var(--ui-border)] rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface-2)]/30">
              {matchingApps.map((app) => renderAppRow(app))}
            </RubberBandScroll>
          )}

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <input
              id="sandbox.exe_input"
              data-testid="sandbox.exe_input"
              aria-label="Or enter a program executable path"
              title={UI_STRINGS.tooltips.sandboxExeInput}
              placeholder="Or paste/browse any .exe file path..."
              value={sandboxExe}
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => onChangeExe(ev.target.value)}
              className="min-w-56 flex-1"
            />
            <button
              type="button"
              data-testid="sandbox.browse_btn"
              title={UI_STRINGS.tooltips.sandboxBrowse}
              onClick={(): void => {
                void onBrowseExe();
              }}
            >
              <FolderSearch className="h-4 w-4" aria-hidden="true" />
              <span>Browse .exe...</span>
            </button>
          </div>
        </div>

        <div className="space-y-3 border-t border-[var(--ui-border)] pt-4">
          <strong className="text-sm font-semibold">Step 2: Choose Safety Preset & Customize Rules</strong>
          <div className="grid gap-3 md:grid-cols-2">
            <div className="space-y-1">
              <label htmlFor="sandbox.app_name" className="block text-xs font-medium text-[var(--ui-muted)]">
                Sandbox Rule Name (helps group multiple apps together)
              </label>
              <input
                id="sandbox.app_name"
                data-testid="sandbox.app_name"
                title={UI_STRINGS.tooltips.sandboxRuleName}
                placeholder="Example: Downloaded Tools or Test Apps"
                value={sandboxGroupName}
                onChange={(ev: React.ChangeEvent<HTMLInputElement>): void =>
                  onChangeGroupName(ev.target.value)
                }
                className="w-full"
              />
            </div>

            <div className="space-y-1">
              <label
                htmlFor="sandbox.preset_select"
                className="block text-xs font-medium text-[var(--ui-muted)]"
              >
                Starting Safety Preset
              </label>
              <select
                id="sandbox.preset_select"
                data-testid="sandbox.preset_select"
                title={UI_STRINGS.tooltips.sandboxPresetSelect}
                value={sandboxPreset}
                onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void => applyPreset(ev.target.value)}
                className="w-full"
              >
                <option value="strict_offline">Strict Safe Mode (No Internet, No timer, 512 MB)</option>
                <option value="build_repo">Developer / Build Mode (Allows tools, 15 min, 2 GB)</option>
                <option value="browser_document">Browser / Document Viewer (Allows Internet, 30 min)</option>
              </select>
            </div>
          </div>

          <div className="grid gap-3 md:grid-cols-2">
            <div className="space-y-1 rounded-xl border border-[var(--ui-border)] p-3">
              <label htmlFor="sandbox.time_limit" className="block text-xs font-semibold">
                Auto-Close Timer (seconds)
              </label>
              <WheelSafeNumberInput
                id="sandbox.time_limit"
                ariaLabel="Auto-close time limit in seconds"
                tooltip={UI_STRINGS.tooltips.sandboxTimeLimit}
                value={timeLimitSecs}
                min={0}
                max={86400}
                step={30}
                onChange={onChangeTimeLimitSecs}
              />
              <div className="text-xs text-[var(--ui-muted)]">
                Closes the program automatically when time runs out (0 = no time limit, stays open).
              </div>
            </div>

            <div className="space-y-1 rounded-xl border border-[var(--ui-border)] p-3">
              <label htmlFor="sandbox.memory_limit" className="block text-xs font-semibold">
                Memory Limit (MB of RAM)
              </label>
              <WheelSafeNumberInput
                id="sandbox.memory_limit"
                ariaLabel="Memory limit in megabytes"
                tooltip={UI_STRINGS.tooltips.sandboxMemoryLimit}
                value={memoryMb}
                min={64}
                max={32768}
                step={64}
                onChange={onChangeMemoryMb}
              />
              <div className="text-xs text-[var(--ui-muted)]">
                Caps how much RAM the program can use so a runaway app cannot freeze your PC (512 MB = 0.5 GB).
              </div>
            </div>
          </div>

          <div className="grid gap-2.5 sm:grid-cols-2 text-xs">
            <div className="flex items-start gap-2.5 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-success-soft)]/50 p-3">
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-[var(--ui-success)]" aria-hidden="true" />
              <div>
                <strong>Admin Rights: Always Blocked</strong>
                <div className="text-[var(--ui-muted)]">
                  Programs in this sandbox can never run as Administrator or change system settings.
                </div>
              </div>
            </div>

            <label
              className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-[var(--ui-border)] p-3"
              title={UI_STRINGS.tooltips.sandboxAllowNet}
            >
              <input
                id="sandbox.allow_net"
                data-testid="sandbox.allow_net"
                type="checkbox"
                title={UI_STRINGS.tooltips.sandboxAllowNet}
                checked={allowNet}
                onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => onChangeAllowNet(ev.target.checked)}
                className="mt-0.5 h-5 w-5 shrink-0"
              />
              <div>
                <strong>Allow Internet Access</strong>
                <div className="text-[var(--ui-muted)]">
                  Leave unchecked to block all outbound internet connections while sandboxed.
                </div>
              </div>
            </label>

            <label
              className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-[var(--ui-border)] p-3"
              title={UI_STRINGS.tooltips.sandboxAllowChild}
            >
              <input
                id="sandbox.allow_child"
                data-testid="sandbox.allow_child"
                type="checkbox"
                title={UI_STRINGS.tooltips.sandboxAllowChild}
                checked={allowChild}
                onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => onChangeAllowChild(ev.target.checked)}
                className="mt-0.5 h-5 w-5 shrink-0"
              />
              <div>
                <strong>Allow Opening Other Programs</strong>
                <div className="text-[var(--ui-muted)]">
                  Leave unchecked to prevent launching hidden PowerShell, Command Prompt, or extra apps.
                </div>
              </div>
            </label>

            <label
              className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-[var(--ui-border)] p-3"
              title={UI_STRINGS.tooltips.sandboxAllowClipboard}
            >
              <input
                id="sandbox.allow_clipboard"
                data-testid="sandbox.allow_clipboard"
                type="checkbox"
                title={UI_STRINGS.tooltips.sandboxAllowClipboard}
                checked={allowClipboard}
                onChange={(ev: React.ChangeEvent<HTMLInputElement>): void =>
                  onChangeAllowClipboard(ev.target.checked)
                }
                className="mt-0.5 h-5 w-5 shrink-0"
              />
              <div>
                <strong>Allow Copy / Paste Clipboard</strong>
                <div className="text-xs text-[var(--ui-muted)]">
                  Leave unchecked so the program cannot silently read passwords or text you copied.
                </div>
              </div>
            </label>

            <label
              className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-[var(--ui-border)] p-3"
              title={UI_STRINGS.tooltips.sandboxAllowCameraMic}
            >
              <input
                id="sandbox.allow_camera_mic"
                data-testid="sandbox.allow_camera_mic"
                type="checkbox"
                title={UI_STRINGS.tooltips.sandboxAllowCameraMic}
                checked={allowCameraMic}
                onChange={(ev: React.ChangeEvent<HTMLInputElement>): void =>
                  onChangeAllowCameraMic(ev.target.checked)
                }
                className="mt-0.5 h-5 w-5 shrink-0"
              />
              <div>
                <strong>Allow Camera & Microphone</strong>
                <div className="text-[var(--ui-muted)]">
                  Leave unchecked to restrict camera or microphone capture inside this sandbox policy.
                </div>
              </div>
            </label>

            <label
              className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-[var(--ui-border)] p-3"
              title={UI_STRINGS.tooltips.sandboxAllowDevices}
            >
              <input
                id="sandbox.allow_devices"
                data-testid="sandbox.allow_devices"
                type="checkbox"
                title={UI_STRINGS.tooltips.sandboxAllowDevices}
                checked={allowDevices}
                onChange={(ev: React.ChangeEvent<HTMLInputElement>): void =>
                  onChangeAllowDevices(ev.target.checked)
                }
                className="mt-0.5 h-5 w-5 shrink-0"
              />
              <div>
                <strong>Allow Removable USB & Hardware</strong>
                <div className="text-[var(--ui-muted)]">
                  Leave unchecked to keep USB drives and peripherals restricted by the sandbox policy.
                </div>
              </div>
            </label>
          </div>

          <div className="space-y-1">
            <label htmlFor="sandbox.shared_folder" className="block text-xs font-medium text-[var(--ui-muted)]">
              Starting Working Folder (optional; leave empty to keep away from personal folders)
            </label>
            <input
              id="sandbox.shared_folder"
              data-testid="sandbox.shared_folder"
              title={UI_STRINGS.tooltips.sandboxSharedFolder}
              placeholder="Optional folder path (e.g. SandboxWork)"
              value={sharedFolder}
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void =>
                onChangeSharedFolder(ev.target.value)
              }
              className="w-full"
            />
          </div>
        </div>

        <div className="space-y-3 border-t border-[var(--ui-border)] pt-4">
          <strong className="text-sm font-semibold">Step 3: How Should This Sandbox Run?</strong>
          <div className="grid gap-2.5 sm:grid-cols-2 text-xs">
            <label
              className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-[var(--ui-border)] p-3"
              title={UI_STRINGS.tooltips.sandboxTryIfeo}
            >
              <input
                id="sandbox.try_ifeo"
                data-testid="sandbox.try_ifeo"
                type="checkbox"
                title={UI_STRINGS.tooltips.sandboxTryIfeo}
                checked={tryIfeo}
                onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => onChangeTryIfeo(ev.target.checked)}
                className="mt-0.5 h-5 w-5 shrink-0"
              />
              <div>
                <strong>Always Sandbox When You Open Its Normal .EXE</strong>
                <div className="text-xs text-[var(--ui-muted)]">
                  Permanently wraps the original program so double-clicking it anywhere in Windows automatically starts it inside this sandbox (blocks Admin & Internet automatically).
                </div>
              </div>
            </label>

            <label
              className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-[var(--ui-border)] p-3"
              title={UI_STRINGS.tooltips.sandboxCreateShortcut}
            >
              <input
                id="sandbox.create_shortcut"
                data-testid="sandbox.create_shortcut"
                type="checkbox"
                title={UI_STRINGS.tooltips.sandboxCreateShortcut}
                checked={createShortcut}
                onChange={(ev: React.ChangeEvent<HTMLInputElement>): void =>
                  onChangeCreateShortcut(ev.target.checked)
                }
                className="mt-0.5 h-5 w-5 shrink-0"
              />
              <div>
                <strong>Create Desktop &ldquo;(Sandboxed)&rdquo; Shortcut</strong>
                <div className="text-[var(--ui-muted)]">
                  Adds a safe Desktop shortcut that always launches the app using these rules without changing system registry keys.
                </div>
              </div>
            </label>
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <button
              type="button"
              data-testid="sandbox.save_rule_btn"
              className="ui-btn-primary"
              disabled={combinedTargets.length === 0}
              title={UI_STRINGS.tooltips.sandboxSaveGroup}
              onClick={(): void => {
                void onSaveGroup(combinedTargets);
              }}
            >
              <Plus className="h-4 w-4" aria-hidden="true" />
              <span>
                Save Always-Sandbox Rules ({combinedTargets.length}{" "}
                {combinedTargets.length === 1 ? "app" : "apps"})
              </span>
            </button>

            <button
              type="submit"
              data-testid="sandbox.launch_btn"
              disabled={!sandboxExe.trim() && combinedTargets.length === 0}
              title={UI_STRINGS.tooltips.sandboxLaunch}
            >
              <Play className="h-4 w-4" aria-hidden="true" />
              <span>Test Run Once Right Now</span>
            </button>
          </div>
        </div>
      </form>

      <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <strong className="text-sm font-semibold">
            Saved Always-Sandbox Rules ({sandboxApps.length} wrapped programs across {groupedSavedRules.length}{" "}
            {groupedSavedRules.length === 1 ? "group" : "groups"})
          </strong>
          {sandboxApps.length > 0 && (
            <button
              type="button"
              data-testid="sandbox.rules_group_toggle"
              title={UI_STRINGS.tooltips.sandboxRulesGroupToggle}
              onClick={(): void => setGroupRulesBySimilarity((prev) => !prev)}
            >
              <Layers className="h-4 w-4" aria-hidden="true" />
              <span>{groupRulesBySimilarity ? "Group by rule name" : "Group by rule similarity"}</span>
            </button>
          )}
        </div>

        {sandboxApps.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-48 flex-1">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--ui-muted)]"
                aria-hidden="true"
              />
              <input
                id="sandbox.rules_search"
                data-testid="sandbox.rules_search"
                type="search"
                value={rulesSearch}
                aria-label="Search saved sandbox rules"
                title={UI_STRINGS.tooltips.sandboxRulesSearch}
                placeholder="Search saved sandbox groups or apps..."
                onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setRulesSearch(ev.target.value)}
                className="vg-search-input w-full"
              />
            </div>
            <select
              id="sandbox.rules_filter"
              data-testid="sandbox.rules_filter"
              aria-label="Filter saved sandbox rules"
              title={UI_STRINGS.tooltips.sandboxRulesFilter}
              value={rulesFilter}
              onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void =>
                setRulesFilter(
                  ev.target.value as
                    | "all"
                    | "permanent_exe"
                    | "shortcut_only"
                    | "net_blocked"
                    | "net_allowed",
                )
              }
            >
              <option value="all">All rules ({sandboxApps.length})</option>
              <option value="permanent_exe">
                Normal .EXE wrapped ({sandboxApps.filter((r) => r.ifeo_intercept_enabled).length})
              </option>
              <option value="shortcut_only">
                Shortcut wrappers ({sandboxApps.filter((r) => !r.ifeo_intercept_enabled).length})
              </option>
              <option value="net_blocked">
                Internet blocked ({sandboxApps.filter((r) => !r.allow_network).length})
              </option>
              <option value="net_allowed">
                Internet allowed ({sandboxApps.filter((r) => r.allow_network).length})
              </option>
            </select>
          </div>
        )}

        {groupedSavedRules.length === 0 ? (
          <p className="text-sm text-[var(--ui-muted)] ui-selectable-text">
            No saved sandbox rules yet. Select one or more apps above to keep them permanently sandboxed.
          </p>
        ) : (
          <div className="space-y-4">
            {groupedSavedRules.map(([groupTitle, rules]) => (
              <div
                key={groupTitle}
                className="rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface-2)]/30 p-4 space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <strong className="text-sm">{groupTitle}</strong>
                    <div className="text-xs text-[var(--ui-muted)]">
                      {rules[0].allow_network ? "Internet allowed" : "Internet blocked"} | Admin always blocked |{" "}
                      {rules[0].allow_clipboard ? "Clipboard allowed" : "Clipboard blocked"} |{" "}
                      {rules[0].memory_limit_mb} MB RAM |{" "}
                      {rules[0].time_limit_secs ? `${rules[0].time_limit_secs}s timer` : "No time limit"}
                    </div>
                  </div>
                </div>

                <div className="divide-y divide-[var(--ui-border)]">
                  {rules.map((rule) => (
                    <div key={rule.id} className="flex flex-wrap items-center justify-between gap-3 py-2.5">
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <strong className="text-xs">{rule.app_name}</strong>
                          <span
                            className="rounded-md px-2 py-0.5 text-xs font-semibold"
                            style={{
                              backgroundColor: rule.ifeo_intercept_enabled
                                ? "var(--ui-success-soft)"
                                : "var(--ui-accent-soft)",
                              color: rule.ifeo_intercept_enabled ? "var(--ui-success)" : "var(--ui-accent)",
                            }}
                          >
                            {rule.ifeo_intercept_enabled
                              ? "Normal .EXE permanently wrapped"
                              : "Safe shortcut wrapper ready"}
                          </span>
                        </div>
                        <div className="vg-mono text-xs text-[var(--ui-muted)] ui-selectable-text">
                          {rule.executable_path}
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          data-testid="sandbox.rule_launch"
                          className="ui-btn-primary"
                          title={UI_STRINGS.tooltips.sandboxRunRule}
                          onClick={(): void => {
                            void onLaunchRule(rule);
                          }}
                        >
                          <Play className="h-4 w-4" aria-hidden="true" />
                          <span>Open Sandboxed</span>
                        </button>
                        <button
                          type="button"
                          data-testid="sandbox.rule_remove"
                          className="ui-btn-danger"
                          title={UI_STRINGS.tooltips.sandboxRemoveRule}
                          onClick={(): void => {
                            void onRemoveRule(rule);
                          }}
                        >
                          <Trash2 className="h-4 w-4" aria-hidden="true" />
                          <span>Remove</span>
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
