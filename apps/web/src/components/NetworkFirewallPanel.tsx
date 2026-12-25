import React, { useMemo, useState } from "react";
import {
  Clock,
  FolderSearch,
  Lock,
  Power,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Trash2,
  Unlock,
} from "lucide-react";
import { UI_STRINGS } from "../strings";
import type { AppDiscoveryTier, InstalledAppCandidate, SystemFirewallRule } from "../types";
import { AppTierSelect } from "./AppTierSelect";
import { DurationPicker, toDurationSeconds, type DurationUnit } from "./DurationPicker";
import { InfoGuideButton, RubberBandScroll } from "./MotionPrimitives";

export function NetworkFirewallPanel({
  appPath,
  onChangeAppPath,
  medium,
  onChangeMedium,
  installedApps,
  appTier,
  tierCounts,
  onChangeAppTier,
  rules,
  sessionUnlocked,
  onUnlockSession,
  onBrowseExe,
  onApplyCombined,
  onApplyBlockBatch,
  onApplyTempAllowBatch,
  onToggleRule,
  onBatchMutateRules,
  onRemoveRule,
  onRefreshRules,
  onPanicLockdown,
  onUndoAll,
}: {
  appPath: string;
  onChangeAppPath: (val: string) => void;
  medium: string;
  onChangeMedium: (val: string) => void;
  installedApps: InstalledAppCandidate[];
  appTier: AppDiscoveryTier;
  tierCounts: Record<AppDiscoveryTier, number>;
  onChangeAppTier: (next: AppDiscoveryTier) => void;
  rules: SystemFirewallRule[];
  sessionUnlocked: boolean;
  onUnlockSession: () => Promise<void>;
  onBrowseExe: () => Promise<void>;
  onApplyCombined: (
    appPaths: string[],
    networkAction: "none" | "block" | "allow",
    adminAction: "none" | "grant" | "revoke",
    durationSecs: number | null,
  ) => Promise<void>;
  onApplyBlockBatch: (appPaths: string[], secs: number | null) => Promise<void>;
  onApplyTempAllowBatch: (appPaths: string[], secs: number | null) => Promise<void>;
  onToggleRule: (ruleName: string, enable: boolean) => Promise<void>;
  onBatchMutateRules: (ruleNames: string[], mode: "enable" | "disable" | "remove") => Promise<void>;
  onRemoveRule: (ruleName: string, policyId: string) => Promise<void>;
  onRefreshRules: () => Promise<void>;
  onPanicLockdown: () => void;
  onUndoAll: () => Promise<void>;
}): React.ReactElement {
  const [appSearch, setAppSearch] = useState<string>("");
  const [selectedPrograms, setSelectedPrograms] = useState<Set<string>>(new Set());
  const [durationAmount, setDurationAmount] = useState<number>(10);
  const [durationUnit, setDurationUnit] = useState<DurationUnit>("minutes");
  const [simultaneousAdmin, setSimultaneousAdmin] = useState<"none" | "revoke" | "grant">("none");

  const [ruleSearch, setRuleSearch] = useState<string>("");
  const [ruleFilter, setRuleFilter] = useState<"all" | "block" | "timed">("block");
  const [selectedRules, setSelectedRules] = useState<Set<string>>(new Set());

  const matchingPrograms = useMemo(() => {
    const q = appSearch.trim().toLowerCase();
    return q
      ? installedApps.filter(
          (a) =>
            a.name.toLowerCase().includes(q) || a.executable_path.toLowerCase().includes(q),
        )
      : installedApps;
  }, [installedApps, appSearch]);

  const targetPaths = useMemo(() => {
    const list = Array.from(selectedPrograms);
    const manual = appPath.trim();
    if (manual && !list.includes(manual)) {
      list.unshift(manual);
    }
    return list;
  }, [selectedPrograms, appPath]);

  const allProgramsSelected =
    matchingPrograms.length > 0 &&
    matchingPrograms.every((app) => selectedPrograms.has(app.executable_path));

  const toggleAllPrograms = (): void => {
    const next = new Set(selectedPrograms);
    if (allProgramsSelected) {
      for (const app of matchingPrograms) {
        next.delete(app.executable_path);
      }
    } else {
      for (const app of matchingPrograms) {
        next.add(app.executable_path);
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

  const filteredRules = useMemo(() => {
    const q = ruleSearch.trim().toLowerCase();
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
  }, [rules, ruleFilter, ruleSearch]);

  const allFilteredRulesSelected =
    filteredRules.length > 0 &&
    filteredRules.every((r) => selectedRules.has(r.rule_name));

  const toggleAllRules = (): void => {
    const next = new Set(selectedRules);
    if (allFilteredRulesSelected) {
      for (const r of filteredRules) {
        next.delete(r.rule_name);
      }
    } else {
      for (const r of filteredRules) {
        next.add(r.rule_name);
      }
    }
    setSelectedRules(next);
  };

  const toggleOneRule = (ruleName: string): void => {
    setSelectedRules((prev) => {
      const next = new Set(prev);
      if (next.has(ruleName)) {
        next.delete(ruleName);
      } else {
        next.add(ruleName);
      }
      return next;
    });
  };

  const blockedCount = useMemo(
    () => rules.filter((r) => r.enabled && r.action === "block").length,
    [rules],
  );
  const timedCount = useMemo(
    () => rules.filter((r) => r.source === "vibeguard" || Boolean(r.temporary_kind)).length,
    [rules],
  );

  const chosenSecs = toDurationSeconds(durationAmount, durationUnit);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <InfoGuideButton guide={UI_STRINGS.pageGuides.network} id="net.info_toggle" />
      </div>

      <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <strong className="text-sm font-semibold">
              1. Pick One or Many Programs ({installedApps.length} shown)
            </strong>
            <div className="text-xs text-[var(--ui-muted)]">
              Check as many programs as you like, or pick a file below.
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <AppTierSelect
              tier={appTier}
              counts={tierCounts}
              onChangeTier={onChangeAppTier}
              id="net.tier_select"
            />
            {!sessionUnlocked && (
              <button
                type="button"
                data-testid="net.unlock_session"
                title={UI_STRINGS.tooltips.sessionUnlock}
                onClick={(): void => {
                  void onUnlockSession();
                }}
              >
                <Unlock className="h-4 w-4" aria-hidden="true" />
                <span>Unlock Admin Once</span>
              </button>
            )}
            <button
              type="button"
              data-testid="net.panic_btn"
              className="ui-btn-danger"
              title={UI_STRINGS.tooltips.netPanic}
              onClick={onPanicLockdown}
            >
              <ShieldAlert className="h-4 w-4" aria-hidden="true" />
              <span>Block All Internet</span>
            </button>
            <button
              type="button"
              data-testid="net.undo_all"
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

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-52 flex-1">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--ui-muted)]"
              aria-hidden="true"
            />
            <input
              id="net.program_search"
              data-testid="net.program_search"
              type="search"
              value={appSearch}
              aria-label="Search installed programs"
              title={UI_STRINGS.tooltips.netSearchApps}
              placeholder="Search installed programs (e.g. chrome, discord, steam)..."
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setAppSearch(ev.target.value)}
              className="vg-search-input w-full"
            />
          </div>
          <button
            type="button"
            data-testid="net.select_all_apps"
            title={UI_STRINGS.tooltips.netSelectAllApps}
            onClick={toggleAllPrograms}
          >
            <span>
              {allProgramsSelected ? "Clear selection" : `Select all (${matchingPrograms.length})`}
            </span>
          </button>
        </div>

        <RubberBandScroll className="max-h-56 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface-2)]/30 divide-y divide-[var(--ui-border)]">
          {matchingPrograms.length === 0 ? (
            <div className="p-3 text-xs text-[var(--ui-muted)]">
              No programs matched your search. You can still enter or browse any `.exe` below.
            </div>
          ) : (
            matchingPrograms.map((app) => {
              const checked = selectedPrograms.has(app.executable_path);
              return (
                <label
                  key={app.executable_path}
                  className="flex cursor-pointer items-center gap-3 px-3 py-2 text-xs hover:bg-[var(--ui-surface-2)]"
                >
                  <input
                    type="checkbox"
                    data-testid="net.program_checkbox"
                    checked={checked}
                    aria-label={`Select ${app.name}`}
                    title={`Select or unselect ${app.name} for internet blocking/allowing`}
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
            })
          )}
        </RubberBandScroll>

        <div className="flex flex-wrap items-center gap-2">
          <input
            id="net.app_input"
            data-testid="net.app_input"
            type="text"
            aria-label="Or enter program path manually"
            title={UI_STRINGS.tooltips.netManualApp}
            placeholder="Or paste/browse a program file path..."
            value={appPath}
            onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => onChangeAppPath(ev.target.value)}
            className="min-w-56 flex-1"
          />
          <button
            type="button"
            data-testid="net.browse_btn"
            title={UI_STRINGS.tooltips.netBrowse}
            onClick={(): void => {
              void onBrowseExe();
            }}
          >
            <FolderSearch className="h-4 w-4" aria-hidden="true" />
            <span>Browse...</span>
          </button>
          <select
            id="net.medium_select"
            data-testid="net.medium_select"
            aria-label="Network connection type"
            title={UI_STRINGS.tooltips.netMediumSelect}
            value={medium}
            onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void => onChangeMedium(ev.target.value)}
          >
            <option value="all">All connections (Wi-Fi + Wired)</option>
            <option value="wifi">Wi-Fi only</option>
            <option value="wired">Wired Ethernet only</option>
            <option value="mobile_data">Mobile data</option>
          </select>
        </div>

        <div className="grid gap-4 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface-2)]/40 p-3 md:grid-cols-2">
          <DurationPicker
            label="How long should this apply?"
            amount={durationAmount}
            unit={durationUnit}
            onChangeAmount={setDurationAmount}
            onChangeUnit={setDurationUnit}
          />

          <div className="space-y-1.5">
            <label
              htmlFor="net.combined_admin"
              className="block text-xs font-medium text-[var(--ui-muted)]"
            >
              Also change Admin Rights at the same time (optional)
            </label>
            <select
              id="net.combined_admin"
              data-testid="net.combined_admin"
              title={UI_STRINGS.tooltips.netCombinedAdmin}
              value={simultaneousAdmin}
              onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void =>
                setSimultaneousAdmin(ev.target.value as "none" | "revoke" | "grant")
              }
              className="w-full"
            >
              <option value="none">Leave Admin Rights as they are</option>
              <option value="revoke">Also remove Always-Admin flag</option>
              <option value="grant">Also grant Temporary Admin Rights</option>
            </select>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            data-testid="net.apply_block"
            className="ui-btn-primary"
            disabled={targetPaths.length === 0}
            title={UI_STRINGS.tooltips.netBlock}
            onClick={(): void => {
              if (simultaneousAdmin === "none") {
                void onApplyBlockBatch(targetPaths, null);
              } else {
                void onApplyCombined(targetPaths, "block", simultaneousAdmin, null);
              }
            }}
          >
            <Lock className="h-4 w-4" aria-hidden="true" />
            <span>
              {targetPaths.length > 1
                ? `Block Selected (${targetPaths.length}) Permanently`
                : "Block Internet Permanently"}
            </span>
          </button>

          <button
            type="button"
            data-testid="net.temp_block"
            disabled={targetPaths.length === 0}
            title={UI_STRINGS.tooltips.netTempBlock}
            onClick={(): void => {
              const secs = chosenSecs ?? 600;
              if (simultaneousAdmin === "none") {
                void onApplyBlockBatch(targetPaths, secs);
              } else {
                void onApplyCombined(targetPaths, "block", simultaneousAdmin, secs);
              }
            }}
          >
            <Clock className="h-4 w-4" aria-hidden="true" />
            <span>
              {chosenSecs
                ? `Block Selected (${targetPaths.length}) for Timer`
                : `Block Selected (${targetPaths.length})`}
            </span>
          </button>

          <button
            type="button"
            data-testid="net.temp_allow"
            disabled={targetPaths.length === 0}
            title={UI_STRINGS.tooltips.netTempAllow}
            onClick={(): void => {
              if (simultaneousAdmin === "none") {
                void onApplyTempAllowBatch(targetPaths, chosenSecs);
              } else {
                void onApplyCombined(targetPaths, "allow", simultaneousAdmin, chosenSecs);
              }
            }}
          >
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            <span>Temporarily Allow Selected ({targetPaths.length})</span>
          </button>
        </div>
      </div>

      <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <strong className="text-sm font-semibold">2. Active Internet Rules</strong>
            <span
              className="rounded-md px-2 py-0.5 text-xs font-semibold"
              style={{ backgroundColor: "var(--ui-danger-soft)", color: "var(--ui-danger)" }}
            >
              {blockedCount} blocked
            </span>
            <span className="rounded-md bg-[var(--ui-surface-2)] px-2 py-0.5 text-xs text-[var(--ui-muted)]">
              {timedCount} timed / VibeGuard
            </span>
          </div>
          <button
            type="button"
            data-testid="net.refresh"
            title="Refresh list of Windows Firewall rules"
            onClick={(): void => {
              void onRefreshRules();
            }}
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            <span>Refresh List</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-48 flex-1">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--ui-muted)]"
              aria-hidden="true"
            />
            <input
              id="net.rule_search"
              data-testid="net.rule_search"
              type="search"
              value={ruleSearch}
              aria-label="Filter active firewall rules"
              title={UI_STRINGS.tooltips.netRuleSearch}
              placeholder="Search firewall rules by program name or path..."
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setRuleSearch(ev.target.value)}
              className="vg-search-input w-full"
            />
          </div>
          <select
            id="net.rule_filter"
            data-testid="net.rule_filter"
            aria-label="Show rule type"
            title={UI_STRINGS.tooltips.netRuleFilter}
            value={ruleFilter}
            onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void =>
              setRuleFilter(ev.target.value as "all" | "block" | "timed")
            }
          >
            <option value="block">Blocked apps ({rules.filter((r) => r.action === "block").length})</option>
            <option value="timed">Timed & VibeGuard ({timedCount})</option>
            <option value="all">All app firewall rules ({rules.length})</option>
          </select>
        </div>

        {filteredRules.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 rounded-xl bg-[var(--ui-surface-2)]/50 p-2.5 text-xs">
            <button
              type="button"
              data-testid="net.select_all_rules"
              title={UI_STRINGS.tooltips.netSelectAllRules}
              onClick={toggleAllRules}
            >
              <span>
                {allFilteredRulesSelected
                  ? "Clear rule selection"
                  : `Select all (${filteredRules.length})`}
              </span>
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

        {filteredRules.length === 0 ? (
          <p className="text-sm text-[var(--ui-muted)] ui-selectable-text">
            No matching app firewall rules found.
          </p>
        ) : (
          <div className="divide-y divide-[var(--ui-border)]">
            {filteredRules.slice(0, 150).map((rule) => (
              <div
                key={`${rule.source}-${rule.rule_name}`}
                className="flex flex-wrap items-center justify-between gap-3 py-3"
              >
                <div className="flex min-w-0 flex-1 items-start gap-2.5">
                  <label className="vg-check-target" title={`Select ${rule.display_name || rule.rule_name}`}>
                    <input
                      type="checkbox"
                      data-testid="net.rule_checkbox"
                      checked={selectedRules.has(rule.rule_name)}
                      aria-label={`Select firewall rule ${rule.display_name || rule.rule_name}`}
                      title={`Select rule ${rule.display_name || rule.rule_name} for batch enable, pause, or deletion`}
                      onChange={(): void => toggleOneRule(rule.rule_name)}
                    />
                  </label>
                  <div className="min-w-0 flex-1 space-y-1">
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
                      <div className="vg-mono text-xs text-[var(--ui-muted)] ui-selectable-text">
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
    </div>
  );
}
