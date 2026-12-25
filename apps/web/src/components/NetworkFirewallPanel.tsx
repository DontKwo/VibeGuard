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
} from "lucide-react";
import { UI_STRINGS } from "../strings";
import type { InstalledAppCandidate, SystemFirewallRule } from "../types";

export function NetworkFirewallPanel({
  appPath,
  onChangeAppPath,
  medium,
  onChangeMedium,
  durationSecs,
  onChangeDurationSecs,
  installedApps,
  rules,
  onBrowseExe,
  onApplyBlock,
  onApplyTempAllow,
  onToggleRule,
  onRemoveRule,
  onRefreshRules,
  onPanicLockdown,
  onUndoAll,
}: {
  appPath: string;
  onChangeAppPath: (val: string) => void;
  medium: string;
  onChangeMedium: (val: string) => void;
  durationSecs: string;
  onChangeDurationSecs: (val: string) => void;
  installedApps: InstalledAppCandidate[];
  rules: SystemFirewallRule[];
  onBrowseExe: () => Promise<void>;
  onApplyBlock: (secs: number | null) => Promise<void>;
  onApplyTempAllow: (secs: number | null) => Promise<void>;
  onToggleRule: (ruleName: string, enable: boolean) => Promise<void>;
  onRemoveRule: (ruleName: string, policyId: string) => Promise<void>;
  onRefreshRules: () => Promise<void>;
  onPanicLockdown: () => void;
  onUndoAll: () => Promise<void>;
}): React.ReactElement {
  const [appSearch, setAppSearch] = useState<string>("");
  const [ruleSearch, setRuleSearch] = useState<string>("");
  const [ruleFilter, setRuleFilter] = useState<"all" | "block" | "timed">("block");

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

  const blockedCount = useMemo(
    () => rules.filter((r) => r.enabled && r.action === "block").length,
    [rules],
  );
  const timedCount = useMemo(
    () => rules.filter((r) => r.source === "vibeguard" || Boolean(r.temporary_kind)).length,
    [rules],
  );

  return (
    <div className="space-y-6">
      <p className="m-0 text-sm text-[var(--ui-muted)] ui-selectable-text">
        {UI_STRINGS.pageGuides.network}
      </p>

      <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <strong className="text-sm font-semibold">Pick Program or Executable</strong>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              data-testid="net.panic_btn"
              className="ui-btn-danger"
              title={UI_STRINGS.tooltips.netPanic}
              onClick={onPanicLockdown}
            >
              <ShieldAlert className="h-4 w-4" aria-hidden="true" />
              <span>Panic Lockdown</span>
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
              <span>Undo all</span>
            </button>
          </div>
        </div>

        <div className="grid gap-2 md:grid-cols-2">
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--ui-muted)]"
              aria-hidden="true"
            />
            <input
              id="net.program_search"
              data-testid="net.program_search"
              type="search"
              value={appSearch}
              aria-label="Search installed programs to populate firewall target"
              placeholder="Search installed programs (e.g. chrome, discord)..."
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setAppSearch(ev.target.value)}
              className="w-full pl-9"
            />
          </div>

          <select
            id="net.installed_select"
            data-testid="net.installed_select"
            aria-label="Choose from matching installed programs"
            value=""
            onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void => {
              if (ev.target.value) {
                onChangeAppPath(ev.target.value);
              }
            }}
          >
            <option value="">
              Pick from {matchingPrograms.length} matching installed program(s)...
            </option>
            {matchingPrograms.map((app) => (
              <option key={app.executable_path} value={app.executable_path}>
                {app.name} ({app.executable_path})
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            id="net.app_input"
            data-testid="net.app_input"
            type="text"
            aria-label="Executable or shortcut path"
            placeholder="Executable path (or select an installed program above)..."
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
            aria-label="Network adapter"
            value={medium}
            onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void => onChangeMedium(ev.target.value)}
          >
            <option value="all">All adapters</option>
            <option value="wifi">Wi-Fi</option>
            <option value="wired">Wired LAN</option>
            <option value="mobile_data">Mobile data</option>
          </select>
          <select
            id="net.duration_select"
            data-testid="net.duration_select"
            aria-label="Timer duration"
            value={durationSecs}
            onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void => onChangeDurationSecs(ev.target.value)}
          >
            <option value="600">10 minutes</option>
            <option value="3600">1 hour</option>
            <option value="14400">4 hours</option>
            <option value="">Persistent (no expiry)</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            data-testid="net.apply_block"
            className="ui-btn-primary"
            disabled={!appPath.trim()}
            title={UI_STRINGS.tooltips.netBlock}
            onClick={(): void => {
              void onApplyBlock(null);
            }}
          >
            <Lock className="h-4 w-4" aria-hidden="true" />
            <span>Block permanently</span>
          </button>
          <button
            type="button"
            data-testid="net.temp_block"
            disabled={!appPath.trim()}
            title={UI_STRINGS.tooltips.netTempBlock}
            onClick={(): void => {
              const secs = durationSecs ? Number(durationSecs) : 600;
              void onApplyBlock(secs);
            }}
          >
            <Clock className="h-4 w-4" aria-hidden="true" />
            <span>Temporarily block</span>
          </button>
          <button
            type="button"
            data-testid="net.temp_allow"
            disabled={!appPath.trim()}
            title={UI_STRINGS.tooltips.netTempAllow}
            onClick={(): void => {
              const secs = durationSecs ? Number(durationSecs) : 600;
              void onApplyTempAllow(secs);
            }}
          >
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            <span>Temporarily allow</span>
          </button>
        </div>
      </div>

      <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <strong className="text-sm font-semibold">Detected Firewall Rules</strong>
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
            title="Re-scan all Windows Firewall rules and timed overrides"
            onClick={(): void => {
              void onRefreshRules();
            }}
          >
            <RefreshCw className="h-4 w-4" aria-hidden="true" />
            <span>Refresh rules</span>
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
              aria-label="Filter detected firewall rules"
              placeholder="Filter firewall rules by app name or program path..."
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setRuleSearch(ev.target.value)}
              className="w-full pl-9"
            />
          </div>
          <select
            id="net.rule_filter"
            data-testid="net.rule_filter"
            aria-label="Filter firewall rule type"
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

        {filteredRules.length === 0 ? (
          <p className="text-sm text-[var(--ui-muted)] ui-selectable-text">
            No matching per-application firewall rules found.
          </p>
        ) : (
          <div className="divide-y divide-[var(--ui-border)]">
            {filteredRules.slice(0, 120).map((rule) => (
              <div
                key={`${rule.source}-${rule.rule_name}`}
                className="flex flex-wrap items-center justify-between gap-3 py-3"
              >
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
                      {rule.action} ({rule.direction})
                    </span>
                    <span className="rounded-md bg-[var(--ui-surface-2)] px-2 py-0.5 text-xs text-[var(--ui-muted)]">
                      {rule.enabled ? "Enabled" : "Disabled"}
                    </span>
                    {rule.temporary_kind && (
                      <span
                        className="rounded-md px-2 py-0.5 text-xs font-semibold"
                        style={{ backgroundColor: "var(--ui-accent-soft)", color: "var(--ui-accent)" }}
                      >
                        {rule.temporary_kind.replace("_", " ")}
                      </span>
                    )}
                    {rule.expires_at_unix && (
                      <span className="text-xs text-[var(--ui-muted)]">
                        Expires {new Date(rule.expires_at_unix * 1000).toLocaleTimeString()}
                      </span>
                    )}
                  </div>
                  {rule.program && (
                    <div className="vg-mono text-xs text-[var(--ui-muted)] ui-selectable-text">
                      {rule.program}
                    </div>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {rule.action === "block" && rule.enabled && rule.program && (
                    <button
                      type="button"
                      data-testid="net.rule_temp_allow"
                      title={UI_STRINGS.tooltips.netTempAllow}
                      onClick={(): void => {
                        onChangeAppPath(rule.program || "");
                        void onApplyTempAllow(durationSecs ? Number(durationSecs) : 600);
                      }}
                    >
                      <Clock className="h-4 w-4" aria-hidden="true" />
                      <span>Temp allow</span>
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
                      <span>{rule.enabled ? "Disable" : "Enable"}</span>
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
                        <span>Restore block</span>
                      </>
                    ) : (
                      <>
                        <Trash2 className="h-4 w-4" aria-hidden="true" />
                        <span>Remove</span>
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
