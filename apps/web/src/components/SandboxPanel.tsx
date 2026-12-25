import React, { useMemo, useState } from "react";
import { FolderSearch, Lock, Play, Plus, Search, Trash2 } from "lucide-react";
import { UI_STRINGS } from "../strings";
import type { InstalledAppCandidate, SandboxAppRule, SandboxInfo } from "../types";
import { WheelSafeNumberInput, useConfirmPulse } from "./MotionPrimitives";

export function SandboxPanel({
  sandboxInfo,
  installedApps,
  sandboxApps,
  sandboxExe,
  onChangeExe,
  sandboxAppName,
  onChangeAppName,
  sandboxPreset,
  onChangePreset,
  allowNet,
  onChangeAllowNet,
  allowChild,
  onChangeAllowChild,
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
  onSaveRule,
  onLaunchRule,
  onRemoveRule,
}: {
  sandboxInfo: SandboxInfo | null;
  installedApps: InstalledAppCandidate[];
  sandboxApps: SandboxAppRule[];
  sandboxExe: string;
  onChangeExe: (val: string) => void;
  sandboxAppName: string;
  onChangeAppName: (val: string) => void;
  sandboxPreset: string;
  onChangePreset: (val: string) => void;
  allowNet: boolean;
  onChangeAllowNet: (val: boolean) => void;
  allowChild: boolean;
  onChangeAllowChild: (val: boolean) => void;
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
  onSaveRule: () => Promise<void>;
  onLaunchRule: (rule: SandboxAppRule) => Promise<void>;
  onRemoveRule: (rule: SandboxAppRule) => Promise<void>;
}): React.ReactElement {
  const [appSearch, setAppSearch] = useState<string>("");
  const { pulseProps, triggerPulse } = useConfirmPulse();

  const matchingApps = useMemo(() => {
    const q = appSearch.trim().toLowerCase();
    return q
      ? installedApps.filter(
          (a) =>
            a.name.toLowerCase().includes(q) || a.executable_path.toLowerCase().includes(q),
        )
      : installedApps;
  }, [installedApps, appSearch]);

  return (
    <div className="space-y-6">
      <p className="m-0 text-sm text-[var(--ui-muted)] ui-selectable-text">
        {UI_STRINGS.pageGuides.sandbox}
      </p>

      <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-4 text-sm">
        <div className="flex items-center gap-2">
          <Lock className="h-4 w-4 text-[var(--ui-accent)]" aria-hidden="true" />
          <span>
            Isolation boundary: <strong>{sandboxInfo?.strength || "checking"}</strong>
          </span>
        </div>
        <span className="text-xs text-[var(--ui-muted)] ui-selectable-text">
          Never silently launches unsandboxed
        </span>
      </div>

      <form
        {...pulseProps}
        onSubmit={(ev: React.FormEvent<HTMLFormElement>): void => {
          ev.preventDefault();
          void onLaunchOnce().then(() => triggerPulse());
        }}
        className={`${pulseProps.className} rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-4`}
      >
        <div className="grid gap-2 md:grid-cols-2">
          <div className="relative">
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
              placeholder="Search installed programs..."
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => setAppSearch(ev.target.value)}
              className="w-full pl-9"
            />
          </div>
          <select
            id="sandbox.installed_select"
            data-testid="sandbox.installed_select"
            aria-label="Pick an installed program"
            value=""
            onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void => {
              const chosen = installedApps.find((a) => a.executable_path === ev.target.value);
              if (chosen) {
                onChangeExe(chosen.executable_path);
                onChangeAppName(chosen.name);
              }
            }}
          >
            <option value="">Pick from {matchingApps.length} installed program(s)...</option>
            {matchingApps.slice(0, 80).map((app) => (
              <option key={app.executable_path} value={app.executable_path}>
                {app.name} ({app.executable_path})
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            id="sandbox.exe_input"
            data-testid="sandbox.exe_input"
            aria-label="Executable or shortcut to run sandboxed"
            placeholder="Executable or shortcut path..."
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
            <span>Browse...</span>
          </button>
          <button
            type="submit"
            data-testid="sandbox.launch_btn"
            className="ui-btn-primary"
            disabled={!sandboxExe.trim()}
            title={UI_STRINGS.tooltips.sandboxLaunch}
          >
            <Play className="h-4 w-4" aria-hidden="true" />
            <span>Run sandboxed once</span>
          </button>
        </div>

        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          <input
            id="sandbox.app_name"
            data-testid="sandbox.app_name"
            aria-label="Display name"
            placeholder="Rule label (optional)"
            value={sandboxAppName}
            onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => onChangeAppName(ev.target.value)}
          />
          <select
            id="sandbox.preset_select"
            data-testid="sandbox.preset_select"
            aria-label="Sandbox preset"
            value={sandboxPreset}
            onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void => {
              const next = ev.target.value;
              onChangePreset(next);
              onChangeAllowNet(next === "browser_document");
              onChangeAllowChild(next !== "strict_offline");
            }}
          >
            <option value="strict_offline">Strict Offline</option>
            <option value="build_repo">Build Repo</option>
            <option value="browser_document">Browser / Document</option>
          </select>
          <WheelSafeNumberInput
            id="sandbox.time_limit"
            ariaLabel="Sandbox time limit seconds"
            value={timeLimitSecs}
            min={10}
            max={86400}
            step={30}
            onChange={onChangeTimeLimitSecs}
          />
          <WheelSafeNumberInput
            id="sandbox.memory_limit"
            ariaLabel="Sandbox memory limit MB"
            value={memoryMb}
            min={64}
            max={16384}
            step={64}
            onChange={onChangeMemoryMb}
          />
        </div>

        <div className="flex flex-wrap items-center gap-4 border-t border-[var(--ui-border)] pt-3 text-xs">
          <label className="flex cursor-pointer items-center gap-2">
            <input
              id="sandbox.allow_net"
              data-testid="sandbox.allow_net"
              type="checkbox"
              checked={allowNet}
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => onChangeAllowNet(ev.target.checked)}
              className="h-5 w-5"
            />
            <span>Allow network</span>
          </label>
          <label className="flex cursor-pointer items-center gap-2">
            <input
              id="sandbox.allow_child"
              data-testid="sandbox.allow_child"
              type="checkbox"
              checked={allowChild}
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => onChangeAllowChild(ev.target.checked)}
              className="h-5 w-5"
            />
            <span>Allow child processes</span>
          </label>
          <label className="flex cursor-pointer items-center gap-2">
            <input
              id="sandbox.create_shortcut"
              data-testid="sandbox.create_shortcut"
              type="checkbox"
              checked={createShortcut}
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void =>
                onChangeCreateShortcut(ev.target.checked)
              }
              className="h-5 w-5"
            />
            <span>Create Desktop shortcut</span>
          </label>
          <label className="flex cursor-pointer items-center gap-2">
            <input
              id="sandbox.try_ifeo"
              data-testid="sandbox.try_ifeo"
              type="checkbox"
              checked={tryIfeo}
              onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => onChangeTryIfeo(ev.target.checked)}
              className="h-5 w-5"
            />
            <span>Intercept raw EXE launches (IFEO via UAC)</span>
          </label>
          <button
            type="button"
            data-testid="sandbox.save_rule_btn"
            className="ui-btn-primary ml-auto"
            disabled={!sandboxExe.trim()}
            title={UI_STRINGS.tooltips.sandboxSaveRule}
            onClick={(): void => {
              void onSaveRule();
            }}
          >
            <Plus className="h-4 w-4" aria-hidden="true" />
            <span>Save Always-Sandbox Rule</span>
          </button>
        </div>
      </form>

      <div className="rounded-2xl border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5 space-y-3">
        <strong className="text-sm font-semibold">Always-Sandboxed Apps & Wrappers ({sandboxApps.length})</strong>
        {sandboxApps.length === 0 ? (
          <p className="text-sm text-[var(--ui-muted)] ui-selectable-text">
            No always-sandboxed rules yet. Select an app above to create a VibeGuard sandbox wrapper.
          </p>
        ) : (
          <div className="divide-y divide-[var(--ui-border)]">
            {sandboxApps.map((rule) => (
              <div key={rule.id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <strong className="text-sm">{rule.app_name}</strong>
                    <span
                      className="rounded-md px-2 py-0.5 text-xs font-semibold"
                      style={{
                        backgroundColor: rule.ifeo_intercept_enabled
                          ? "var(--ui-success-soft)"
                          : "var(--ui-accent-soft)",
                        color: rule.ifeo_intercept_enabled ? "var(--ui-success)" : "var(--ui-accent)",
                      }}
                    >
                      {rule.ifeo_intercept_enabled ? "IFEO raw EXE hook active" : "Wrapper active"}
                    </span>
                  </div>
                  <div className="vg-mono text-xs text-[var(--ui-muted)] ui-selectable-text">
                    {rule.executable_path} | Wrapper: {rule.wrapper_path || "configured"}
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
                    <span>Launch via wrapper</span>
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
        )}
      </div>
    </div>
  );
}
