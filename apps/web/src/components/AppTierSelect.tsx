import React from "react";
import { APP_DISCOVERY_TIER_META, UI_STRINGS } from "../strings";
import type { AppDiscoveryTier } from "../types";

export function AppTierSelect({
  tier,
  counts,
  onChangeTier,
  id,
}: {
  tier: AppDiscoveryTier;
  counts: Record<AppDiscoveryTier, number>;
  onChangeTier: (next: AppDiscoveryTier) => void;
  id?: string;
}): React.ReactElement {
  return (
    <select
      id={id || "app.tier_select"}
      data-testid="app.tier_select"
      aria-label="Program list detail level"
      title={UI_STRINGS.tooltips.appTierSelect}
      value={tier}
      onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void =>
        onChangeTier(ev.target.value as AppDiscoveryTier)
      }
    >
      <option value="user_apps">
        {APP_DISCOVERY_TIER_META.user_apps.label} ({counts.user_apps})
      </option>
      <option value="desktop_apps">
        {APP_DISCOVERY_TIER_META.desktop_apps.label} ({counts.desktop_apps})
      </option>
      <option value="system_all">
        {APP_DISCOVERY_TIER_META.system_all.label} ({counts.system_all})
      </option>
    </select>
  );
}
