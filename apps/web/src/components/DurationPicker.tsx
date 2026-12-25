import React from "react";
import { Clock } from "lucide-react";
import { UI_STRINGS } from "../strings";

export type DurationUnit = "seconds" | "minutes" | "hours" | "forever";

export function toDurationSeconds(amount: number, unit: DurationUnit): number | null {
  if (unit === "forever") {
    return null;
  }
  const safe = Math.max(1, Math.round(Number.isFinite(amount) ? amount : 10));
  if (unit === "seconds") {
    return safe;
  }
  if (unit === "hours") {
    return safe * 3600;
  }
  return safe * 60;
}

export function DurationPicker({
  label,
  amount,
  unit,
  showPresets = true,
  onChangeAmount,
  onChangeUnit,
}: {
  label: string;
  amount: number;
  unit: DurationUnit;
  showPresets?: boolean;
  onChangeAmount: (next: number) => void;
  onChangeUnit: (next: DurationUnit) => void;
}): React.ReactElement {
  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-1.5 text-xs font-medium text-[var(--ui-muted)]">
        <Clock className="h-3.5 w-3.5" aria-hidden="true" />
        <span>{label}</span>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <input
          id="duration.amount"
          data-testid="duration.amount"
          type="number"
          min={1}
          max={99999}
          disabled={unit === "forever"}
          aria-label={`${label} number`}
          title={UI_STRINGS.tooltips.durationAmount}
          value={unit === "forever" ? "" : amount}
          placeholder={unit === "forever" ? "No timer" : "10"}
          onWheel={(ev: React.WheelEvent<HTMLInputElement>): void => ev.currentTarget.blur()}
          onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => {
            const parsed = Number(ev.target.value);
            if (!Number.isNaN(parsed) && parsed >= 0) {
              onChangeAmount(parsed);
            }
          }}
          className="w-24"
        />
        <select
          id="duration.unit"
          data-testid="duration.unit"
          aria-label={`${label} unit`}
          title={UI_STRINGS.tooltips.durationUnit}
          value={unit}
          onChange={(ev: React.ChangeEvent<HTMLSelectElement>): void =>
            onChangeUnit(ev.target.value as DurationUnit)
          }
        >
          <option value="seconds">Seconds</option>
          <option value="minutes">Minutes</option>
          <option value="hours">Hours</option>
          <option value="forever">Keep permanently (no timer)</option>
        </select>
        {showPresets && (
          <div className="flex flex-wrap gap-1.5">
            <button
              type="button"
              data-testid="duration.preset_10m"
              title="Set timer to 10 minutes"
              onClick={(): void => {
                onChangeAmount(10);
                onChangeUnit("minutes");
              }}
              className="text-xs"
            >
              10 min
            </button>
            <button
              type="button"
              data-testid="duration.preset_1h"
              title="Set timer to 1 hour"
              onClick={(): void => {
                onChangeAmount(1);
                onChangeUnit("hours");
              }}
              className="text-xs"
            >
              1 hr
            </button>
            <button
              type="button"
              data-testid="duration.preset_forever"
              title="Keep active until you turn it off"
              onClick={(): void => onChangeUnit("forever")}
              className="text-xs"
            >
              Forever
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
