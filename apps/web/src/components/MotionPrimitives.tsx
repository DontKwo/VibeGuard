import React, { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Info } from "lucide-react";

export interface ConfirmPulseResult {
  pulsing: boolean;
  pulseProps: { "data-pulse": string; className: string };
  triggerPulse: () => void;
}

export function useConfirmPulse(): ConfirmPulseResult {
  const [pulsing, setPulsing] = useState<boolean>(false);
  const timerRef = useRef<number | null>(null);

  const triggerPulse = useCallback((): void => {
    setPulsing(true);
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
    }
    timerRef.current = window.setTimeout(() => {
      setPulsing(false);
    }, 280);
  }, []);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  return {
    pulsing,
    pulseProps: {
      "data-pulse": pulsing ? "confirmed" : "idle",
      className: "ui-pulse-confirm",
    },
    triggerPulse,
  };
}

export function ExpandMorph({
  open,
  children,
}: {
  open: boolean;
  children: React.ReactNode;
}): React.ReactElement {
  return (
    <div className="ui-expand-morph" data-open={open ? "true" : "false"} aria-hidden={!open}>
      <div className="ui-expand-morph-inner">{children}</div>
    </div>
  );
}

export function IconCrossfade({
  active,
  whenActive,
  whenIdle,
  label,
}: {
  active: boolean;
  whenActive: React.ReactNode;
  whenIdle: React.ReactNode;
  label: string;
}): React.ReactElement {
  return (
    <span className="ui-icon-morph" aria-label={label}>
      <span className="ui-icon-morph-layer" data-active={active ? "true" : "false"} aria-hidden={!active}>
        {whenActive}
      </span>
      <span className="ui-icon-morph-layer" data-active={!active ? "true" : "false"} aria-hidden={active}>
        {whenIdle}
      </span>
    </span>
  );
}

export function RubberBandScroll({
  children,
  className = "",
}: {
  children: React.ReactNode;
  className?: string;
}): React.ReactElement {
  const [stretchPx, setStretchPx] = useState<number>(0);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const touchStartYRef = useRef<number | null>(null);

  const handleWheel = (ev: React.WheelEvent<HTMLDivElement>): void => {
    const elem = containerRef.current;
    if (!elem) {
      return;
    }
    const atTop = elem.scrollTop <= 0 && ev.deltaY < 0;
    const atBottom = elem.scrollTop + elem.clientHeight >= elem.scrollHeight - 1 && ev.deltaY > 0;
    if (atTop || atBottom) {
      const resistance = Math.max(-14, Math.min(14, -ev.deltaY * 0.12));
      setStretchPx(resistance);
      window.setTimeout(() => setStretchPx(0), 140);
    }
  };

  const handleTouchStart = (ev: React.TouchEvent<HTMLDivElement>): void => {
    if (ev.touches.length > 0) {
      touchStartYRef.current = ev.touches[0].clientY;
    }
  };

  const handleTouchMove = (ev: React.TouchEvent<HTMLDivElement>): void => {
    const elem = containerRef.current;
    if (!elem || touchStartYRef.current === null || ev.touches.length === 0) {
      return;
    }
    const deltaY = ev.touches[0].clientY - touchStartYRef.current;
    const atTop = elem.scrollTop <= 0 && deltaY > 0;
    const atBottom = elem.scrollTop + elem.clientHeight >= elem.scrollHeight - 1 && deltaY < 0;
    if (atTop || atBottom) {
      setStretchPx(Math.max(-18, Math.min(18, deltaY * 0.25)));
    }
  };

  const handleTouchEnd = (): void => {
    touchStartYRef.current = null;
    setStretchPx(0);
  };

  return (
    <div
      ref={containerRef}
      onWheel={handleWheel}
      onTouchStart={handleTouchStart}
      onTouchMove={handleTouchMove}
      onTouchEnd={handleTouchEnd}
      className={`ui-rubber-scroll ${className}`.trim()}
      data-overscroll="rubber-band"
      style={{ transform: stretchPx === 0 ? undefined : `translateY(${stretchPx}px)` }}
    >
      {children}
    </div>
  );
}

export function MaskRevealDialog({
  open,
  title,
  onClose,
  closeLabel,
  closeTooltip,
  children,
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  closeLabel: string;
  closeTooltip?: string;
  children: React.ReactNode;
}): React.ReactElement | null {
  const dialogRef = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    if (!open) return;
    const previous = document.activeElement;
    dialogRef.current?.querySelector("button")?.focus({ preventScroll: true });
    return (): void => {
      if (previous instanceof HTMLElement) previous.focus({ preventScroll: true });
    };
  }, [open]);

  if (!open) {
    return null;
  }
  return createPortal(
    <div
      className="ui-focus-scrim"
      role="presentation"
      onMouseDown={(ev: React.MouseEvent<HTMLDivElement>): void => {
        if (ev.target === ev.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        data-testid="dialog.surface"
        aria-modal="true"
        aria-label={title}
        className="ui-focus-panel ui-mask-reveal"
        onKeyDown={(event: React.KeyboardEvent<HTMLDivElement>): void => {
          if (event.key === "Escape") {
            event.preventDefault();
            onClose();
          }
          if (event.key === "Tab") {
            const controls = event.currentTarget.querySelectorAll<HTMLElement>(
              'button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled])',
            );
            const first = controls[0];
            const last = controls[controls.length - 1];
            if (event.shiftKey && event.target === first) {
              event.preventDefault();
              last?.focus();
            } else if (!event.shiftKey && event.target === last) {
              event.preventDefault();
              first?.focus();
            }
          }
        }}
      >
        <div className="ui-dialog-header">
          <h2 className="ui-dialog-title">{title}</h2>
          <button
            type="button"
            data-testid="dialog.close"
            onClick={onClose}
            aria-label={closeLabel}
            title={closeTooltip || closeLabel}
          >
            {closeLabel}
          </button>
        </div>
        {children}
      </div>
    </div>,
    document.body,
  );
}

export function MoreOptionsMenu({
  label,
  tooltip,
  children,
}: {
  label: string;
  tooltip?: string;
  children: React.ReactNode;
}): React.ReactElement {
  const [open, setOpen] = useState<boolean>(false);

  return (
    <div className="ui-more-wrap">
      <button
        type="button"
        data-testid="more.toggle"
        aria-expanded={open}
        data-frequency="frequent"
        data-more-options="true"
        title={tooltip || label}
        onClick={(): void => setOpen((prev) => !prev)}
      >
        {label}
      </button>
      <ExpandMorph open={open}>
        <div className="ui-more-panel">{children}</div>
      </ExpandMorph>
    </div>
  );
}

export function WheelSafeNumberInput({
  value,
  onChange,
  ariaLabel,
  id,
  min,
  max,
  step = "any",
  tooltip,
}: {
  value: number;
  onChange: (nextVal: number) => void;
  ariaLabel: string;
  id?: string;
  min?: number;
  max?: number;
  step?: string | number;
  tooltip?: string;
}): React.ReactElement {
  return (
    <input
      id={id || "numeric.input"}
      data-testid="numeric.input"
      type="number"
      aria-label={ariaLabel}
      title={tooltip || ariaLabel}
      value={value}
      min={min}
      max={max}
      step={step}
      onWheel={(ev: React.WheelEvent<HTMLInputElement>): void => ev.currentTarget.blur()}
      onChange={(ev: React.ChangeEvent<HTMLInputElement>): void => {
        const parsed = Number(ev.target.value);
        if (!Number.isNaN(parsed)) {
          onChange(parsed);
        }
      }}
    />
  );
}

export function InfoGuideButton({
  guide,
  id,
  label = "How it works",
}: {
  guide: string;
  id?: string;
  label?: string;
}): React.ReactElement {
  const [open, setOpen] = useState<boolean>(false);

  return (
    <div className="space-y-2">
      <button
        type="button"
        id={id || "page.info_toggle"}
        data-testid="page.info_toggle"
        aria-expanded={open}
        data-frequency="frequent"
        title="Show or hide step-by-step help for this screen"
        onClick={(): void => setOpen((prev) => !prev)}
      >
        <Info className="h-4 w-4 shrink-0 text-[var(--ui-accent)]" aria-hidden="true" />
        <span>{open ? "Hide Help" : label}</span>
      </button>
      <ExpandMorph open={open}>
        <p className="m-0 rounded-xl border border-[var(--ui-border)] bg-[var(--ui-surface)] px-4 py-3 text-sm text-[var(--ui-muted)] ui-selectable-text">
          {guide}
        </p>
      </ExpandMorph>
    </div>
  );
}
