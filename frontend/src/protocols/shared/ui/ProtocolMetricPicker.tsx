import { useEffect, useId, useRef, useState } from "react";
import { Gauge } from "lucide-react";
import type { ProtocolLensId } from "../contract";
import {
  MAX_EXTRA_METRICS,
  extraMetricCatalogForLens,
  validateExtraMetricIds,
} from "../metricCatalog";

function safeSelectedIds(
  lensId: ProtocolLensId,
  extraMetrics?: readonly string[],
): string[] {
  try {
    return validateExtraMetricIds(lensId, extraMetrics ?? []);
  } catch {
    return [];
  }
}

export function ProtocolMetricPicker({
  lensId,
  extraMetrics,
  onChange,
}: {
  lensId: ProtocolLensId;
  extraMetrics?: readonly string[];
  onChange: (ids: string[]) => void;
}) {
  const [open, setOpen] = useState(false);
  const [alignLeft, setAlignLeft] = useState(false);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const buttonRef = useRef<HTMLButtonElement | null>(null);
  const panelId = useId();
  const selected = safeSelectedIds(lensId, extraMetrics);
  const selectedSet = new Set(selected);
  const atCap = selected.length >= MAX_EXTRA_METRICS;
  const extras = extraMetricCatalogForLens(lensId);
  const ariaLabel = selected.length
    ? `Add metrics (${selected.length} selected)`
    : "Add metrics";

  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        setOpen(false);
        buttonRef.current?.focus();
      }
    };
    const onPointer = (event: MouseEvent) => {
      if (!rootRef.current?.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    window.addEventListener("keydown", onKey, true);
    window.addEventListener("mousedown", onPointer);
    return () => {
      window.removeEventListener("keydown", onKey, true);
      window.removeEventListener("mousedown", onPointer);
    };
  }, [open]);

  const handleToggleOpen = () => {
    setOpen((wasOpen) => {
      const nextOpen = !wasOpen;
      if (nextOpen && buttonRef.current) {
        const rect = buttonRef.current.getBoundingClientRect();
        setAlignLeft(rect.right < 300);
      }
      return nextOpen;
    });
  };

  const toggle = (id: string) => {
    const next = selectedSet.has(id)
      ? selected.filter((item) => item !== id)
      : selected.length >= MAX_EXTRA_METRICS
        ? selected
        : [...selected, id];
    onChange(next);
  };

  return (
    <div
      className="pl-metric-picker"
      ref={rootRef}
      onBlur={(event) => {
        if (
          open &&
          event.relatedTarget instanceof Node &&
          !rootRef.current?.contains(event.relatedTarget)
        ) {
          setOpen(false);
        }
      }}
    >
      <button
        ref={buttonRef}
        type="button"
        className="pl-metric-picker-btn"
        title="Add metrics"
        aria-label={ariaLabel}
        aria-expanded={open}
        aria-controls={open ? panelId : undefined}
        data-has-selection={selected.length > 0 ? "true" : undefined}
        data-testid="protocol-metric-picker"
        onClick={handleToggleOpen}
      >
        <Gauge size={15} aria-hidden="true" />
        {selected.length ? (
          <span className="pl-metric-picker-count" data-pl-data="true">
            {selected.length}
          </span>
        ) : null}
      </button>
      {open ? (
        <div
          id={panelId}
          className={
            alignLeft
              ? "pl-metric-picker-panel pl-metric-picker-panel-left"
              : "pl-metric-picker-panel"
          }
          data-pl-data="true"
          data-testid="protocol-metric-picker-panel"
        >
          <div className="pl-metric-picker-head">
            <p className="pl-metric-picker-hint" aria-live="polite">
              {atCap
                ? `Limit reached (${selected.length}/${MAX_EXTRA_METRICS}).`
                : `Shown in row details (${selected.length}/${MAX_EXTRA_METRICS}).`}
            </p>
            {selected.length ? (
              <button
                type="button"
                className="pl-btn-link pl-metric-picker-clear"
                data-testid="protocol-metric-picker-clear"
                onClick={() => onChange([])}
              >
                Clear
              </button>
            ) : null}
          </div>
          <fieldset className="pl-metric-picker-fieldset">
            <legend className="atlas-visually-hidden">Extra metrics</legend>
            <ul className="pl-metric-picker-list">
              {extras.map((entry) => {
                const checked = selectedSet.has(entry.id);
                const disabled = !checked && atCap;
                const unitHint =
                  entry.unit ||
                  (entry.format === "percent"
                    ? "%"
                    : entry.format === "bytes"
                      ? "B"
                      : entry.format === "duration_ms"
                        ? "ms"
                        : entry.format === "duration_us"
                          ? "µs"
                          : "");
                return (
                  <li key={entry.id}>
                    <label
                      title={
                        disabled
                          ? `Limit of ${MAX_EXTRA_METRICS} reached`
                          : undefined
                      }
                      className={
                        disabled
                          ? "pl-metric-picker-option pl-metric-picker-option-disabled"
                          : "pl-metric-picker-option"
                      }
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={disabled}
                        onChange={() => toggle(entry.id)}
                      />
                      <span>{entry.label}</span>
                      {unitHint ? (
                        <span className="pl-metric-picker-unit">
                          {unitHint}
                        </span>
                      ) : null}
                    </label>
                  </li>
                );
              })}
            </ul>
          </fieldset>
        </div>
      ) : null}
    </div>
  );
}
