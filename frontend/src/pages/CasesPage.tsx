import { useId, useMemo, useState, type FormEvent } from "react";
import { splunkCaseClient } from "../investigations/caseClient";
import { resolveTime } from "../data/timeBounds";
import { JourneyLazyEvidence } from "../JourneyLazyEvidence";

/** User-entered absolute UTC window; this does not claim captured evidence. */
export function validCasesWindow(start: string, end: string): boolean {
  const parse = (value: string) => {
    const match =
      /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?Z$/.exec(
        value,
      );
    if (!match || Number(match[1]) < 1) return;
    const [, year, month, day, hour, minute, second, fraction = ""] = match;
    const millis = Number(fraction.padEnd(3, "0"));
    const date = new Date(0);
    date.setUTCFullYear(Number(year), Number(month) - 1, Number(day));
    date.setUTCHours(Number(hour), Number(minute), Number(second), millis);
    if (
      date.getUTCFullYear() !== Number(year) ||
      date.getUTCMonth() !== Number(month) - 1 ||
      date.getUTCDate() !== Number(day) ||
      date.getUTCHours() !== Number(hour) ||
      date.getUTCMinutes() !== Number(minute) ||
      date.getUTCSeconds() !== Number(second) ||
      date.getUTCMilliseconds() !== millis
    )
      return;
    return date.getTime();
  };
  const from = parse(start);
  const to = parse(end);
  return from !== undefined && to !== undefined && from < to;
}

export function utcPresetWindow(
  minutes: number,
  nowMs = Date.now(),
): { start: string; end: string } {
  const stamp = (ms: number) =>
    new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  const endMs = Math.floor(nowMs / 1000) * 1000;
  return { start: stamp(endMs - minutes * 60 * 1000), end: stamp(endMs) };
}

export function CasesPage({
  earliest = "-15m",
  latest = "now",
  timezone,
  demo = false,
}: {
  earliest?: string;
  latest?: string;
  timezone?: string;
  demo?: boolean;
} = {}) {
  const [initial] = useState(() => {
    const now = Math.floor(Date.now() / 1000);
    const from = resolveTime(earliest, timezone, now);
    const to = resolveTime(latest, timezone, now);
    if (from === undefined || to === undefined || from >= to)
      return { start: "", end: "" };
    const stamp = (seconds: number) =>
      new Date(seconds * 1000).toISOString().replace(/\.000Z$/, "Z");
    return { start: stamp(from), end: stamp(to) };
  });
  const [preset, setPreset] = useState("");
  const id = useId();
  const [start, setStart] = useState(initial.start);
  const [end, setEnd] = useState(initial.end);
  const [window, setWindow] = useState<{ start: string; end: string }>();
  const [error, setError] = useState("");
  const client = useMemo(() => splunkCaseClient(), []);
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (demo) return;
    if (!validCasesWindow(start, end)) {
      setWindow(undefined);
      setError(
        "Enter an absolute UTC window, with start before end (for example 2026-01-01T00:00:00Z).",
      );
      return;
    }
    setError("");
    setWindow({ start, end });
  };
  return (
    <main className="atlas-page atlas-page-wide">
      <h1>Shared cases</h1>
      <p>
        Add and share notes for a time window. Notes do not include source
        evidence.
      </p>
      <p>
        {demo ? "Demo preview. " : ""}Shared cases require a supported Splunk
        deployment with case access enabled for your role.
      </p>
      <form
        className="atlas-cases-window"
        onSubmit={submit}
        aria-label="Case window"
      >
        <div
          className="atlas-pill-group"
          role="group"
          aria-label="Quick window"
        >
          {[15, 60, 240, 1440].map((mins) => (
            <button
              key={mins}
              type="button"
              className="atlas-pill-btn"
              disabled={!!window}
              onClick={() => {
                const w = utcPresetWindow(mins);
                setPreset(`Selected UTC window from ${w.start} to ${w.end}`);
                setStart(w.start);
                setEnd(w.end);
                setError("");
              }}
            >
              {mins === 15
                ? "15m"
                : mins === 60
                  ? "1h"
                  : mins === 240
                    ? "4h"
                    : "24h"}
            </button>
          ))}
        </div>
        <span className="atlas-visually-hidden" role="status">
          {preset}
        </span>
        <label htmlFor={`${id}-start`}>Case window start (UTC)</label>
        <input
          id={`${id}-start`}
          value={start}
          disabled={!!window}
          placeholder="YYYY-MM-DDTHH:MM:SSZ"
          onChange={(event) => setStart(event.target.value)}
          spellCheck={false}
          autoComplete="off"
        />
        <label htmlFor={`${id}-end`}>Case window end (UTC)</label>
        <input
          id={`${id}-end`}
          value={end}
          disabled={!!window}
          placeholder="YYYY-MM-DDTHH:MM:SSZ"
          onChange={(event) => setEnd(event.target.value)}
          spellCheck={false}
          autoComplete="off"
        />
        <button
          type="submit"
          className="atlas-btn-primary"
          disabled={demo || !!window}
        >
          Open shared cases
        </button>
      </form>
      {error && <p role="alert">{error}</p>}
      {window && (
        <p role="status">
          This time window stays fixed while the page is open: {window.start} to{" "}
          {window.end}.
        </p>
      )}
      {window && (
        <button
          type="button"
          className="atlas-btn-secondary"
          onClick={() => {
            setWindow(undefined);
          }}
        >
          Change window
        </button>
      )}
      {window && (
        <JourneyLazyEvidence
          kind="cases"
          client={client}
          window={window}
          initiallyOpen
        />
      )}
    </main>
  );
}
