import type { KeyboardEvent, ReactNode } from "react";
import ButtonExport from "@splunk/react-ui/Button";
import { toolkitDefault } from "../app/interop";
import {
  SuggestCombobox,
  filterSuggestOptions,
  type SuggestOption,
} from "../SuggestCombobox";
import { TimePicker } from "../map/TimePicker";

const Button = toolkitDefault(ButtonExport);

export function FindOmnibox({
  findValue,
  onFindChange,
  onFind,
  findDisabled,
  findLoading,
  options,
  earliest,
  latest,
  timezone,
  live,
  demo,
  onWindowChange,
  children,
}: {
  findValue: string;
  onFindChange: (value: string) => void;
  onFind: () => void;
  findDisabled: boolean;
  findLoading: boolean;
  options: readonly SuggestOption[];
  earliest: string;
  latest: string;
  timezone?: string;
  live: boolean;
  demo: boolean;
  onWindowChange: (start: string, end: string) => void;
  children?: ReactNode;
}) {
  return (
    <div className="atlas-omnibox" role="search">
      <label htmlFor="atlas-find-value" className="atlas-visually-hidden">
        Find an address, EPG, or device
      </label>
      <SuggestCombobox
        id="atlas-find-value"
        className="atlas-input"
        spellCheck={false}
        placeholder="Application, IP, MAC, EPG or device"
        value={findValue}
        onChange={onFindChange}
        options={filterSuggestOptions(options, findValue)}
        onKeyDown={(event: KeyboardEvent<HTMLInputElement>) => {
          if (event.key === "Enter" && !event.defaultPrevented) {
            event.preventDefault();
            if (!findDisabled) onFind();
          }
        }}
      />
      <Button
        label={findLoading ? "Finding…" : "Find"}
        aria-label="Find"
        onClick={onFind}
        disabled={findDisabled}
      />
      <TimePicker
        earliest={earliest}
        latest={latest}
        timezone={timezone}
        live={live}
        disabled={demo}
        onChange={onWindowChange}
      />
      {children}
    </div>
  );
}
