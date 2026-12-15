import { useContext, useEffect, useId, useRef, useState } from "react";
import ComboBoxExport from "@splunk/react-ui/ComboBox";
import ButtonExport from "@splunk/react-ui/Button";
import { toolkitDefault } from "../app/interop";
import { NarrowAtlas } from "../app/mountWidth";
import { argError } from "../provider";
import { SCOPE_FIELDS, scopeValues, cascadeScope } from "../data/scopes";
import { useScopeOptions } from "../data/useScopeOptions";
import type { GraphArgs } from "../rows";
import type { SearchClient } from "../data/searchClient";
import type { DemoScenario } from "../data/demoClient";
import {
  SuggestCombobox,
  filterSuggestOptions,
  type SuggestOption,
} from "../SuggestCombobox";
const ComboBox = toolkitDefault(ComboBoxExport);
const Button = toolkitDefault(ButtonExport);

export function quickScopeValue(row: GraphArgs): string {
  return [row.service, row.environment, row.cluster, row.namespace].join(" · ");
}

export function quickScopeOptions(rows: readonly GraphArgs[]): SuggestOption[] {
  const seen = new Set<string>();
  const options: SuggestOption[] = [];
  for (const row of rows) {
    if (!row.service || !row.environment || !row.cluster || !row.namespace)
      continue;
    const value = quickScopeValue(row);
    if (seen.has(value)) continue;
    seen.add(value);
    options.push({
      value,
      label: `${row.environment} · ${row.cluster} · ${row.namespace}`,
    });
  }
  return options;
}

export function graphArgsFromScope(row: GraphArgs): GraphArgs {
  return {
    service: row.service,
    environment: row.environment,
    cluster: row.cluster,
    namespace: row.namespace,
    ...(row.vmScope ? { vmScope: row.vmScope } : {}),
  };
}

function validScopeArgs(args: GraphArgs): boolean {
  if (args.vmScope) {
    return (
      !argError("service", args.service) &&
      !argError("environment", args.environment)
    );
  }
  return SCOPE_FIELDS.every((key) => !argError(key, args[key]));
}

export function resolveQuickScope(
  rows: readonly GraphArgs[],
  selectedValue: string,
): GraphArgs | undefined {
  const row = rows.find((item) => quickScopeValue(item) === selectedValue);
  if (!row) return undefined;
  const next = graphArgsFromScope(row);
  return validScopeArgs(next) ? next : undefined;
}

export function ScopeBar({
  args,
  onChange,
  onQuickSelect,
  live,
  client,
  demoArgs,
  scenario = "aci",
  autoSelectSingle = false,
}: {
  args: GraphArgs;
  onChange: (args: GraphArgs) => void;
  onQuickSelect?: (args: GraphArgs) => void;
  live: boolean;
  client?: SearchClient;
  demoArgs?: GraphArgs;
  scenario?: DemoScenario;
  autoSelectSingle?: boolean;
}) {
  const narrow = useContext(NarrowAtlas);
  const id = useId();
  const options = useScopeOptions(live, client, scenario);
  const selectedSingle = useRef(false);
  const [quickQuery, setQuickQuery] = useState("");
  const [touched, setTouched] = useState<Set<keyof GraphArgs>>(() => new Set());
  useEffect(() => {
    if (!autoSelectSingle || !live || selectedSingle.current || options.loading)
      return;
    selectedSingle.current = true;
    if (
      !options.error &&
      !options.warnings?.length &&
      options.rows.length === 1 &&
      SCOPE_FIELDS.every((key) => !args[key]) &&
      SCOPE_FIELDS.every((key) => !argError(key, options.rows[0][key]))
    ) {
      const row = options.rows[0];
      onChange({
        environment: row.environment,
        cluster: row.cluster,
        namespace: row.namespace,
        service: row.service,
      });
    }
  }, [autoSelectSingle, live, options, args, onChange]);
  return (
    <section className="atlas-scope-fields" aria-label="Application scope">
      {!demoArgs && options.rows.length > 0 && (
        <div className="atlas-scope-quick">
          <label htmlFor={`${id}-quick`}>Quick select application</label>
          <SuggestCombobox
            id={`${id}-quick`}
            className="atlas-input"
            aria-label="Quick select application"
            placeholder="Search service · environment · cluster · namespace"
            spellCheck={false}
            value={quickQuery}
            onChange={(value) => {
              setQuickQuery(value);
              const tuple = resolveQuickScope(options.rows, value);
              if (tuple) {
                onChange(tuple);
                onQuickSelect?.(tuple);
              }
            }}
            options={filterSuggestOptions(
              quickScopeOptions(options.rows),
              quickQuery,
            )}
          />
        </div>
      )}
      {SCOPE_FIELDS.map((key, index) => {
        const error =
          args[key] || touched.has(key) ? argError(key, args[key]) : undefined;
        const disabled =
          options.loading ||
          SCOPE_FIELDS.slice(0, index).some(
            (parent) => !!argError(parent, args[parent]),
          );
        return (
          <div className="atlas-scope-field" key={key}>
            <label id={`${id}-${key}-label`} htmlFor={`${id}-${key}`}>
              {key[0].toUpperCase() + key.slice(1)}
            </label>
            {!narrow && (
              <ComboBox
                inputId={`${id}-${key}`}
                labelledBy={`${id}-${key}-label`}
                describedBy={`${id}-${key}-help`}
                value={demoArgs?.[key] ?? args[key]}
                controlledFilter={!!demoArgs}
                disabled={disabled}
                isLoadingOptions={options.loading}
                error={!!error}
                placeholder={`Choose ${key}`}
                noOptionsMessage="No matching scope options"
                onChange={(_e, { value }) => {
                  setTouched((current) => new Set(current).add(key));
                  if (demoArgs) {
                    if (value === demoArgs[key]) onChange(demoArgs);
                  } else onChange(cascadeScope(args, key, value));
                }}
              >
                {scopeValues(options.rows, args, key).map((value) => {
                  const reason =
                    argError(key, value) ??
                    (demoArgs && demoArgs[key] !== value
                      ? "This scope has no captured demo map."
                      : undefined);
                  return (
                    <ComboBox.Option
                      key={value}
                      value={value}
                      label={value || "(empty — unavailable)"}
                      disabled={!!reason}
                      description={reason}
                      descriptionPosition="bottom"
                    />
                  );
                })}
              </ComboBox>
            )}
            <small id={`${id}-${key}-help`}>
              {error ??
                (touched.has(key) && disabled && !options.loading
                  ? "Choose the preceding scope first."
                  : "")}
            </small>
          </div>
        );
      })}
      {options.error && (
        <div className="atlas-scope-message">
          <p role="alert">
            Scope options: {options.error} You can enter a valid scope manually.
          </p>
          <Button label="Retry scope options" onClick={options.retry} />
        </div>
      )}
      {!options.loading && !options.error && options.rows.length === 0 && (
        <p className="atlas-scope-message">
          No service bindings found. Enter a valid scope or ask an administrator
          to enable service binding.
        </p>
      )}
      {options.warnings?.map((warning) => (
        <p className="atlas-scope-message" key={warning}>
          {warning}
        </p>
      ))}
    </section>
  );
}
