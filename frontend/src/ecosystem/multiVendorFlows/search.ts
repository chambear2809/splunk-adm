import {
  validateSelection,
  type EvidenceSelection,
  type EvidenceWindow,
} from "../../data/evidence";
import type { SupplementalSourceConfiguration } from "../../data/evidenceConfig";
import {
  assertActiveSource,
  baseSearch,
  cidrPredicate,
  indexSelector,
  lateWindow,
  supplementalTail,
} from "../shared";
import {
  MULTI_VENDOR_COLUMNS,
  MULTI_VENDOR_LATE_LOG_SECONDS,
  type MultiVendorColumn,
} from "./contracts";
import type { MultiVendorContract } from "./types";

const ADDRESS_COLUMNS: readonly MultiVendorColumn[] = [
  "fw_src_ip",
  "fw_dest_ip",
  "fw_nat_src_ip",
  "fw_nat_dest_ip",
];

const SAFE_EXPRESSION =
  /^(?:[a-z][a-z0-9_]{0,40}|coalesce\([a-z][a-z0-9_]{0,40}(?:,[a-z][a-z0-9_]{0,40})+\))$/;

export function multiVendorSearchWindow(
  selection: EvidenceSelection,
): EvidenceWindow {
  return lateWindow(selection, MULTI_VENDOR_LATE_LOG_SECONDS);
}

/** Allowlisted projection onto `fw_*` columns; `_raw` and user/URL fields excluded. */
export function multiVendorProjection(contract: MultiVendorContract): string[] {
  const entries = MULTI_VENDOR_COLUMNS.filter(
    (column) => contract.expressions[column] !== undefined,
  ).map((column) => {
    const expr = contract.expressions[column]!;
    if (!SAFE_EXPRESSION.test(expr))
      throw new Error("Invalid multi-vendor firewall projection.");
    return [column, expr] as const;
  });
  return [
    "| eval " + entries.map(([column, expr]) => `${column}=${expr}`).join(", "),
  ];
}

function requiredPresent(contract: MultiVendorContract): string {
  return contract.required
    .map((column) => `isnotnull(${column})`)
    .join(" AND ");
}

/**
 * Bounded, isolated search for one multi-vendor firewall or NSX DFW source.
 * Keeps unparsed rows (`fw_parse_ok=0`) so missing TA extractions are counted
 * as `rejected` rather than silently looking like absence of traffic.
 */
export function buildMultiVendorSearch(
  contract: MultiVendorContract,
  config: SupplementalSourceConfiguration,
  input: EvidenceSelection,
): string {
  const selection = validateSelection(input);
  indexSelector(config.indexes, true);
  const authorities = assertActiveSource(contract, config, selection);
  const projectedColumns = MULTI_VENDOR_COLUMNS.filter(
    (column) => contract.expressions[column] !== undefined,
  );
  return [
    baseSearch(contract, config, authorities),
    ...multiVendorProjection(contract),
    "| eval fw_parse_ok=if(" + requiredPresent(contract) + ",1,0)",
    "| where fw_parse_ok=0 OR (" +
      cidrPredicate(selection.addresses, ADDRESS_COLUMNS) +
      ")",
    ...supplementalTail([...projectedColumns, "fw_parse_ok"]),
  ].join("\n");
}
