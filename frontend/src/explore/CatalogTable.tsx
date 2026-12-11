import type { ReactNode } from "react";
import Table from "../SimpleTable";
import type { CatalogRow } from "../data/catalog";

type SortKey = Exclude<keyof CatalogRow, "identityContext">;

export function CatalogTable({
  columns,
  sort,
  onSort,
  rows,
  cell,
}: {
  columns: readonly { key: SortKey; label: string }[];
  sort: { key: SortKey; descending: boolean };
  onSort: (key: SortKey, descending: boolean) => void;
  rows: readonly CatalogRow[];
  cell: (row: CatalogRow, key: SortKey) => ReactNode;
}) {
  return (
    <Table aria-label="Application catalog" horizontalOverflow="scroll">
      <Table.Head>
        {columns.map((column) => (
          <Table.HeadCell
            key={column.label}
            width={
              column.key === "service"
                ? 220
                : column.key === "environment"
                  ? 220
                  : column.key === "window_end"
                    ? 160
                    : column.key === "conversations_1h"
                      ? 150
                      : 100
            }
            sortKey={column.key}
            sortDir={
              sort.key === column.key
                ? sort.descending
                  ? "desc"
                  : "asc"
                : "none"
            }
            onSort={(_event, data) =>
              onSort(column.key, data.sortDir === "desc")
            }
          >
            {column.label}
          </Table.HeadCell>
        ))}
      </Table.Head>
      <Table.Body>
        {rows.map((row) => (
          <Table.Row key={row._key}>
            {columns.map((column) => (
              <Table.Cell
                key={column.label}
                title={row.scopeError}
                className={
                  (column.key === "blocked_1h" ||
                    column.key === "unknown_peers_1h") &&
                  (row[column.key] ?? 0) > 0
                    ? "atlas-exception"
                    : undefined
                }
              >
                {cell(row, column.key)}
              </Table.Cell>
            ))}
          </Table.Row>
        ))}
      </Table.Body>
    </Table>
  );
}
