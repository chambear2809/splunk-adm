import { useEffect, useState } from "react";
import ButtonExport from "@splunk/react-ui/Button";
import TextExport from "@splunk/react-ui/Text";
import Table from "../SimpleTable";
import { toolkitDefault } from "../app/interop";
import {
  indexName,
  indexNames,
  validateIndexName,
  type SetupMacro,
} from "../data/setupClient";
import { useInputList } from "./setupLists";

const Button = toolkitDefault(ButtonExport);
const Text = toolkitDefault(TextExport);

export function SetupMacroEditor({
  macro,
  disabled,
  save,
  listId,
}: {
  macro: SetupMacro;
  disabled: boolean;
  save: (name: string, value: string) => void;
  /** Datalist of caller-visible indexes, when loaded. */
  listId?: string;
}) {
  const inputRef = useInputList(listId);
  const currentNames = indexNames(macro);
  const currentValue =
    indexName(macro) ??
    (currentNames.length > 1
      ? `(${currentNames.map((name) => `index=${name}`).join(" OR ")})`
      : "");
  const [value, setValue] = useState(currentValue);
  useEffect(() => setValue(currentValue), [currentValue]);
  return (
    <Table.Row>
      <Table.Cell>{macro.name}</Table.Cell>
      <Table.Cell>{macro.error ?? macro.definition ?? "Unknown"}</Table.Cell>
      <Table.Cell>
        {currentNames.length > 1 && (
          <small>
            Multiple indexes are configured; enter one index to replace this
            expression.
          </small>
        )}
        <Text
          className="atlas-index-input"
          aria-label={`Index for ${macro.name}`}
          inputRef={inputRef}
          value={value}
          disabled={disabled || !macro.canWrite}
          onChange={(_, { value: next }) => setValue(next)}
        />
      </Table.Cell>
      <Table.Cell>
        <Button
          aria-label={`Save ${macro.name}`}
          disabled={
            disabled ||
            !macro.canWrite ||
            !!validateIndexName(value) ||
            value === indexName(macro)
          }
          onClick={() => save(macro.name, value)}
        >
          Save
        </Button>
      </Table.Cell>
    </Table.Row>
  );
}
