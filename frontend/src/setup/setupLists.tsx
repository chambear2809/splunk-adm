import { useEffect, useRef } from "react";

/** Splunk Text exposes no `list` prop; attach a datalist to its input. */
export function useInputList(listId: string | undefined) {
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const input = ref.current;
    if (!input) return;
    if (listId) input.setAttribute("list", listId);
    else input.removeAttribute("list");
  });
  return ref;
}

export function SuggestionList({
  id,
  values,
}: {
  id: string;
  values: readonly string[];
}) {
  return (
    <datalist id={id}>
      {values.map((value) => (
        <option key={value} value={value} />
      ))}
    </datalist>
  );
}
