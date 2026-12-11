import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
} from "react";
import {
  buildQuickJumpItems,
  filterQuickJumpItems,
  highlightMatch,
  rememberQuickJumpItem,
  type QuickJumpItem,
} from "./quickJumpCatalog";

export type { QuickJumpItem };
export {
  QUICK_JUMP_PROTOCOLS,
  buildQuickJumpItems,
  filterQuickJumpItems,
  highlightMatch,
  parseRecentItems,
} from "./quickJumpCatalog";

function shortcutGlyph(): string {
  if (typeof navigator === "undefined") return "Cmd+K";
  const uaPlatform = (
    navigator as Navigator & { userAgentData?: { platform?: string } }
  ).userAgentData?.platform;
  const platform = uaPlatform || navigator.platform || "";
  if (/win|linux/i.test(platform) && !/mac/i.test(platform)) return "Ctrl+K";
  return "Cmd+K";
}

function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return (
    tag === "INPUT" ||
    tag === "TEXTAREA" ||
    tag === "SELECT" ||
    target.isContentEditable
  );
}

function jumpTo(item: QuickJumpItem): void {
  rememberQuickJumpItem(item);
  if (typeof location !== "undefined") location.assign(item.href);
}

export function QuickJump({
  search,
  disabled,
  casesAvailable = false,
}: {
  search: string;
  disabled?: boolean;
  casesAvailable?: boolean;
}): JSX.Element {
  const triggerRef = useRef<HTMLButtonElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const listId = useId();
  const catalog = useMemo(
    () => buildQuickJumpItems(search, { casesAvailable }),
    [search, casesAvailable],
  );
  const items = useMemo(
    () => filterQuickJumpItems(catalog, query),
    [catalog, query],
  );
  const activeItem = items[active];
  const activeId = activeItem ? `${listId}-${activeItem.id}` : undefined;

  const close = useCallback(() => {
    setOpen(false);
    setQuery("");
    setActive(0);
    triggerRef.current?.focus();
  }, []);

  const openPalette = useCallback(() => {
    if (disabled) return;
    setOpen(true);
    setActive(0);
  }, [disabled]);

  useEffect(() => {
    if (disabled) {
      setOpen(false);
      setQuery("");
      setActive(0);
    }
  }, [disabled]);

  useEffect(() => {
    if (!open) return;
    inputRef.current?.focus();
  }, [open]);

  useEffect(() => {
    setActive(0);
  }, [query, items.length]);

  useEffect(() => {
    if (!open || !activeId || typeof document === "undefined") return;
    document.getElementById(activeId)?.scrollIntoView?.({ block: "nearest" });
  }, [open, activeId]);

  useEffect(() => {
    if (typeof window === "undefined" || typeof document === "undefined")
      return;
    const onKey = (event: globalThis.KeyboardEvent) => {
      if (disabled) return;
      const key = event.key.toLowerCase();
      if ((event.metaKey || event.ctrlKey) && key === "k") {
        event.preventDefault();
        openPalette();
        return;
      }
      if (key === "/" && !event.metaKey && !event.ctrlKey && !event.altKey) {
        if (isTypingTarget(document.activeElement)) return;
        event.preventDefault();
        openPalette();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [disabled, openPalette]);

  useEffect(() => {
    if (!open || typeof window === "undefined") return;
    const onKey = (event: globalThis.KeyboardEvent) => {
      if (event.key !== "Escape") return;
      event.preventDefault();
      event.stopPropagation();
      close();
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [open, close]);

  const onInputKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "Escape") {
      event.preventDefault();
      close();
      return;
    }
    if (event.key === "ArrowDown") {
      event.preventDefault();
      if (!items.length) return;
      setActive((index) => (index + 1) % items.length);
      return;
    }
    if (event.key === "ArrowUp") {
      event.preventDefault();
      if (!items.length) return;
      setActive((index) => (index - 1 + items.length) % items.length);
      return;
    }
    if (event.key === "Enter") {
      event.preventDefault();
      if (activeItem) jumpTo(activeItem);
    }
  };

  return (
    <div className="atlas-quickjump">
      <button
        ref={triggerRef}
        type="button"
        className="atlas-quickjump-trigger"
        aria-label="Quick jump"
        aria-keyshortcuts="Meta+K Control+K /"
        disabled={disabled}
        onClick={openPalette}
      >
        Jump…<kbd>{shortcutGlyph()}</kbd>
      </button>
      {open && !disabled ? (
        <>
          <div
            className="atlas-quickjump-backdrop"
            onClick={close}
            aria-hidden="true"
          />
          <div
            className="atlas-quickjump-modal"
            role="dialog"
            aria-modal="true"
            aria-label="Quick jump"
          >
            <input
              ref={inputRef}
              className="atlas-quickjump-input"
              autoFocus
              placeholder="Search or jump…"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Tab") {
                  event.preventDefault();
                  inputRef.current?.focus();
                  return;
                }
                onInputKeyDown(event);
              }}
              role="combobox"
              aria-autocomplete="list"
              aria-expanded="true"
              aria-controls={items.length ? listId : undefined}
              aria-activedescendant={activeId}
            />
            {items.length ? (
              <div className="atlas-quickjump-list" role="listbox" id={listId}>
                {(["Recent", "Pages", "Protocols", "Actions"] as const).flatMap(
                  (group) => {
                    const entries = items
                      .map((item, index) => ({ item, index }))
                      .filter(({ item }) => item.group === group);
                    if (!entries.length) return [];
                    const groupId = `${listId}-group-${group.toLowerCase()}`;
                    return [
                      <div key={group} role="group" aria-labelledby={groupId}>
                        <div
                          id={groupId}
                          role="presentation"
                          className="atlas-quickjump-group"
                        >
                          {group}
                        </div>
                        {entries.map(({ item, index }) => (
                          <button
                            key={item.id}
                            type="button"
                            id={`${listId}-${item.id}`}
                            className="atlas-quickjump-item"
                            role="option"
                            aria-selected={index === active}
                            onMouseEnter={() => setActive(index)}
                            onClick={() => jumpTo(item)}
                          >
                            <span>{highlightMatch(item.label, query)}</span>
                            {item.subtitle ? (
                              <small>{item.subtitle}</small>
                            ) : null}
                          </button>
                        ))}
                      </div>,
                    ];
                  },
                )}
              </div>
            ) : (
              <p className="atlas-quickjump-empty">No matching places.</p>
            )}
            <div className="atlas-quickjump-footer">
              <span>
                <kbd>↑↓</kbd> to move · <kbd>Enter</kbd> to open ·{" "}
                <kbd>Esc</kbd> to close
              </span>
            </div>
          </div>
        </>
      ) : null}
    </div>
  );
}
