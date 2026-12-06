"use client";

import { useId, useState, type ComponentProps, type KeyboardEvent } from "react";
import { cn } from "@/lib/utils";
import { Input } from "@/components/ui/input";

/** How many suggestions the list shows at once. */
const MAX_SHOWN = 20;

/**
 * MOBI-WAF: the suggestions matching what has been typed: values starting
 * with it first, then values containing it elsewhere, case ignored; none
 * until something is typed. An exact match alone is not offered.
 */
export function matchSuggestions(suggestions: readonly string[], typed: string, limit = MAX_SHOWN): string[] {
  const text = typed.trim().toLowerCase();
  if (!text) return [];
  const unique = Array.from(new Set(suggestions.filter((value) => value.length > 0)));
  const starts: string[] = [];
  const contains: string[] = [];
  for (const value of unique) {
    const lower = value.toLowerCase();
    if (lower === text) continue;
    if (lower.startsWith(text)) starts.push(value);
    else if (lower.includes(text)) contains.push(value);
  }
  return [...starts, ...contains].slice(0, limit);
}

export type SuggestInputProps = Omit<ComponentProps<typeof Input>, "value" | "onChange" | "list"> & {
  value: string;
  onValueChange: (value: string) => void;
  /** Values offered under the field, filtered by what is typed. */
  suggestions: readonly string[];
  /** Suggestions are addresses, paths or codes: show them in mono. Default true. */
  mono?: boolean;
};

/**
 * MOBI-WAF: a text field with a list of matching suggestions under it (a
 * combobox), in place of a <datalist>, which browsers show unreliably inside
 * a popover. Arrow keys move through the list, Enter or a click fills the
 * field, Escape closes the list. Enter with no suggestion highlighted goes to
 * the form as usual.
 */
export function SuggestInput({ value, onValueChange, suggestions, mono = true, className, onKeyDown, onFocus, onBlur, ...props }: SuggestInputProps) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1);
  const listId = useId();
  const shown = matchSuggestions(suggestions, value);
  const showList = open && shown.length > 0;
  const index = active < shown.length ? active : -1;

  function choose(choice: string) {
    onValueChange(choice);
    setOpen(false);
    setActive(-1);
  }

  function handleKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (!showList) {
        setOpen(true);
        setActive(event.key === "ArrowDown" ? 0 : shown.length - 1);
      } else {
        // Cycle through the suggestions and back to the typed text (-1).
        const positions = shown.length + 1;
        const next = (index + 1 + (event.key === "ArrowDown" ? 1 : -1) + positions) % positions;
        setActive(next - 1);
      }
    } else if (event.key === "Enter" && showList && index >= 0) {
      event.preventDefault();
      choose(shown[index]);
    } else if (event.key === "Escape" && showList) {
      setOpen(false);
      setActive(-1);
    }
    onKeyDown?.(event);
  }

  return (
    <div className="relative">
      <Input
        {...props}
        role="combobox"
        aria-autocomplete="list"
        aria-expanded={showList}
        aria-controls={listId}
        aria-activedescendant={showList && index >= 0 ? `${listId}-${index}` : undefined}
        value={value}
        onChange={(event) => {
          onValueChange(event.target.value);
          setOpen(true);
          setActive(-1);
        }}
        onFocus={(event) => {
          setOpen(true);
          onFocus?.(event);
        }}
        onBlur={(event) => {
          setOpen(false);
          setActive(-1);
          onBlur?.(event);
        }}
        onKeyDown={handleKeyDown}
        autoComplete="off"
        className={className}
      />
      {showList && (
        <ul
          id={listId}
          role="listbox"
          aria-label="Suggestions"
          className="absolute left-0 top-full z-50 m-0 mt-1 max-h-64 w-full list-none overflow-y-auto rounded-lg border border-line2 bg-panel p-1 shadow-overlay"
        >
          {shown.map((choice, i) => (
            <li
              key={choice}
              id={`${listId}-${i}`}
              role="option"
              aria-selected={i === index}
              onMouseEnter={() => setActive(i)}
              // Keep the focus in the field so the list is not closed before the click.
              onMouseDown={(event) => event.preventDefault()}
              onClick={() => choose(choice)}
              title={choice}
              className={cn("cursor-pointer truncate rounded-md px-2.5 py-1.5 text-[13px]", mono && "num", i === index && "bg-raise")}
            >
              {choice}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
