// The SQL editor: a plain textarea laid exactly over two copies of its own
// text, one coloured by Kumo's Shiki highlighter and one that marks the token an
// error points at. The textarea does the editing (caret, selection, undo, the
// browser's own keys) and the copies only show: they share its font, padding, line
// height and wrapping, and scroll with it, so the colours stay under the caret on
// long lines. No autocomplete in this pass.
//
// The one file allowed dangerouslySetInnerHTML (test/web-design.test.ts), for Shiki's
// output only, which escapes the text it colours. Kumo's CodeHighlighted isn't used:
// its copy button calls the clipboard API directly, which a team server on plain HTTP
// doesn't get.

import {
  forwardRef,
  useCallback,
  useDeferredValue,
  useEffect,
  useImperativeHandle,
  useLayoutEffect,
  useMemo,
  useRef,
  type KeyboardEvent,
  type Ref,
} from "react";
import { cn } from "@cloudflare/kumo";
import { ShikiProvider, useShikiHighlighter, type LanguageInput } from "@cloudflare/kumo/code";
import { tokenize } from "../../../src/shared/data/sql-text.ts";

/** One stable list: the provider loads these once, and a new array each render would load them again. */
const LANGS: LanguageInput[] = ["sql"];
/** What every layer shares, so each character sits in the same place in all three. */
const LAYER = "m-0 whitespace-pre px-3 py-2.5 font-mono text-sm leading-6 [tab-size:2] [font-variant-ligatures:none] [overflow-wrap:normal]";
/**
 * Room past the last line and the longest line in the copies: a textarea's scrollbars take some of its own box, so the
 * copies must be able to scroll at least as far as it does, or they would stop short of it at the bottom or the right.
 */
const ROOM = "w-fit min-w-full pr-10 pb-10";
const INDENT = "  ";

export interface SqlEditorHandle {
  /** Puts text at the caret, replacing what is selected, as one step the browser can undo. */
  insert: (text: string) => void;
  focus: () => void;
}

export interface SqlEditorProps {
  value: string;
  onChange: (sql: string) => void;
  /** Ctrl+Enter or ⌘+Enter. */
  onRun?: () => void;
  /** Where an error points, as a string index in `value`: its token is marked and scrolled to. */
  errorAt?: number | null;
  /** What a screen reader calls the editor. */
  label: string;
  /** The id of the text that describes the error, for screen readers. */
  describedBy?: string;
  rows?: number;
  readOnly?: boolean;
  className?: string;
}

/** The token an error points at, or one character there; the last character when it points past the end. */
export function errorRange(sql: string, at: number): [number, number] {
  const p = Math.max(0, Math.min(at, sql.length));
  const token = tokenize(sql).find((t) => t.start <= p && p < t.end && t.kind !== "space");
  if (token) return [token.start, token.end];
  if (p >= sql.length) return [Math.max(0, sql.length - 1), sql.length];
  return [p, p + 1];
}

export const SqlEditor = forwardRef<SqlEditorHandle, SqlEditorProps>(function SqlEditor(props, ref) {
  return (
    <ShikiProvider engine="javascript" languages={LANGS}>
      <Editor {...props} handle={ref} />
    </ShikiProvider>
  );
});

function Editor({
  value,
  onChange,
  onRun,
  errorAt = null,
  label,
  describedBy,
  rows = 12,
  readOnly,
  className,
  handle,
}: SqlEditorProps & { handle: Ref<SqlEditorHandle> }) {
  const area = useRef<HTMLTextAreaElement>(null);
  const colours = useRef<HTMLDivElement>(null);
  const marks = useRef<HTMLDivElement>(null);
  const markEl = useRef<HTMLElement>(null);
  /** A selection to restore once a value set by hand has been drawn (when the browser can't insert text itself). */
  const pending = useRef<[number, number] | null>(null);
  const change = useRef(onChange);
  change.current = onChange;

  const { highlight } = useShikiHighlighter();
  const shown = useDeferredValue(value);
  // A last empty line has no height of its own in a <pre>: a space gives it one, so both copies are as tall as the text.
  const html = useMemo(() => highlight(shown.endsWith("\n") ? `${shown} ` : shown, "sql"), [highlight, shown]);
  const mark = useMemo(() => (errorAt == null || !value ? null : errorRange(value, errorAt)), [value, errorAt]);

  const sync = () => {
    const el = area.current;
    if (!el) return;
    for (const layer of [colours.current, marks.current]) {
      if (!layer) continue;
      layer.scrollTop = el.scrollTop;
      layer.scrollLeft = el.scrollLeft;
    }
  };
  // biome-ignore lint/correctness/useExhaustiveDependencies: what is drawn changed; the copies follow the textarea's scroll
  useLayoutEffect(() => {
    const s = pending.current;
    if (s && area.current && document.activeElement === area.current) area.current.setSelectionRange(s[0], s[1]);
    pending.current = null;
    sync();
  }, [value, html, mark]);

  // A new error: bring its mark into view, a third of the way in, the way an editor jumps to a problem.
  // biome-ignore lint/correctness/useExhaustiveDependencies: only when the error moves, not on every key
  useEffect(() => {
    const el = area.current;
    const m = markEl.current;
    if (!el || !m || errorAt == null) return;
    el.scrollTop = Math.max(0, m.offsetTop - el.clientHeight / 3);
    el.scrollLeft = Math.max(0, m.offsetLeft - el.clientWidth / 3);
    sync();
  }, [errorAt]);

  /** Replaces from..to with text through the browser, so it is one step of the textarea's own undo. */
  const edit = useCallback(
    (from: number, to: number, text: string, select: [number, number]) => {
      const el = area.current;
      if (!el || readOnly) return;
      el.focus();
      el.setSelectionRange(from, to);
      if (document.execCommand("insertText", false, text)) {
        el.setSelectionRange(select[0], select[1]);
        return;
      }
      // A browser without insertText for textareas: change the value ourselves (it then has no undo step).
      pending.current = select;
      change.current(el.value.slice(0, from) + text + el.value.slice(to));
    },
    [readOnly],
  );

  useImperativeHandle(
    handle,
    () => ({
      insert: (text: string) => {
        const el = area.current;
        if (!el) return;
        const at = el.selectionStart;
        edit(at, el.selectionEnd, text, [at + text.length, at + text.length]);
      },
      focus: () => area.current?.focus(),
    }),
    [edit],
  );

  const onKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      onRun?.();
      return;
    }
    // Tab indents here, so Escape is the way out of the editor by keyboard (a second Escape closes a dialog it is in).
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      e.currentTarget.blur();
      return;
    }
    if (e.key !== "Tab" || e.altKey || e.ctrlKey || e.metaKey || readOnly) return;
    e.preventDefault();
    const { selectionStart: s, selectionEnd: t, value: v } = e.currentTarget;
    const several = v.slice(s, t).includes("\n");
    if (!e.shiftKey && !several) {
      edit(s, t, INDENT, [s + INDENT.length, s + INDENT.length]);
      return;
    }
    // The lines the selection touches; one that ends at a line's very start doesn't take that line.
    const start = v.lastIndexOf("\n", s - 1) + 1;
    const last = t > s && v[t - 1] === "\n" ? t - 1 : t;
    const nl = v.indexOf("\n", last);
    const end = nl < 0 ? v.length : nl;
    const lines = v.slice(start, end).split("\n");
    if (!e.shiftKey) {
      const next = lines.map((l) => INDENT + l).join("\n");
      edit(start, end, next, [s + INDENT.length, start + next.length]);
      return;
    }
    const cut = lines.map((l) => (l.startsWith(INDENT) ? INDENT.length : /^[ \t]/.test(l) ? 1 : 0));
    if (cut.every((c) => c === 0)) return;
    const next = lines.map((l, i) => l.slice(cut[i])).join("\n");
    edit(start, end, next, several ? [start, start + next.length] : [Math.max(start, s - cut[0]), Math.max(start, t - cut[0])]);
  };

  return (
    <div
      className={cn(
        "relative min-w-0 overflow-hidden rounded-lg bg-kumo-control ring ring-kumo-line focus-within:ring-[1.5px] focus-within:ring-kumo-focus/50",
        mark && "ring-kumo-danger",
        className,
      )}
    >
      {/* The mark is under the colours, so its tint shows behind the text instead of covering it. */}
      <div ref={marks} aria-hidden inert className={cn(LAYER, "pointer-events-none absolute inset-0 overflow-hidden text-transparent")}>
        <div className={ROOM}>
          {mark ? (
            <>
              {value.slice(0, mark[0])}
              <mark
                ref={markEl}
                className="rounded-sm bg-kumo-danger-tint text-transparent underline decoration-kumo-danger decoration-wavy underline-offset-4"
              >
                {value.slice(mark[0], mark[1]) || " "}
              </mark>
              {value.slice(mark[1])}
            </>
          ) : null}
        </div>
      </div>
      {html == null ? (
        // Shiki is still loading (or couldn't colour this): the text plain, so nothing jumps when the colours arrive.
        <div ref={colours} aria-hidden inert className={cn(LAYER, "pointer-events-none absolute inset-0 overflow-hidden text-kumo-default")}>
          <div className={ROOM}>{shown} </div>
        </div>
      ) : (
        <div
          ref={colours}
          aria-hidden
          inert
          className={cn(
            LAYER,
            "kumo-shiki pointer-events-none absolute inset-0 overflow-hidden",
            "[&_pre]:!m-0 [&_pre]:!bg-transparent [&_pre]:!p-0 [&_pre]:[font:inherit] [&_pre]:outline-none",
            "[&_code]:[font:inherit] [&_code]:!block [&_code]:!w-fit [&_code]:!min-w-full [&_code]:!pr-10 [&_code]:!pb-10",
          )}
          // Shiki's HTML: the SQL's own text, escaped, in coloured spans. The one place the web app sets HTML (test/web-design.test.ts).
          // biome-ignore lint/security/noDangerouslySetInnerHtml: Shiki escapes the text it colours, and the layer is inert and hidden from assistive technology
          dangerouslySetInnerHTML={{ __html: html }}
        />
      )}
      <textarea
        ref={area}
        aria-label={label}
        aria-invalid={mark ? true : undefined}
        aria-describedby={describedBy}
        value={value}
        rows={rows}
        readOnly={readOnly}
        wrap="off"
        spellCheck={false}
        autoCapitalize="off"
        autoComplete="off"
        autoCorrect="off"
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={onKeyDown}
        onScroll={sync}
        className={cn(
          LAYER,
          "relative block w-full resize-y overflow-auto border-0 bg-transparent text-transparent caret-kumo-default outline-none",
          "selection:bg-kumo-info-tint selection:text-transparent",
        )}
      />
    </div>
  );
}
