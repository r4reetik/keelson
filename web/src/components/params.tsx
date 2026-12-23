// A query's or dashboard's parameters: one field per :name, each asked for the
// way its type says (a date with a calendar, a severity or an account picked from what
// the view holds, a check or an owner from Keelson's own lists), and the editor the
// Save dialog uses to say how each parameter is asked for. Values are always bound,
// never put into SQL; a multiple one is bound as a JSON array for has_item().

import { useEffect, useMemo, useRef, useState } from "react";
import { Autocomplete, Button, Combobox, DatePicker, Field, Input, Popover, Select, Switch, TagInput } from "@cloudflare/kumo";
import { CalendarBlankIcon } from "@phosphor-icons/react";
import type { ParamDef, ParamType, QueryParamValue } from "../../../src/shared/data/api.ts";
import type { FrameworkId } from "../../../src/shared/compliance.ts";
import {
  dateOnly,
  PROVIDER_INFO,
  PROVIDERS,
  SEVERITIES,
  SEVERITY_LABEL,
  STATUS_LABEL,
  TRIAGE_STATUSES,
  type ChecksResponse,
  type OwnersResponse,
} from "../lib.ts";
import { useApi } from "../lib/api.ts";
import { bindValue, isDate, labelOf, listValue, pickItems } from "../lib/query.ts";
import { useScopedApi, useShell } from "../shell.tsx";
import { FormGrid } from "./ui.tsx";

/** How each type is described where a parameter is set up. A new type doesn't compile until it has a name here. */
export const PARAM_TYPES: Record<ParamType, string> = {
  text: "Text",
  number: "Number",
  date: "Date",
  choice: "One of a list",
  severity: "Severity",
  status: "Triage status",
  platform: "Platform",
  account: "Account",
  entity: "Entity",
  check: "Check",
  category: "Category",
  framework: "Framework",
  owner: "Owner",
};
/** Types that take one value only. */
export const SINGLE_ONLY: ReadonlySet<ParamType> = new Set<ParamType>(["text", "number", "date", "entity"]);

const FRAMEWORK_LABEL: Record<FrameworkId, string> = {
  iso27001: "ISO/IEC 27001:2022",
  "pci-dss": "PCI DSS v4.0.1",
  soc2: "SOC 2",
  iso42001: "ISO/IEC 42001:2023",
  "nist-csf": "NIST CSF 2.0",
  cis: "CIS Controls v8.1",
  hipaa: "HIPAA Security Rule",
};
const ANY = "\u0000any";

interface FieldProps {
  def: ParamDef;
  value: QueryParamValue;
  onChange: (v: QueryParamValue) => void;
}

/** The choices a picked type offers: value → what people read. */
function useChoices(def: ParamDef): Record<string, string> {
  const { view, session } = useShell();
  return useMemo(() => {
    switch (def.type) {
      case "choice":
        return Object.fromEntries((def.choices ?? []).map((c) => [c, c]));
      case "severity":
        return Object.fromEntries(SEVERITIES.map((s) => [s, SEVERITY_LABEL[s]]));
      case "status":
        return Object.fromEntries(TRIAGE_STATUSES.map((s) => [s, STATUS_LABEL[s]]));
      case "platform":
        // Sonar last, as the pickers show it.
        return Object.fromEntries(PROVIDERS.map((p) => [p, PROVIDER_INFO[p].label]));
      case "framework":
        return FRAMEWORK_LABEL;
      case "account":
        return Object.fromEntries(
          view.accounts.map((a) => [a.id, view.providers.length > 1 ? `${a.display} (${PROVIDER_INFO[a.provider].label})` : a.display]),
        );
      case "entity": {
        const inView = new Set(view.accounts.map((a) => a.entityId));
        return Object.fromEntries((session.entities ?? []).filter((e) => inView.has(e.id)).map((e) => [String(e.id), e.name]));
      }
      default:
        return {};
    }
  }, [def.type, def.choices, view, session.entities]);
}

/** A value picked from a list: one, or several for a multiple parameter. */
function PickField({ def, value, onChange }: FieldProps) {
  const { session } = useShell();
  const choices = useChoices(def);
  const current = value == null ? ANY : String(value);
  // A value the view doesn't offer (an account or entity outside it, from a default or a link) is still what the query
  // is bound to: the field names it, and picking Any clears it, or, in a multiple picker, unticking it does.
  const held = useMemo(() => (def.multiple ? listValue(value) : current === ANY ? [] : [current]), [def.multiple, value, current]);
  const items = useMemo(
    () =>
      pickItems(choices, held, (v) => {
        const name =
          def.type === "account"
            ? session.accounts?.find((a) => a.id === v)?.display
            : def.type === "entity"
              ? session.entities?.find((e) => String(e.id) === v)?.name
              : undefined;
        return `${name ?? v} (not in this view)`;
      }),
    [choices, held, def.type, session.accounts, session.entities],
  );
  if (def.multiple)
    return (
      <Select<string, true>
        multiple
        label={def.label}
        required={def.required}
        placeholder={def.required ? "Pick one or more" : "Any"}
        items={items}
        value={held}
        onValueChange={(v) => onChange(bindValue(def, (v as string[]) ?? []))}
        renderValue={(v) => (v.length <= 2 ? v.map((x) => items[x] ?? x).join(", ") : `${v.length} picked`)}
      />
    );
  return (
    <Select
      label={def.label}
      required={def.required}
      items={def.required ? items : { [ANY]: "Any", ...items }}
      value={current}
      placeholder={def.required ? "Pick one" : undefined}
      onValueChange={(v) => onChange(v == null || v === ANY ? null : bindValue(def, [v]))}
    />
  );
}

/** Text or a number, committed when the field is left or Enter is pressed, so a dashboard doesn't run on every key. */
function TypedField({ def, value, onChange }: FieldProps) {
  const shown = value == null ? "" : String(value);
  const [text, setText] = useState(shown);
  useEffect(() => setText(shown), [shown]);
  const number = def.type === "number";
  const bad = number && text.trim() !== "" && !Number.isFinite(Number(text));
  const commit = () => {
    if (bad) return;
    const next = text.trim() === "" ? null : bindValue(def, [text]);
    if (next !== value) onChange(next);
  };
  return (
    <Input
      label={def.label}
      required={def.required}
      inputMode={number ? "decimal" : undefined}
      value={text}
      maxLength={number ? 40 : 10_000}
      placeholder={def.required ? undefined : "Any"}
      variant={bad ? "error" : "default"}
      error={bad ? "Enter a number." : undefined}
      onChange={(e) => setText(e.target.value)}
      onBlur={commit}
      onKeyDown={(e) => {
        if (e.key === "Enter") commit();
      }}
    />
  );
}

const ymd = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
const localDay = (s: string) => {
  const [y, m, d] = s.split("-").map(Number);
  return new Date(y, m - 1, d);
};

/** A day, picked on Kumo's calendar. */
function DateField({ def, value, onChange }: FieldProps) {
  const [open, setOpen] = useState(false);
  const day = typeof value === "string" && isDate(value) ? value : null;
  return (
    <Field label={def.label} required={def.required}>
      <Popover open={open} onOpenChange={setOpen}>
        <Popover.Trigger
          render={
            <Button variant="secondary" icon={<CalendarBlankIcon />} className="w-full justify-start">
              {day ? dateOnly(day) : def.required ? "Pick a day" : "Any day"}
            </Button>
          }
        />
        <Popover.Portal>
          <Popover.Positioner side="bottom" align="start" sideOffset={6}>
            <Popover.Popup className="p-3">
              <DatePicker
                mode="single"
                selected={day ? localDay(day) : undefined}
                defaultMonth={day ? localDay(day) : undefined}
                onChange={(d?: Date) => {
                  onChange(d ? ymd(d) : null);
                  setOpen(false);
                }}
              />
              {!def.required && day && (
                <div className="mt-2 flex justify-end">
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      onChange(null);
                      setOpen(false);
                    }}
                  >
                    Any day
                  </Button>
                </div>
              )}
            </Popover.Popup>
          </Popover.Positioner>
        </Popover.Portal>
      </Popover>
    </Field>
  );
}

/** What Keelson already knows for a check, a category, a framework or an owner: ID → what people read. */
function useSuggestions(type: ParamType): Map<string, string> {
  const { view } = useShell();
  const wants = type === "check" || type === "category";
  const checks = useScopedApi<ChecksResponse>(wants ? "/api/checks" : null);
  const ids = type === "owner" ? [...new Set(view.accounts.map((a) => a.id))].sort().join(",") : "";
  const owners = useApi<OwnersResponse>(ids ? `/api/owners?accounts=${encodeURIComponent(ids)}` : null);
  return useMemo(() => {
    if (type === "check") return new Map((checks.data?.checks ?? []).map((c) => [c.id, c.title]));
    if (type === "category") return new Map([...new Set((checks.data?.checks ?? []).map((c) => c.category))].sort().map((c) => [c, c]));
    return new Map((owners.data?.owners ?? []).map((o) => [o, o]));
  }, [type, checks.data, owners.data]);
}

/** Free text with Keelson's suggestions, for one value; chips picked from them, for several. */
function SuggestField({ def, value, onChange }: FieldProps) {
  const known = useSuggestions(def.type);
  const items = useMemo(() => [...known.keys()], [known]);
  const shown = value == null ? "" : String(value);
  const [text, setText] = useState(shown);
  // What is typed now, for a commit in the same event as the change that set it (Enter on a suggestion).
  const latest = useRef(shown);
  useEffect(() => {
    setText(shown);
    latest.current = shown;
  }, [shown]);
  const commit = () => {
    const t = latest.current.trim();
    const next = t === "" ? null : bindValue(def, [t]);
    if (next !== value) onChange(next);
  };
  if (def.multiple) {
    const picked = listValue(value);
    return (
      <Combobox
        multiple
        label={def.label}
        required={def.required}
        items={items}
        value={picked}
        itemToStringLabel={(id: string) => (known.get(id) && known.get(id) !== id ? `${id} ${known.get(id)}` : id)}
        onValueChange={(v: string[]) => onChange(bindValue(def, v ?? []))}
      >
        <Combobox.TriggerMultipleWithInput
          placeholder={picked.length ? "" : def.required ? "Pick one or more" : "Any"}
          value={picked}
          renderItem={(id: string) => <Combobox.Chip key={id}>{id}</Combobox.Chip>}
        />
        <Combobox.Content>
          <Combobox.List>
            {(id: string) => (
              <Combobox.Item key={id} value={id}>
                <Suggestion id={id} text={known.get(id)} />
              </Combobox.Item>
            )}
          </Combobox.List>
          <Combobox.Empty>Nothing matches.</Combobox.Empty>
        </Combobox.Content>
      </Combobox>
    );
  }
  return (
    // Typing is committed when the field is left or Enter is pressed; picking a suggestion is a choice made at once.
    // biome-ignore lint/a11y/noStaticElementInteractions: it only hears the input inside it, which Kumo's Autocomplete doesn't let us reach
    <div
      onBlur={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) commit();
      }}
      onKeyDown={(e) => {
        if (e.key === "Enter") commit();
      }}
    >
      <Autocomplete
        label={def.label}
        required={def.required}
        items={items}
        value={text}
        onValueChange={(v: string) => {
          setText(v);
          latest.current = v;
          if (known.has(v)) commit();
        }}
        openOnInputClick
        limit={12}
      >
        <Autocomplete.InputGroup placeholder={def.required ? undefined : "Any"} />
        <Autocomplete.Content>
          <Autocomplete.List>
            {(id: string) => (
              <Autocomplete.Item key={id} value={id}>
                <Suggestion id={id} text={known.get(id)} />
              </Autocomplete.Item>
            )}
          </Autocomplete.List>
        </Autocomplete.Content>
      </Autocomplete>
    </div>
  );
}

function Suggestion({ id, text }: { id: string; text: string | undefined }) {
  if (!text || text === id) return <span>{id}</span>;
  return (
    <span className="flex min-w-0 items-baseline gap-2">
      <span className="shrink-0 font-mono text-xs">{id}</span>
      <span className="truncate text-kumo-subtle">{text}</span>
    </span>
  );
}

/** One parameter's field, by its type. */
export function ParamField(props: FieldProps) {
  switch (props.def.type) {
    case "text":
    case "number":
      return <TypedField {...props} />;
    case "date":
      return <DateField {...props} />;
    case "check":
    case "category":
    case "owner":
      return <SuggestField {...props} />;
    default:
      return <PickField {...props} />;
  }
}

/** The fields of a query's or dashboard's parameters, side by side. */
export function ParamFields({
  defs,
  values,
  onChange,
}: {
  defs: readonly ParamDef[];
  values: Record<string, QueryParamValue>;
  onChange: (name: string, value: QueryParamValue) => void;
}) {
  if (!defs.length) return null;
  return (
    <FormGrid cols={4}>
      {defs.map((d) => (
        <ParamField key={d.name} def={d} value={values[d.name] ?? null} onChange={(v) => onChange(d.name, v)} />
      ))}
    </FormGrid>
  );
}

// ── Setting a parameter up ──────────────────────────────────────────────────────

/** The parameters for the names a query uses: the ones already set up, in the order the SQL uses them, and plain text for new ones. */
export function defsFor(names: readonly string[], known: readonly ParamDef[]): ParamDef[] {
  const byName = new Map(known.map((d) => [d.name, d]));
  return names.map((n) => byName.get(n) ?? { name: n, label: labelOf(n), type: "text", default: null });
}

/** A parameter's default as a field shows it, and back. */
const defaultValue = (def: ParamDef): QueryParamValue => bindValue(def, Array.isArray(def.default) ? def.default : [def.default]);
const toDefault = (def: ParamDef, v: QueryParamValue): ParamDef["default"] => {
  if (def.multiple) {
    const list = listValue(v);
    return list.length ? list : null;
  }
  return typeof v === "boolean" ? String(v) : v;
};

/** How each parameter is asked for: its label, type, whether it takes several values or must be filled in, its choices and default. */
export function ParamEditor({
  defs,
  onChange,
  empty = "The query has no parameters. Write :name in the SQL to ask for a value when it runs.",
}: {
  defs: ParamDef[];
  onChange: (defs: ParamDef[]) => void;
  /** What to say when nothing uses a parameter. */
  empty?: string;
}) {
  if (!defs.length) return <p className="m-0 text-sm text-kumo-subtle">{empty}</p>;
  const set = (i: number, patch: Partial<ParamDef>) =>
    onChange(
      defs.map((d, j) => {
        if (j !== i) return d;
        const next: ParamDef = { ...d, ...patch };
        if (SINGLE_ONLY.has(next.type)) delete next.multiple;
        if (next.type !== "choice") delete next.choices;
        // A default the new type can't take is dropped rather than kept to fail on save.
        const kept = defaultValue({ ...next, default: d.default });
        return { ...next, default: patch.default !== undefined ? next.default : toDefault(next, kept) };
      }),
    );
  return (
    <div className="flex flex-col divide-y divide-kumo-hairline">
      {defs.map((d, i) => (
        <div key={d.name} className="flex flex-col gap-3 py-3 first:pt-0 last:pb-0">
          <div className="font-mono text-sm text-kumo-default">:{d.name}</div>
          <FormGrid>
            <Input label="Label" value={d.label} maxLength={60} onChange={(e) => set(i, { label: e.target.value })} />
            <Select label="Type" items={PARAM_TYPES} value={d.type} onValueChange={(v) => set(i, { type: v as ParamType })} />
          </FormGrid>
          {d.type === "choice" && (
            <TagInput
              label="Choices"
              value={d.choices ?? []}
              onValueChange={(choices: string[]) => set(i, { choices: choices.map((c) => c.slice(0, 200)).slice(0, 50) })}
            />
          )}
          <FormGrid>
            <ParamField def={{ ...d, label: "Default", required: false }} value={defaultValue(d)} onChange={(v) => set(i, { default: toDefault(d, v) })} />
            <div className="flex flex-col gap-2 pt-1 text-sm text-kumo-default">
              {!SINGLE_ONLY.has(d.type) && (
                <span className="inline-flex items-center gap-2">
                  <Switch aria-label="Several values" checked={!!d.multiple} onCheckedChange={(v: boolean) => set(i, { multiple: v || undefined })} />
                  <span aria-hidden>Several values (use has_item(:{d.name}, column))</span>
                </span>
              )}
              <span className="inline-flex items-center gap-2">
                <Switch aria-label="Must be filled in" checked={!!d.required} onCheckedChange={(v: boolean) => set(i, { required: v || undefined })} />
                <span aria-hidden>Must be filled in</span>
              </span>
            </div>
          </FormGrid>
        </div>
      ))}
    </div>
  );
}
