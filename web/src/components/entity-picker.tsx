// Tick boxes for the entities someone sees, on the Users page and in a single
// sign-on provider's rules: "All entities" by default, or some of them.

import { Checkbox } from "@cloudflare/kumo";
import type { SessionEntity } from "../lib.ts";

/**
 * Tick boxes for the entities someone sees: "All entities" by default, which also covers entities added later.
 * Unticking it shows one box per entity. `value` is null for every entity.
 */
export function EntityPicker({ entities, value, onChange }: { entities: SessionEntity[]; value: number[] | null; onChange: (v: number[] | null) => void }) {
  const toggle = (id: number, on: boolean) => {
    const next = new Set(value ?? []);
    if (on) next.add(id);
    else next.delete(id);
    onChange([...next].sort((a, b) => a - b));
  };
  return (
    <fieldset className="m-0 flex min-w-0 flex-col gap-2 border-0 p-0">
      <legend className="mb-2 p-0 text-sm font-medium text-kumo-default">Entities</legend>
      <Checkbox
        label="All entities, including ones added later"
        checked={!value}
        onCheckedChange={(v: boolean) => onChange(v ? null : entities.length === 1 ? [entities[0].id] : [])}
      />
      {value && (
        <div className="ml-6 flex flex-col gap-2">
          {entities.map((e) => (
            <Checkbox key={e.id} label={e.name} checked={value.includes(e.id)} onCheckedChange={(v: boolean) => toggle(e.id, v)} />
          ))}
        </div>
      )}
      <p className="m-0 text-sm text-kumo-subtle">
        {value
          ? value.length
            ? "They see only these entities' accounts and findings, and their role applies there."
            : "Pick at least one entity."
          : "Their role applies to every entity."}
      </p>
    </fieldset>
  );
}
