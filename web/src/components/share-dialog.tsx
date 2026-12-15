// Sharing a saved query or dashboard: private, one entity the user may see,
// or every entity. Sharing never copies results: whoever opens the item runs it in their
// own view with their own access. "Every entity" reaches everyone who isn't limited to
// some entities, so it isn't offered to someone who is. Making someone else's item
// private gives it back to its owner, and the dialog says so; the page then lets it go
// (`onGone`), since the person who made the change no longer sees it. Without sign-in there is
// nobody to share with, so the pages don't offer this dialog and say so once instead.

import { useMemo, useRef, useState } from "react";
import { Button, Dialog, Select, useKumoToastManager } from "@cloudflare/kumo";
import type { SavedItemMeta, SharingInput, Visibility } from "../../../src/shared/data/api.ts";
import { api } from "../lib.ts";
import { messageOf, privateText, privateToast, stillSeen } from "../lib/query.ts";
import { useShell } from "../shell.tsx";
import { DialogHeader } from "./ui.tsx";

export const EVERY_ENTITY = "Every entity";
export const EVERY_ENTITY_TEXT = "Everyone who isn't limited to some entities. People limited to some entities won't see it.";

/** Who sees a saved item, in a word or two: Private, the entity's name, or Every entity. */
export function audienceLabel(m: Pick<SavedItemMeta, "visibility" | "entityId" | "entityName">): string {
  if (m.visibility === "private") return "Private";
  if (m.visibility === "instance") return EVERY_ENTITY;
  return m.entityName ?? "An entity";
}

/** The Select's key for each choice: "private", "instance", or "e:<entity ID>". */
const keyOf = (m: Pick<SavedItemMeta, "visibility" | "entityId">) => (m.visibility === "entity" ? `e:${m.entityId}` : m.visibility);
function sharingOf(key: string): SharingInput {
  if (key.startsWith("e:")) return { visibility: "entity", entityId: Number(key.slice(2)) };
  return { visibility: key as Exclude<Visibility, "entity">, entityId: null };
}

export function ShareDialog<T extends SavedItemMeta & { id: number | string; title: string }>({
  base,
  item,
  onClose,
  onShared,
  onGone,
}: {
  /** "/api/queries" or "/api/dashboards". */
  base: string;
  item: T;
  onClose: () => void;
  onShared: (next: T) => void;
  /** The item went back to its owner, and the user no longer sees it: every change to it would answer 404. */
  onGone: () => void;
}) {
  const { session, limited } = useShell();
  const toasts = useKumoToastManager();
  const toast = useRef(toasts);
  toast.current = toasts;
  const [key, setKey] = useState(keyOf(item));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const items = useMemo(() => {
    const list: Record<string, string> = { private: "Private" };
    for (const e of session.entities ?? []) list[`e:${e.id}`] = e.name;
    // An entity the item is shared with stays nameable, even when the list above doesn't hold it.
    if (item.visibility === "entity" && !(`e:${item.entityId}` in list)) list[`e:${item.entityId}`] = item.entityName ?? "Its entity";
    if (!limited || item.visibility === "instance") list.instance = EVERY_ENTITY;
    return list;
  }, [session.entities, limited, item.visibility, item.entityId, item.entityName]);

  const what = base.endsWith("dashboards") ? "dashboard" : "query";
  const description =
    key === "private"
      ? privateText(item, what)
      : key === "instance"
        ? EVERY_ENTITY_TEXT
        : `Everyone who may see ${items[key]} sees this ${what}, and runs it in their own view.`;

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      const next = await api<T>(`${base}/${encodeURIComponent(String(item.id))}/sharing`, { method: "PUT", body: sharingOf(key) });
      if (stillSeen(next)) onShared(next);
      else onGone();
      toast.current.add({
        title: key === "private" ? privateToast(item.title, next) : `${item.title} is shared with ${audienceLabel(next)}`,
        variant: "success",
      });
      onClose();
    } catch (e) {
      setError(messageOf(e));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog size="base" className="p-6">
        <DialogHeader
          title={`Share ${item.title}`}
          description="Sharing never copies results: whoever opens it runs it in their own view, with their own access."
        />
        <Select
          label="Who sees it"
          items={items}
          value={key}
          onValueChange={(v) => v && setKey(String(v))}
          description={description}
          error={error ?? undefined}
        />
        <div className="mt-6 flex justify-end gap-2">
          <Dialog.Close
            render={(p) => (
              <Button {...p} variant="secondary">
                Cancel
              </Button>
            )}
          />
          <Button variant="primary" loading={saving} disabled={key === keyOf(item)} onClick={() => void save()}>
            Save
          </Button>
        </div>
      </Dialog>
    </Dialog.Root>
  );
}
