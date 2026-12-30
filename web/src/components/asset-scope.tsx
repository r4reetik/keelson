// "Copy asset scope" on the Attack surface page: one click puts an entity's own
// domains and public addresses on the clipboard, one per line, to paste into a tool
// that takes a list of assets to test or watch. With several entities in view it asks
// which, since each may be a different company and their assets are never joined. What
// was left out, and why, is a click away in the message that says what was copied.

import { Button, DropdownMenu, useKumoToastManager } from "@cloudflare/kumo";
import { CopyIcon } from "@phosphor-icons/react";
import { assetScopeText, dateTime, plural, type AssetScope } from "../lib.ts";
import { copyText } from "./selection.tsx";
import { useFullList } from "./full-list.tsx";

const LABEL = "Copy asset scope";

/** `scopes` is null until the page has them: they are read ahead, since a browser may refuse a copy that waited for a request. */
export function AssetScopeButton({ scopes }: { scopes: AssetScope[] | null }) {
  const toasts = useKumoToastManager();
  const openList = useFullList();

  const showLeftOut = (s: AssetScope) =>
    openList({
      title: `Left out of ${s.entity}'s asset scope`,
      description: "A tool acts on every line it is given, so Keelson lists only what your accounts show is yours. Add a line by hand if you know it is.",
      noun: ["entry", "entries"],
      columns: [
        { label: "Name", value: (r) => r.name, copy: { label: "Names", what: ["name", "names"] } },
        { label: "Why", value: (r) => r.why },
      ],
      rows: s.leftOut,
      keyOf: (r) => `${r.name}/${r.why}`,
      file: "keelson-asset-scope-left-out",
    });

  const copy = async (s: AssetScope) => {
    const actions = s.leftOut.length ? { actions: [{ children: `See what was left out (${s.leftOut.length})`, onClick: () => showLeftOut(s) }] } : {};
    if (!s.domains.length && !s.addresses.length) {
      toasts.add({
        title: `Nothing to copy for ${s.entity}`,
        description: "Its accounts in view hold no domain or public address.",
        variant: "info",
        ...actions,
      });
      return;
    }
    try {
      await copyText(assetScopeText(s));
      toasts.add({
        title: `Copied ${s.entity}'s asset scope`,
        description: `${plural(s.domains.length, "domain")} and ${plural(s.addresses.length, "address", "addresses")}, one per line, as of ${dateTime(s.scannedAt)}. Addresses change hands, so copy it again before each test.`,
        variant: "success",
        ...actions,
      });
    } catch (e) {
      toasts.add({ title: "Couldn't copy", description: (e as Error).message, variant: "error" });
    }
  };

  const button = (onClick?: () => void) => (
    <Button
      variant="secondary"
      icon={<CopyIcon />}
      disabled={!scopes?.length}
      title="The entity's own domains and public addresses, one per line, for a penetration testing or asset discovery tool"
      onClick={onClick}
    >
      {LABEL}
    </Button>
  );
  if (!scopes || scopes.length < 2) return button(() => scopes?.[0] && void copy(scopes[0]));
  return (
    <DropdownMenu>
      <DropdownMenu.Trigger render={button()} />
      <DropdownMenu.Content>
        {scopes.map((s) => (
          <DropdownMenu.Item key={s.entityId} onClick={() => void copy(s)}>
            {s.entity}
          </DropdownMenu.Item>
        ))}
      </DropdownMenu.Content>
    </DropdownMenu>
  );
}
