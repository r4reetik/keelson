// Single sign-on, on the Users page: the OpenID Connect providers people sign in
// through, each one's form (with how to register Keelson there), trying one
// without signing anyone in, and whether people who aren't admins may still use a
// password. The client secret is typed in and never shown again.

import { useEffect, useRef, useState } from "react";
import {
  Badge,
  Banner,
  Button,
  ClipboardText,
  Dialog,
  DropdownMenu,
  Input,
  Link,
  Radio,
  Select,
  SensitiveInput,
  Switch,
  Table,
  useKumoToastManager,
} from "@cloudflare/kumo";
import {
  ArrowSquareOutIcon,
  CheckCircleIcon,
  DotsThreeIcon,
  EyeIcon,
  EyeSlashIcon,
  PencilSimpleIcon,
  PlayIcon,
  PlusIcon,
  TrashIcon,
  XCircleIcon,
} from "@phosphor-icons/react";
import {
  api,
  plural,
  ROLE_INFO,
  ROLES,
  SSO_ACCESS,
  SSO_ACCESS_INFO,
  SSO_KIND_INFO,
  SSO_KINDS,
  type PasswordSignIn,
  type Role,
  type SessionEntity,
  type SsoAccess,
  type SsoInput,
  type SsoKind,
  type SsoNotice,
  type SsoProviderRow,
  type SsoResponse,
  type SsoRule,
  type SsoTryResult,
} from "../lib.ts";
import { Card, DialogHeader, FormGrid, KeyValue, ListCard, SettingRow, SettingRows } from "./ui.tsx";
import { EntityPicker } from "./entity-picker.tsx";

const KIND_ITEMS = Object.fromEntries(SSO_KINDS.map((k) => [k, SSO_KIND_INFO[k].label])) as Record<SsoKind, string>;
const ROLE_ITEMS = Object.fromEntries(ROLES.map((r) => [r, ROLE_INFO[r].label])) as Record<Role, string>;
const PASSWORD_ITEMS: Record<PasswordSignIn, string> = { everyone: "Everyone who has one", admins: "Only admins" };

/** What to send to keep a provider as it is, with some fields changed. The stored secret stays. */
const inputOf = (p: SsoProviderRow): SsoInput => ({
  name: p.name,
  kind: p.kind,
  issuer: p.issuer,
  clientId: p.clientId,
  scopes: p.scopes,
  enabled: p.enabled,
  domains: p.domains,
  access: p.access,
  role: p.role,
  entities: p.entities,
  groupsClaim: p.groupsClaim,
  rules: p.rules,
});

/** "Anyone in acme.com", "People in 3 groups"…: who a provider lets in, in a few words. */
function whoText(p: SsoProviderRow): string {
  const where = p.domains.length ? ` in ${p.domains.join(", ")}` : "";
  if (p.access === "groups") return `People in ${plural(p.rules.length, "group")}${where}`;
  if (p.access === "anyone") return `Anyone${where}, as ${ROLE_INFO[p.role].label}`;
  return `People added here${where}`;
}

type Modal =
  | { kind: "edit"; provider: SsoProviderRow | null }
  | { kind: "remove"; provider: SsoProviderRow }
  | { kind: "tried"; result: SsoTryResult | SsoNotice }
  | null;

export function SsoSection({ data, entities, reload }: { data: SsoResponse; entities: SessionEntity[]; reload: () => Promise<void> }) {
  const toasts = useKumoToastManager();
  // Kumo's toast manager is a new object on every render, so the effect below reads it through a ref.
  const toastRef = useRef(toasts);
  toastRef.current = toasts;
  const [modal, setModal] = useState<Modal>(null);

  // Back from trying a provider: what it found waits on the server under the ID in ?sso_try=, for this admin only.
  useEffect(() => {
    const url = new URL(window.location.href);
    const id = url.searchParams.get("sso_try");
    if (!id) return;
    url.searchParams.delete("sso_try");
    history.replaceState(history.state, "", url.pathname + url.search + url.hash);
    api<SsoTryResult | SsoNotice>(`/api/sso/notices/${encodeURIComponent(id)}`)
      .then((result) => setModal({ kind: "tried", result }))
      .catch(() => toastRef.current.add({ title: "That result has expired", description: "Try the provider again.", variant: "error" }));
  }, []);

  const save = async (fn: () => Promise<unknown>, done: string) => {
    try {
      await fn();
      await reload();
      toasts.add({ title: done, variant: "success" });
      return true;
    } catch (e) {
      toasts.add({ title: "Couldn't save", description: (e as Error).message, variant: "error" });
      return false;
    }
  };
  const tryIt = (p: SsoProviderRow) => window.location.assign(`/api/sso/${p.id}/start?try=1&return=/users`);
  const providers = data.providers;
  const offered = providers.filter((p) => p.enabled);

  return (
    <>
      <ListCard
        title="Single sign-on"
        actions={
          <Button size="sm" variant="secondary" icon={<PlusIcon />} onClick={() => setModal({ kind: "edit", provider: null })}>
            Add provider
          </Button>
        }
        footer={
          <span>
            {providers.length
              ? `${plural(providers.length, "provider")}, ${offered.length} on the sign-in page`
              : "People sign in with Okta, Microsoft Entra ID, Google, Keycloak, Authentik or any other OpenID Connect provider once you add it."}
          </span>
        }
      >
        {providers.length > 0 && (
          <Table layout="auto">
            <Table.Header variant="compact">
              <Table.Row>
                <Table.Head>Provider</Table.Head>
                <Table.Head>Who signs in</Table.Head>
                <Table.Head className="whitespace-nowrap">Sign-in page</Table.Head>
                <Table.Head>People</Table.Head>
                <Table.Head className="w-12">
                  <span className="sr-only">Options</span>
                </Table.Head>
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {providers.map((p) => (
                <Table.Row key={p.id}>
                  <Table.Cell className="max-w-72">
                    <div className="truncate font-medium text-kumo-default">{p.name}</div>
                    <div className="truncate text-sm text-kumo-subtle" title={p.issuer}>
                      {SSO_KIND_INFO[p.kind].label}
                    </div>
                  </Table.Cell>
                  <Table.Cell className="max-w-72">
                    <span className="line-clamp-2">{whoText(p)}</span>
                  </Table.Cell>
                  <Table.Cell>{p.enabled ? <Badge variant="neutral">Shown</Badge> : <Badge variant="outline">Hidden</Badge>}</Table.Cell>
                  <Table.Cell className="whitespace-nowrap text-kumo-subtle">{p.people}</Table.Cell>
                  <Table.Cell>
                    <DropdownMenu>
                      <DropdownMenu.Trigger
                        render={<Button variant="ghost" size="sm" shape="square" icon={<DotsThreeIcon weight="bold" />} aria-label={`${p.name} options`} />}
                      />
                      <DropdownMenu.Content align="end">
                        <DropdownMenu.Item icon={PencilSimpleIcon} onClick={() => setModal({ kind: "edit", provider: p })}>
                          Edit
                        </DropdownMenu.Item>
                        <DropdownMenu.Item icon={PlayIcon} onClick={() => tryIt(p)}>
                          Try signing in
                        </DropdownMenu.Item>
                        <DropdownMenu.Item
                          icon={p.enabled ? EyeSlashIcon : EyeIcon}
                          onClick={() =>
                            void save(
                              () => api(`/api/sso/providers/${p.id}`, { method: "PUT", body: { ...inputOf(p), enabled: !p.enabled } }),
                              p.enabled ? `${p.name} is off the sign-in page` : `${p.name} is on the sign-in page`,
                            )
                          }
                        >
                          {p.enabled ? "Hide from the sign-in page" : "Show on the sign-in page"}
                        </DropdownMenu.Item>
                        <DropdownMenu.Separator />
                        <DropdownMenu.Item icon={TrashIcon} variant="danger" onClick={() => setModal({ kind: "remove", provider: p })}>
                          Remove
                        </DropdownMenu.Item>
                      </DropdownMenu.Content>
                    </DropdownMenu>
                  </Table.Cell>
                </Table.Row>
              ))}
            </Table.Body>
          </Table>
        )}
      </ListCard>

      {providers.length > 0 && (
        <Card title="Password sign-in">
          <SettingRows>
            <SettingRow
              title="Who can sign in with a password"
              description={
                offered.length
                  ? "With only admins, everyone else signs in through a provider, and admins keep a way in if it fails. Someone added for single sign-on has no password either way."
                  : "Show a provider on the sign-in page first: until then, a password is the only way in."
              }
            >
              <Select
                aria-label="Who can sign in with a password"
                value={data.passwords}
                disabled={!offered.length && data.passwords === "everyone"}
                onValueChange={(v) =>
                  void save(
                    () => api("/api/sso/passwords", { method: "PUT", body: { passwords: v } }),
                    v === "admins" ? "Only admins sign in with a password" : "Everyone can sign in with their password",
                  )
                }
                items={PASSWORD_ITEMS}
              />
            </SettingRow>
          </SettingRows>
        </Card>
      )}

      {modal?.kind === "edit" && (
        <ProviderDialog
          provider={modal.provider}
          redirectUri={data.redirectUri}
          taken={providers.filter((p) => p.id !== modal.provider?.id).map((p) => p.name.toLowerCase())}
          entities={entities}
          onClose={() => setModal(null)}
          onSave={(input) =>
            save(
              () =>
                modal.provider
                  ? api(`/api/sso/providers/${modal.provider.id}`, { method: "PUT", body: input })
                  : api("/api/sso/providers", { method: "POST", body: input }),
              modal.provider ? `${input.name} saved` : `${input.name} added`,
            )
          }
        />
      )}
      {modal?.kind === "remove" && (
        <RemoveDialog
          provider={modal.provider}
          onClose={() => setModal(null)}
          onConfirm={() => save(() => api(`/api/sso/providers/${modal.provider.id}`, { method: "DELETE", body: {} }), `${modal.provider.name} removed`)}
        />
      )}
      {modal?.kind === "tried" && <TriedDialog result={modal.result} entities={entities} onClose={() => setModal(null)} />}
    </>
  );
}

/** A rule as the form holds it, with a key that stays put while rows are added and removed. */
type RuleDraft = SsoRule & { key: number };
let ruleKey = 0;

function ProviderDialog({
  provider,
  redirectUri,
  taken,
  entities,
  onClose,
  onSave,
}: {
  provider: SsoProviderRow | null;
  redirectUri: string;
  taken: string[];
  entities: SessionEntity[];
  onClose: () => void;
  onSave: (input: SsoInput) => Promise<boolean>;
}) {
  const toasts = useKumoToastManager();
  const [kind, setKind] = useState<SsoKind>(provider?.kind ?? "okta");
  const [name, setName] = useState(provider?.name ?? "");
  const [issuer, setIssuer] = useState(provider?.issuer ?? "");
  const [clientId, setClientId] = useState(provider?.clientId ?? "");
  const [secret, setSecret] = useState("");
  const [scopes, setScopes] = useState(provider?.scopes ?? SSO_KIND_INFO.okta.scopes);
  const [domains, setDomains] = useState((provider?.domains ?? []).join(", "));
  const [access, setAccess] = useState<SsoAccess>(provider?.access ?? "invited");
  const [role, setRole] = useState<Role>(provider?.role ?? "viewer");
  const [limit, setLimit] = useState<number[] | null>(provider?.entities ?? null);
  const [groupsClaim, setGroupsClaim] = useState(provider?.groupsClaim ?? "groups");
  const [rules, setRules] = useState<RuleDraft[]>((provider?.rules ?? []).map((r) => ({ ...r, key: ++ruleKey })));
  const [enabled, setEnabled] = useState(provider?.enabled ?? true);
  const [busy, setBusy] = useState(false);
  const info = SSO_KIND_INFO[kind];

  // A kind fills in its usual scopes and groups claim, but never over what was typed or stored.
  const pickKind = (next: SsoKind) => {
    if (scopes === SSO_KIND_INFO[kind].scopes) setScopes(SSO_KIND_INFO[next].scopes);
    if (groupsClaim === (SSO_KIND_INFO[kind].groupsClaim ?? "groups")) setGroupsClaim(SSO_KIND_INFO[next].groupsClaim ?? "groups");
    if (SSO_KIND_INFO[next].hostedDomain && access === "groups") setAccess("invited");
    setKind(next);
  };
  const setRule = (key: number, patch: Partial<SsoRule>) => setRules((all) => all.map((r) => (r.key === key ? { ...r, ...patch } : r)));
  const clash = taken.includes(name.trim().toLowerCase());
  const domainList = domains
    .split(/[\s,;]+/)
    .map((d) => d.trim())
    .filter(Boolean);
  const complete =
    !!name.trim() &&
    !clash &&
    !!issuer.trim() &&
    !!clientId.trim() &&
    (!info.hostedDomain || domainList.length > 0) &&
    (access !== "anyone" || role === "admin" || !limit || limit.length > 0) &&
    (access !== "groups" || (rules.length > 0 && rules.every((r) => r.group.trim() && (r.role === "admin" || !r.entities || r.entities.length > 0))));
  const input = (): SsoInput => ({
    name: name.trim(),
    kind,
    issuer: issuer.trim(),
    clientId: clientId.trim(),
    ...(provider && !secret ? {} : { clientSecret: secret }),
    scopes: scopes.trim(),
    enabled,
    domains: domainList,
    access,
    role,
    entities: role === "admin" ? null : limit,
    groupsClaim: groupsClaim.trim(),
    rules: access === "groups" ? rules.map(({ key: _key, ...r }) => ({ ...r, group: r.group.trim(), entities: r.role === "admin" ? null : r.entities })) : [],
  });

  return (
    <Dialog.Root open onOpenChange={(o: boolean) => !o && onClose()}>
      <Dialog size="xl" className="max-h-[90vh] overflow-y-auto p-6">
        <DialogHeader
          title={provider ? `Edit ${provider.name}` : "Add a single sign-on provider"}
          description="People sign in to Keelson with their account at the provider. Keelson speaks OpenID Connect to it, and only reads who they are."
        />
        <form
          className="flex flex-col gap-4"
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            if (await onSave(input())) onClose();
            else setBusy(false);
          }}
        >
          <FormGrid>
            <Select className="w-full" label="Provider" hideLabel={false} value={kind} onValueChange={(v) => pickKind(v as SsoKind)} items={KIND_ITEMS} />
            <Input
              className="w-full"
              label="Name"
              placeholder={info.label}
              value={name}
              onChange={(e) => setName(e.target.value)}
              autoComplete="off"
              variant={clash ? "error" : "default"}
              error={clash ? `${name.trim()} already exists. Pick another name.` : undefined}
              description={clash ? undefined : `On the sign-in page: "Sign in with ${name.trim() || info.label}".`}
            />
          </FormGrid>

          <div className="rounded-lg bg-kumo-recessed px-4 py-3 text-sm text-kumo-default">
            <div className="font-medium">Registering Keelson with {info.label}</div>
            <ul className="m-0 mt-2 flex list-disc flex-col gap-1.5 pl-5 text-kumo-subtle">
              {info.setup.map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
            {info.docs && (
              <div className="mt-2">
                <Link href={info.docs} target="_blank" rel="noreferrer">
                  {info.label} documentation
                  <ArrowSquareOutIcon className="ml-1 inline align-[-2px]" />
                </Link>
              </div>
            )}
          </div>

          <div className="flex flex-col gap-1.5">
            <span className="text-sm font-medium text-kumo-default">Redirect URI</span>
            <ClipboardText text={redirectUri} className="w-full" onCopy={() => toasts.add({ title: "Redirect URI copied", variant: "success" })} />
            <span className="text-sm text-kumo-subtle">
              Where the provider sends people back. It is the address this page is open at; set the link URL in Settings if people use another.
            </span>
          </div>

          <Input
            className="w-full"
            label="Issuer"
            placeholder={info.issuer}
            value={issuer}
            onChange={(e) => setIssuer(e.target.value)}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            description="Keelson reads the rest from its /.well-known/openid-configuration."
          />
          <FormGrid>
            <Input
              className="w-full"
              label="Client ID"
              value={clientId}
              onChange={(e) => setClientId(e.target.value)}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
            />
            <SensitiveInput
              className="w-full"
              label="Client secret"
              value={secret}
              onChange={(e: React.ChangeEvent<HTMLInputElement>) => setSecret(e.target.value)}
              autoComplete="off"
              description={
                provider?.hasSecret ? "A secret is stored. Type a new one to replace it." : "Kept with Keelson's other credentials, never shown again."
              }
            />
          </FormGrid>
          <FormGrid>
            <Input
              className="w-full"
              label={info.hostedDomain ? "Workspace domains" : "Email domains (optional)"}
              placeholder="example.com"
              value={domains}
              onChange={(e) => setDomains(e.target.value)}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              description={
                info.hostedDomain
                  ? "Only accounts these Workspace domains manage get in."
                  : "Only people whose email address is in one of these get in. Leave empty for anyone the provider lets in."
              }
            />
            <Input
              className="w-full"
              label="Scopes"
              value={scopes}
              onChange={(e) => setScopes(e.target.value)}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              description="What Keelson asks the provider for. openid is always asked for."
            />
          </FormGrid>

          <Radio.Group legend="Who can sign in through it" appearance="card" value={access} onValueChange={(v) => setAccess(v as SsoAccess)}>
            {SSO_ACCESS.filter((a) => a !== "groups" || !info.hostedDomain).map((a) => (
              <Radio.Item key={a} value={a} label={SSO_ACCESS_INFO[a].label} description={SSO_ACCESS_INFO[a].description} />
            ))}
          </Radio.Group>

          {access === "anyone" && (
            <>
              <Select
                className="w-full"
                label="They join as"
                hideLabel={false}
                value={role}
                onValueChange={(v) => setRole(v as Role)}
                items={ROLE_ITEMS}
                description={ROLE_INFO[role].summary}
              />
              {role !== "admin" && <EntityPicker entities={entities} value={limit} onChange={setLimit} />}
            </>
          )}

          {access === "groups" && (
            <div className="flex flex-col gap-4">
              <Input
                className="w-full"
                label="Groups claim"
                value={groupsClaim}
                onChange={(e) => setGroupsClaim(e.target.value)}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                description="The claim of the ID token or user info that lists a person's groups. Try signing in to see what the provider sends."
              />
              <div className="flex flex-col gap-3">
                <span className="text-sm font-medium text-kumo-default">Groups and their roles</span>
                {rules.map((r) => (
                  <div key={r.key} className="flex flex-col gap-3 rounded-lg border border-kumo-hairline p-3">
                    <div className="grid grid-cols-1 items-end gap-3 sm:grid-cols-[minmax(0,1fr)_12rem_auto]">
                      <Input
                        className="w-full"
                        label="Group"
                        placeholder={kind === "entra" ? "Group object ID" : "keelson-analysts"}
                        value={r.group}
                        onChange={(e) => setRule(r.key, { group: e.target.value })}
                        autoComplete="off"
                        autoCapitalize="none"
                        spellCheck={false}
                      />
                      <Select
                        className="w-full"
                        label="Role"
                        hideLabel={false}
                        value={r.role}
                        onValueChange={(v) => setRule(r.key, { role: v as Role })}
                        items={ROLE_ITEMS}
                      />
                      <Button
                        type="button"
                        variant="ghost"
                        shape="square"
                        icon={<TrashIcon />}
                        aria-label={`Remove ${r.group || "this group"}`}
                        onClick={() => setRules((all) => all.filter((x) => x.key !== r.key))}
                      />
                    </div>
                    {r.role !== "admin" && <EntityPicker entities={entities} value={r.entities} onChange={(v) => setRule(r.key, { entities: v })} />}
                  </div>
                ))}
                <div>
                  <Button
                    type="button"
                    variant="secondary"
                    icon={<PlusIcon />}
                    onClick={() => setRules((all) => [...all, { key: ++ruleKey, group: "", role: "viewer", entities: null }])}
                  >
                    Add group
                  </Button>
                </div>
                <p className="m-0 text-sm text-kumo-subtle">
                  Someone in several groups gets the highest role among them, for the entities of the groups that give it.
                </p>
              </div>
            </div>
          )}

          <div className="flex items-start gap-3">
            <Switch aria-label="Show on the sign-in page" checked={enabled} onCheckedChange={(v: boolean) => setEnabled(v)} />
            <div className="min-w-0 text-sm">
              <div className="text-kumo-default" aria-hidden>
                Show on the sign-in page
              </div>
              <div className="text-kumo-subtle">
                {enabled
                  ? "Everyone who opens Keelson sees a button for it."
                  : "Hidden while you set it up: try signing in from its menu, then show it when it works."}
              </div>
            </div>
          </div>

          <div className="flex justify-end gap-2">
            <Dialog.Close
              render={(p) => (
                <Button {...p} variant="secondary">
                  Cancel
                </Button>
              )}
            />
            <Button type="submit" variant="primary" loading={busy} disabled={!complete}>
              {provider ? "Save" : "Add provider"}
            </Button>
          </div>
        </form>
      </Dialog>
    </Dialog.Root>
  );
}

function RemoveDialog({ provider, onClose, onConfirm }: { provider: SsoProviderRow; onClose: () => void; onConfirm: () => Promise<boolean> }) {
  const [busy, setBusy] = useState(false);
  return (
    <Dialog.Root open onOpenChange={(o: boolean) => !o && onClose()}>
      <Dialog size="base" className="p-6">
        <DialogHeader
          title={`Remove ${provider.name}?`}
          description={`Everyone signed in through it is signed out at once. ${
            provider.people ? `The ${plural(provider.people, "person", "people")} who used it keep their accounts, but` : "People"
          } without a password can't sign in until another provider lets them in or an admin gives them a one-time password.`}
        />
        <div className="mt-6 flex justify-end gap-2">
          <Dialog.Close
            render={(p) => (
              <Button {...p} variant="secondary">
                Cancel
              </Button>
            )}
          />
          <Button
            variant="destructive"
            loading={busy}
            onClick={async () => {
              setBusy(true);
              if (await onConfirm()) onClose();
              else setBusy(false);
            }}
          >
            Remove provider
          </Button>
        </div>
      </Dialog>
    </Dialog.Root>
  );
}

/** What trying a provider found: what it sent about the person, and what Keelson would do. */
function TriedDialog({ result, entities, onClose }: { result: SsoTryResult | SsoNotice; entities: SessionEntity[]; onClose: () => void }) {
  const names = (ids: number[] | null) =>
    ids ? ids.map((id) => entities.find((e) => e.id === id)?.name ?? "an entity that was removed").join(", ") || "no entity" : "every entity";
  return (
    <Dialog.Root open onOpenChange={(o: boolean) => !o && onClose()}>
      <Dialog size="lg" className="p-6">
        {"error" in result ? (
          <>
            <DialogHeader title="Signing in didn't work" description="Nobody was signed in. Fix what it says, then try again." />
            <Banner variant="error" icon={<XCircleIcon weight="fill" />} title={result.error} />
          </>
        ) : (
          <>
            <DialogHeader title={`What ${result.provider} sent`} description="Nobody was signed in, and nothing was changed." />
            <div className="flex flex-col gap-4">
              {result.outcome.ok ? (
                <Banner
                  variant="default"
                  icon={<CheckCircleIcon weight="fill" />}
                  title={`${result.outcome.joins ? "Would join" : "Would sign in"} as ${result.outcome.username}, ${ROLE_INFO[result.outcome.role].label}, seeing ${names(result.outcome.entities)}.`}
                />
              ) : (
                <Banner variant="error" icon={<XCircleIcon weight="fill" />} title={result.outcome.error} />
              )}
              <KeyValue
                items={[
                  ["Subject", <code key="s">{result.subject}</code>],
                  ["Email", result.email ? `${result.email}${result.emailVerified === false ? " (unverified)" : ""}` : "None it says is verified"],
                  ["Name", result.name ?? "None"],
                  ["Groups", result.groups === null ? "None sent" : result.groups.length ? result.groups.join(", ") : "None"],
                  [
                    "Claims",
                    <span key="c" className="break-words">
                      {result.claims.join(", ")}
                    </span>,
                  ],
                ]}
              />
            </div>
          </>
        )}
        <div className="mt-6 flex justify-end">
          <Button variant="primary" onClick={onClose}>
            Done
          </Button>
        </div>
      </Dialog>
    </Dialog.Root>
  );
}
