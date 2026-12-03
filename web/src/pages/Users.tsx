// User management, for admins: who can sign in, what each person can do, which
// entities they see (every entity, or only some: an agency gives a client's
// people their own entity), and the single sign-on providers they sign in through.
// New people and password resets get a one-time password, shown once here, which
// the admin hands over and the person replaces when they first sign in; someone
// added for single sign-on gets none.

import { useState } from "react";
import { Badge, Button, ClipboardText, Dialog, DropdownMenu, Input, Radio, Select, Table, useKumoToastManager } from "@cloudflare/kumo";
import { BuildingsIcon, DotsThreeIcon, KeyIcon, LinkBreakIcon, PlusIcon, TrashIcon, UserSwitchIcon } from "@phosphor-icons/react";
import {
  ago,
  api,
  plural,
  ROLE_INFO,
  ROLES,
  useApi,
  withArticle,
  type OneTimePasswordResponse,
  type Role,
  type SessionEntity,
  type SsoResponse,
  type UserRow,
  type UsersResponse,
} from "../lib.ts";
import { Card, DialogHeader, FormGrid, ListCard, Page, PageState } from "../components/ui.tsx";
import { EntityPicker } from "../components/entity-picker.tsx";
import { SsoSection } from "../components/sso.tsx";
import { useShell } from "../shell.tsx";

const TITLE = "Users";
const DESCRIPTION = "Who can sign in to Keelson and how, what each person can do, and which entities they see. A role applies to every entity the person sees.";
const ROLE_ITEMS = Object.fromEntries(ROLES.map((r) => [r, ROLE_INFO[r].label])) as Record<Role, string>;

type Modal =
  | { kind: "add" }
  | { kind: "entities"; user: UserRow }
  | { kind: "password"; result: OneTimePasswordResponse; reset: boolean }
  | { kind: "remove"; user: UserRow }
  | null;

export function UsersPage() {
  const { session } = useShell();
  const { data, error, loading, reload: reloadUsers } = useApi<UsersResponse>("/api/users");
  const sso = useApi<SsoResponse>(session.authRequired ? "/api/sso" : null);
  const reloadSso = sso.reload;
  // A provider's change can change people (who is managed by groups), and the other way round.
  const reload = async () => {
    await Promise.all([reloadUsers(), reloadSso()]);
  };
  const toasts = useKumoToastManager();
  const [modal, setModal] = useState<Modal>(null);

  if (!session.authRequired)
    return (
      <Page title={TITLE} description={DESCRIPTION}>
        <Card title="Sign-in is off">
          <p className="text-sm text-kumo-subtle">
            Keelson runs with <code className="text-kumo-default">KEELSON_AUTH=none</code>, so the proxy in front of it decides who gets in, and everyone it
            lets through is an admin. Remove that setting to sign in with the users here.
          </p>
        </Card>
        <RolesCard />
      </Page>
    );
  if (error || !data || (!sso.data && !sso.error))
    return <PageState title={TITLE} description={DESCRIPTION} error={error} loading={loading || sso.loading} empty={false} retry={reload} />;

  const users = data.users;
  const providers = sso.data?.providers ?? [];
  const entities = session.entities ?? [];
  const admins = users.filter((u) => u.role === "admin").length;
  const me = session.user?.id;
  const act = async (fn: () => Promise<unknown>, done?: string) => {
    try {
      await fn();
      await reload();
      if (done) toasts.add({ title: done, variant: "success" });
      return true;
    } catch (e) {
      toasts.add({ title: "Couldn't save", description: (e as Error).message, variant: "error" });
      return false;
    }
  };
  const setRole = (u: UserRow, role: Role) =>
    act(() => api(`/api/users/${u.id}`, { method: "PATCH", body: { role } }), `${u.username} is now ${withArticle(ROLE_INFO[role].label)}`);
  const forget = (u: UserRow, providerId: number, provider: string) =>
    act(
      () => api(`/api/users/${u.id}/identities/${providerId}`, { method: "DELETE", body: {} }),
      `${u.username}'s next sign-in with ${provider} is matched by email again`,
    );
  const resetPassword = async (u: UserRow) => {
    try {
      const result = await api<OneTimePasswordResponse>(`/api/users/${u.id}/password`, { method: "POST", body: {} });
      await reload();
      setModal({ kind: "password", result, reset: true });
    } catch (e) {
      toasts.add({ title: "Couldn't reset the password", description: (e as Error).message, variant: "error" });
    }
  };

  return (
    <Page
      title={TITLE}
      description={DESCRIPTION}
      actions={
        <Button variant="primary" icon={<PlusIcon />} onClick={() => setModal({ kind: "add" })}>
          Add user
        </Button>
      }
    >
      <ListCard footer={<span>{plural(users.length, "user")}</span>}>
        <Table layout="auto">
          <Table.Header variant="compact">
            <Table.Row>
              <Table.Head>User</Table.Head>
              <Table.Head>Role</Table.Head>
              <Table.Head>Entities</Table.Head>
              <Table.Head className="whitespace-nowrap">Signs in with</Table.Head>
              <Table.Head className="whitespace-nowrap">Last sign-in</Table.Head>
              <Table.Head>Added</Table.Head>
              <Table.Head className="w-12">
                <span className="sr-only">Options</span>
              </Table.Head>
            </Table.Row>
          </Table.Header>
          <Table.Body>
            {users.map((u) => {
              const lastAdmin = u.role === "admin" && admins < 2;
              return (
                <Table.Row key={u.id}>
                  <Table.Cell className="max-w-72">
                    <div className="flex min-w-0 items-center gap-2">
                      <span className="truncate font-medium text-kumo-default">{u.name || u.username}</span>
                      {u.id === me && <Badge variant="neutral">You</Badge>}
                      {u.mustChangePassword && <Badge variant="outline">One-time password</Badge>}
                    </div>
                    {u.name && <div className="truncate text-sm text-kumo-subtle">{u.username}</div>}
                  </Table.Cell>
                  <Table.Cell className="whitespace-nowrap">
                    {ROLE_INFO[u.role].label}
                    {u.managedBy && <div className="text-sm text-kumo-subtle">From {u.managedBy} groups</div>}
                  </Table.Cell>
                  <Table.Cell className="max-w-72">
                    <span className={u.entities ? "line-clamp-2 text-kumo-default" : "text-kumo-subtle"}>{entityNames(u, entities)}</span>
                  </Table.Cell>
                  <Table.Cell className="max-w-56">
                    <span className="line-clamp-2" title={u.identities.map((i) => `${i.provider}: ${i.email ?? "no email"}`).join("\n") || undefined}>
                      {signInText(u, providers.length > 0)}
                    </span>
                  </Table.Cell>
                  <Table.Cell className="whitespace-nowrap text-kumo-subtle">{u.lastLoginAt ? ago(u.lastLoginAt) : "Never"}</Table.Cell>
                  <Table.Cell className="whitespace-nowrap text-kumo-subtle">
                    {ago(u.createdAt)}
                    {u.createdBy ? ` by ${u.createdBy}` : ""}
                  </Table.Cell>
                  <Table.Cell>
                    <DropdownMenu>
                      <DropdownMenu.Trigger
                        render={<Button variant="ghost" size="sm" shape="square" icon={<DotsThreeIcon weight="bold" />} aria-label={`${u.username} options`} />}
                      />
                      <DropdownMenu.Content align="end">
                        {u.managedBy ? (
                          // Their groups at the provider decide both, at every sign-in.
                          <DropdownMenu.Item icon={UserSwitchIcon} disabled>
                            Role and entities: from {u.managedBy} groups
                          </DropdownMenu.Item>
                        ) : (
                          <>
                            <DropdownMenu.Sub>
                              <DropdownMenu.SubTrigger icon={UserSwitchIcon}>Change role</DropdownMenu.SubTrigger>
                              <DropdownMenu.SubContent>
                                {ROLES.map((r) => (
                                  <DropdownMenu.Item key={r} disabled={r === u.role || (lastAdmin && r !== "admin")} onClick={() => void setRole(u, r)}>
                                    {ROLE_INFO[r].label}
                                    {r === u.role ? " (current)" : ""}
                                  </DropdownMenu.Item>
                                ))}
                              </DropdownMenu.SubContent>
                            </DropdownMenu.Sub>
                            <DropdownMenu.Item icon={BuildingsIcon} disabled={u.role === "admin"} onClick={() => setModal({ kind: "entities", user: u })}>
                              {u.role === "admin" ? "Choose entities (admins see all)" : "Choose entities"}
                            </DropdownMenu.Item>
                          </>
                        )}
                        <DropdownMenu.Item icon={KeyIcon} disabled={u.id === me} onClick={() => void resetPassword(u)}>
                          {u.id === me ? "Reset password (use your menu)" : u.hasPassword ? "Reset password" : "Give a one-time password"}
                        </DropdownMenu.Item>
                        {u.identities.map((i) => (
                          <DropdownMenu.Item key={i.providerId} icon={LinkBreakIcon} onClick={() => void forget(u, i.providerId, i.provider)}>
                            Forget {i.provider} sign-in
                          </DropdownMenu.Item>
                        ))}
                        <DropdownMenu.Separator />
                        <DropdownMenu.Item
                          icon={TrashIcon}
                          variant="danger"
                          disabled={u.id === me || lastAdmin}
                          onClick={() => setModal({ kind: "remove", user: u })}
                        >
                          {u.id === me ? "Remove (ask another admin)" : lastAdmin ? "Remove (the only admin)" : "Remove user"}
                        </DropdownMenu.Item>
                      </DropdownMenu.Content>
                    </DropdownMenu>
                  </Table.Cell>
                </Table.Row>
              );
            })}
          </Table.Body>
        </Table>
      </ListCard>

      {sso.data && <SsoSection data={sso.data} entities={entities} reload={reload} />}

      <RolesCard />

      {modal?.kind === "add" && (
        <AddUserDialog
          taken={users.map((u) => u.username)}
          providers={providers.map((p) => p.name)}
          entities={entities}
          onClose={() => setModal(null)}
          onAdded={async (result) => {
            await reload();
            setModal({ kind: "password", result, reset: false });
          }}
        />
      )}
      {modal?.kind === "entities" && (
        <EntitiesDialog
          user={modal.user}
          entities={entities}
          onClose={() => setModal(null)}
          onSave={(picked) =>
            act(
              () => api(`/api/users/${modal.user.id}`, { method: "PATCH", body: { entities: picked } }),
              picked ? `${modal.user.username} now sees ${plural(picked.length, "entity", "entities")}` : `${modal.user.username} now sees every entity`,
            )
          }
        />
      )}
      {modal?.kind === "password" && <PasswordDialog result={modal.result} reset={modal.reset} onClose={() => setModal(null)} />}
      {modal?.kind === "remove" && (
        <RemoveDialog
          user={modal.user}
          onClose={() => setModal(null)}
          onConfirm={() => act(() => api(`/api/users/${modal.user.id}`, { method: "DELETE", body: {} }), `${modal.user.username} removed`)}
        />
      )}
    </Page>
  );
}

/** What each role can do, so an admin can choose. */
function RolesCard() {
  return (
    <Card
      title="Roles"
      description="From least to most access: each role can do everything the one before it can, and more. Every role sees every page, for the entities the person sees."
    >
      <dl className="grid grid-cols-1 gap-x-6 gap-y-4 sm:grid-cols-2 xl:grid-cols-4">
        {ROLES.map((r) => (
          <div key={r} className="min-w-0">
            <dt className="text-sm font-medium text-kumo-default">{ROLE_INFO[r].label}</dt>
            <dd className="m-0 text-sm text-kumo-subtle">{ROLE_INFO[r].summary}</dd>
          </div>
        ))}
      </dl>
      <p className="mt-4 text-sm text-kumo-subtle">
        Someone limited to some entities sees and changes only those entities' accounts and findings. They can't create, remove or reorder entities, or change
        what applies to every entity: turning checks off, Keelson's settings and users. Admins always see every entity.
      </p>
    </Card>
  );
}

/** How someone signs in: the providers they have used, and a password if they have one. */
function signInText(u: UserRow, sso: boolean): string {
  const ways = [...u.identities.map((i) => i.provider), ...(u.hasPassword ? ["Password"] : [])];
  if (ways.length) return ways.join(", ");
  return sso ? "Single sign-on, not used yet" : "Nothing yet";
}

/** "All entities", or the names of the entities a user is limited to. */
function entityNames(u: UserRow, entities: SessionEntity[]): string {
  if (!u.entities) return "All entities";
  const names = u.entities.map((id) => entities.find((e) => e.id === id)?.name).filter(Boolean);
  return names.length ? names.join(", ") : "None";
}

function EntitiesDialog({
  user,
  entities,
  onClose,
  onSave,
}: {
  user: UserRow;
  entities: SessionEntity[];
  onClose: () => void;
  onSave: (entities: number[] | null) => Promise<boolean>;
}) {
  const [value, setValue] = useState<number[] | null>(user.entities);
  const [busy, setBusy] = useState(false);
  return (
    <Dialog.Root open onOpenChange={(o: boolean) => !o && onClose()}>
      <Dialog size="lg" className="p-6">
        <DialogHeader title={`Entities ${user.username} sees`} description="The change applies at once, also to sessions already open." />
        <EntityPicker entities={entities} value={value} onChange={setValue} />
        <div className="mt-6 flex justify-end gap-2">
          <Dialog.Close
            render={(p) => (
              <Button {...p} variant="secondary">
                Cancel
              </Button>
            )}
          />
          <Button
            variant="primary"
            loading={busy}
            disabled={!!value && !value.length}
            onClick={async () => {
              setBusy(true);
              if (await onSave(value)) onClose();
              else setBusy(false);
            }}
          >
            Save
          </Button>
        </div>
      </Dialog>
    </Dialog.Root>
  );
}

function AddUserDialog({
  taken,
  providers,
  entities,
  onClose,
  onAdded,
}: {
  taken: string[];
  /** The single sign-on providers' names; empty when there is none. */
  providers: string[];
  entities: SessionEntity[];
  onClose: () => void;
  onAdded: (r: OneTimePasswordResponse) => void;
}) {
  // With a provider, people usually sign in through it.
  const [signIn, setSignIn] = useState<"sso" | "password">(providers.length ? "sso" : "password");
  const [username, setUsername] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [limit, setLimit] = useState<number[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const clash = taken.includes(username.trim().toLowerCase());
  return (
    <Dialog.Root open onOpenChange={(o: boolean) => !o && onClose()}>
      <Dialog size="lg" className="p-6">
        <DialogHeader
          title="Add user"
          description={
            signIn === "sso"
              ? `They sign in with ${providers.join(" or ")}, and their username is their email address there. Nothing to hand over.`
              : "Keelson makes a one-time password for them. Give it to them yourself; they choose their own password when they first sign in."
          }
        />
        <form
          className="flex flex-col gap-4"
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            setErr(null);
            try {
              const body = { username, name, role, entities: role === "admin" ? null : limit, signIn };
              onAdded(await api<OneTimePasswordResponse>("/api/users", { method: "POST", body }));
            } catch (x) {
              setErr((x as Error).message);
              setBusy(false);
            }
          }}
        >
          {providers.length > 0 && (
            <Radio.Group legend="How they sign in" appearance="card" value={signIn} onValueChange={(v) => setSignIn(v as "sso" | "password")}>
              <Radio.Item
                value="sso"
                label={`With ${providers.join(" or ")}`}
                description="No password. Their email address at the provider links them the first time they sign in."
              />
              <Radio.Item value="password" label="With a password" description="A one-time password you hand over, which they replace." />
            </Radio.Group>
          )}
          <FormGrid>
            <Input
              autoFocus
              className="w-full"
              label={signIn === "sso" ? "Email address" : "Username"}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              variant={clash ? "error" : "default"}
              error={clash ? `${username.trim().toLowerCase()} already has an account.` : (err ?? undefined)}
              description={
                clash || err
                  ? undefined
                  : signIn === "sso"
                    ? "Exactly as the provider sends it. It's their username."
                    : "What they sign in with. An email address works."
              }
            />
            <Input className="w-full" label="Name (optional)" value={name} onChange={(e) => setName(e.target.value)} autoComplete="off" />
          </FormGrid>
          <Select className="w-full" label="Role" hideLabel={false} value={role} onValueChange={(v) => setRole(v as Role)} items={ROLE_ITEMS} />
          <p className="-mt-2 text-sm text-kumo-subtle">{ROLE_INFO[role].summary}</p>
          {role === "admin" ? (
            <p className="m-0 text-sm text-kumo-subtle">Admins see every entity.</p>
          ) : (
            <EntityPicker entities={entities} value={limit} onChange={setLimit} />
          )}
          <div className="flex justify-end gap-2">
            <Dialog.Close
              render={(p) => (
                <Button {...p} variant="secondary">
                  Cancel
                </Button>
              )}
            />
            <Button type="submit" variant="primary" loading={busy} disabled={!username.trim() || clash || (role !== "admin" && !!limit && !limit.length)}>
              Add user
            </Button>
          </div>
        </form>
      </Dialog>
    </Dialog.Root>
  );
}

/** The one-time password, shown once: Keelson keeps only its hash. Someone added for single sign-on has none. */
function PasswordDialog({ result, reset, onClose }: { result: OneTimePasswordResponse; reset: boolean; onClose: () => void }) {
  const toasts = useKumoToastManager();
  const u = result.user;
  return (
    <Dialog.Root open onOpenChange={(o: boolean) => !o && onClose()}>
      <Dialog size="lg" className="p-6">
        <DialogHeader
          title={reset ? `New password for ${u.username}` : `${u.username} added as ${withArticle(ROLE_INFO[u.role].label)}`}
          description={
            result.password
              ? `Give ${u.name || u.username} this one-time password, and their username, ${u.username}. It's shown only now. When they sign in with it, they choose their own.${reset ? " They've been signed out everywhere." : ""}`
              : `${u.name || u.username} signs in with single sign-on as ${u.username}. Send them Keelson's address: there is no password to hand over.`
          }
        />
        {result.password && (
          <ClipboardText text={result.password} className="w-full" onCopy={() => toasts.add({ title: "One-time password copied", variant: "success" })} />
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

function RemoveDialog({ user, onClose, onConfirm }: { user: UserRow; onClose: () => void; onConfirm: () => Promise<boolean> }) {
  const [busy, setBusy] = useState(false);
  return (
    <Dialog.Root open onOpenChange={(o: boolean) => !o && onClose()}>
      <Dialog size="base" className="p-6">
        <DialogHeader
          title={`Remove ${user.username}?`}
          description="They're signed out at once and can't sign in again. Their triage changes stay in each finding's timeline under their username."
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
            Remove user
          </Button>
        </div>
      </Dialog>
    </Dialog.Root>
  );
}
