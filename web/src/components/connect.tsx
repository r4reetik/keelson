// The parts of adding a platform's accounts, which the Add accounts page
// (web/src/pages/AddAccounts.tsx) lays out as steps: how to create the credential
// (TokenHelp, one per provider), the credential and its check, the accounts it
// reaches, the entity they belong to, and what it can read. The state lives in
// useConnect; everything is worded from PROVIDER_INFO, so nothing branches on a
// provider's name.

import { useEffect, useMemo, useRef, useState } from "react";
import {
  Badge,
  Banner,
  Button,
  ClipboardText,
  CodeBlock,
  Dialog,
  Input,
  InputArea,
  Link,
  Radio,
  Select,
  SensitiveInput,
  Table,
  LayerCard,
  useKumoToastManager,
} from "@cloudflare/kumo";
import { ArrowSquareOutIcon, CheckCircleIcon, InfoIcon, WarningIcon, XCircleIcon } from "@phosphor-icons/react";
import {
  accountIdForEntity,
  alibabaPolicy,
  api,
  boundToEntity,
  capitalize,
  credentialOf,
  eksAccessCommands,
  fieldKey,
  fieldShown,
  fieldStart,
  gcpRoleCommands,
  GITHUB_PACKAGES_TOKEN_URL,
  githubAppTemplate,
  KUBE_GROUP,
  KUBE_ROLE,
  kubeRoleYaml,
  link,
  methodsOf,
  plural,
  PROVIDER_INFO,
  sameName,
  useApi,
  type CredentialField,
  type CredentialMethod,
  type MachineIdentity,
  type ProviderId,
  type SessionEntity,
  type TemplateResponse,
  type TrustSetup,
  workspaceScopes,
} from "../lib.ts";
import { DialogHeader, FormGrid } from "./ui.tsx";
import { copyText } from "./selection.tsx";
import type { PermissionProbe, VisibleAccount, VerifyResponse, AddAccountsResponse } from "../lib.ts";
type Probe = PermissionProbe;
type Verify = VerifyResponse;
export type Connected = AddAccountsResponse;

const NEW = "new";

/**
 * How to create the credential, one set of steps per provider. A new provider doesn't compile until it has one. The
 * flow's state is passed along, for steps that depend on the way chosen to sign in (AWS).
 */
const TOKEN_HELP: Record<ProviderId, (props: { c?: Connect }) => React.ReactNode> = {
  cloudflare: CloudflareTokenHelp,
  vercel: VercelTokenHelp,
  aws: AwsTokenHelp,
  alibaba: AlibabaTokenHelp,
  gcp: GcpTokenHelp,
  googleworkspace: WorkspaceTokenHelp,
  github: GithubTokenHelp,
  gitlab: GitlabTokenHelp,
  gitea: GiteaTokenHelp,
  internet: InternetTokenHelp,
};

export function TokenHelp({ provider = "cloudflare", c }: { provider?: ProviderId; c?: Connect }) {
  const Help = TOKEN_HELP[provider];
  return <Help c={c} />;
}

/** What is typed so far: the way to sign in, and each of its fields by key (by position for a provider without methods). */
export interface Draft {
  method: string;
  values: Record<string, string>;
}

/** A blank draft for a way to sign in, its choices at their first option. */
export function emptyDraft(provider: ProviderId, method?: string): Draft {
  const methods = methodsOf(PROVIDER_INFO[provider]);
  const m = methods.find((x) => x.id === method) ?? methods[0];
  return { method: m.id, values: Object.fromEntries(m.fields.map((f, i) => [fieldKey(f, i), fieldStart(f)])) };
}

/** The credential a draft makes, as it is sent and stored (see credentialOf). */
export const draftCredential = (provider: ProviderId, d: Draft): string => credentialOf(PROVIDER_INFO[provider], d.method, d.values);

/** The way to sign in a draft uses. */
export const methodOf = (provider: ProviderId, d: Draft): CredentialMethod => {
  const methods = methodsOf(PROVIDER_INFO[provider]);
  return methods.find((m) => m.id === d.method) ?? methods[0];
};

/**
 * The provider's credential inputs: one for a token, two for an AWS access key, and for a platform with several ways
 * to sign in, a choice of them first. Secret fields are hidden while typing. The description sits under the last field.
 */
export function CredentialFields({
  provider,
  draft,
  onChange,
  onEnter,
  description,
  error,
}: {
  provider: ProviderId;
  draft: Draft;
  onChange: (draft: Draft) => void;
  onEnter?: () => void;
  description?: string;
  error?: string;
}) {
  const methods = methodsOf(PROVIDER_INFO[provider]);
  const m = methodOf(provider, draft);
  const fields = m.fields.map((f, i) => ({ f, k: fieldKey(f, i) })).filter(({ f }) => fieldShown(f, draft.values));
  const set = (k: string, v: string) => onChange({ ...draft, values: { ...draft.values, [k]: v } });
  // The fields that go side by side: short one-line inputs. Lists, certificates and choices take the full width.
  const wide = (f: CredentialField) => !!(f.multiline || f.choices || f.file || f.description);
  const inputs = fields.map(({ f, k }, n) => {
    const last = n === fields.length - 1;
    const common = {
      className: "w-full",
      label: f.optional ? `${f.label} (optional)` : f.label,
      placeholder: f.placeholder,
      description: last ? [f.description, description].filter(Boolean).join(" ") || undefined : f.description,
      variant: (last && error ? "error" : "default") as "error" | "default",
      error: last ? error || undefined : undefined,
    };
    let input: React.ReactNode;
    if (f.choices)
      input = (
        <Select
          className="w-full"
          label={f.label}
          hideLabel={false}
          value={draft.values[k] || fieldStart(f)}
          onValueChange={(v) => set(k, String(v))}
          description={f.description}
          items={Object.fromEntries(f.choices.map((c) => [c.value, c.label]))}
        />
      );
    else if (f.multiline && !f.secret)
      input = <InputArea {...common} value={draft.values[k] ?? ""} onValueChange={(v) => set(k, v)} minRows={f.file ? 4 : 2} maxRows={10} spellCheck={false} />;
    else {
      const props = {
        ...common,
        value: draft.values[k] ?? "",
        onChange: (e: React.ChangeEvent<HTMLInputElement>) => set(k, e.target.value.trim()),
        // Enter submits a pasted credential, like a form.
        onKeyDown: (e: React.KeyboardEvent) => {
          if (e.key === "Enter") onEnter?.();
        },
      };
      input = f.secret ? <SensitiveInput {...props} /> : <Input {...props} autoComplete="off" spellCheck={false} />;
    }
    const el = !f.file ? (
      input
    ) : (
      // A downloaded key file can be chosen instead of pasted; it is read here and never leaves the browser except as the credential.
      <div className="flex flex-col gap-2">
        {input}
        <FileButton accept={f.file.accept} label={f.file.label} onFile={(file) => file?.text().then((text) => set(k, text.trim()))} />
      </div>
    );
    return (
      <div key={k} className={methods.length > 1 && wide(f) ? "sm:col-span-2" : undefined}>
        {el}
      </div>
    );
  });
  const grid = inputs.length > 1 ? <FormGrid>{inputs}</FormGrid> : (inputs[0] ?? null);
  if (methods.length < 2) return grid;
  return (
    <div className="flex flex-col gap-4">
      <Radio.Group
        legend="How Keelson signs in"
        appearance="card"
        value={m.id}
        // A different way to sign in starts from blank: nothing typed for one carries over to another.
        onValueChange={(v) => onChange(emptyDraft(provider, String(v)))}
      >
        {methods.map((x) => (
          <Radio.Item key={x.id} value={x.id} label={x.label} description={x.description} />
        ))}
      </Radio.Group>
      {m.machine && <MachineLine provider={provider} />}
      {grid}
    </div>
  );
}

/** Who the machine Keelson runs on is, for a way to sign in that uses its identity. */
function MachineLine({ provider }: { provider: ProviderId }) {
  const { data, loading } = useApi<MachineIdentity>(`/api/accounts/machine?provider=${provider}`);
  if (loading || !data) return <span className="text-sm text-kumo-subtle">Asking the machine Keelson runs on who it is…</span>;
  return data.found ? (
    <Banner
      icon={<CheckCircleIcon weight="fill" />}
      title={`Keelson signs in with its ${data.label ?? "role"}`}
      description={<span className="font-mono text-xs break-all">{data.identity}</span>}
    />
  ) : (
    <Banner
      variant="alert"
      icon={<WarningIcon weight="fill" />}
      title={`This machine has no ${PROVIDER_INFO[provider].label} identity Keelson can use`}
      description={data.message ?? undefined}
    />
  );
}

/** Picks a file from disk, for a credential that is downloaded as one (a service account's JSON key). */
function FileButton({ accept, label, onFile }: { accept: string; label?: string; onFile: (file: File | undefined) => void }) {
  const input = useRef<HTMLInputElement>(null);
  return (
    <div>
      <input ref={input} type="file" accept={accept} className="hidden" onChange={(e) => onFile(e.target.files?.[0])} />
      <Button size="sm" variant="secondary" onClick={() => input.current?.click()}>
        {label ?? "Choose the key file"}
      </Button>
    </div>
  );
}

function CloudflareTokenHelp() {
  const [template, setTemplate] = useState<TemplateResponse | null>(null);
  useEffect(() => {
    api<TemplateResponse>("/api/accounts/template?provider=cloudflare")
      .then(setTemplate)
      .catch(() => {});
  }, []);
  const url = template?.url;
  return (
    <ol className="ml-5 list-decimal space-y-2 text-base text-kumo-default marker:text-kumo-subtle">
      <li>
        In the Cloudflare dashboard, go to <span className="font-medium">My Profile → API Tokens → Create Token</span> and pick the{" "}
        <span className="font-medium">Read all resources</span> template. It can only read.{" "}
        <Link href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1">
          Open API Tokens <ArrowSquareOutIcon />
        </Link>
      </li>
      <li>
        Before you create it, choose <span className="font-medium">Add more</span> under Permissions and add{" "}
        <span className="font-medium">Account · Account API Tokens · Read</span>. The template leaves it out, and without it the checks on the account's own API
        tokens are skipped.
      </li>
      <li>
        Prefer the smallest grant?{" "}
        {url ? (
          <Link href={url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1">
            Start from a pre-filled read-only token <ArrowSquareOutIcon />
          </Link>
        ) : (
          "Start from a pre-filled read-only token"
        )}{" "}
        instead. It includes Account API Tokens. Then add the read permissions a link can't fill in.
        {!!template?.addByHand?.length && (
          <details className="mt-1">
            <summary className="cursor-pointer text-kumo-subtle">Show the {template.addByHand.length} permissions to add</summary>
            <ul className="mt-1 ml-5 list-disc text-sm text-kumo-subtle">
              {template.addByHand.map((p) => (
                <li key={p}>{p}</li>
              ))}
            </ul>
          </details>
        )}
      </li>
      <li>
        Include the accounts you want to scan. One token can cover several accounts; accounts that belong to another company usually need their own token,
        created by someone with access to them.
      </li>
    </ol>
  );
}

function VercelTokenHelp() {
  return (
    <ol className="ml-5 list-decimal space-y-2 text-base text-kumo-default marker:text-kumo-subtle">
      <li>
        In Vercel, go to <span className="font-medium">Account Settings → Tokens</span> and create a token named Keelson.{" "}
        <Link href="https://vercel.com/account/settings/tokens" target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1">
          Open Tokens <ArrowSquareOutIcon />
        </Link>
      </li>
      <li>
        Set <span className="font-medium">Scope</span> to the team you want to scan, or <span className="font-medium">Full Account</span> for every team you
        belong to and your personal projects. Choose an expiration date.
      </li>
      <li>Keelson only reads from Vercel. Teams that belong to another company usually need their own token, created by one of their members.</li>
    </ol>
  );
}

function AwsTokenHelp({ c }: { c?: Connect }) {
  const strong = (text: string) => <span className="font-medium">{text}</span>;
  const mono = (text: string) => <span className="font-mono text-sm">{text}</span>;
  const out = (href: string, text: string) => (
    <Link href={href} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1">
      {text} <ArrowSquareOutIcon />
    </Link>
  );
  const images = (
    <>
      To have ECR images scanned, also allow {mono("ecr:GetAuthorizationToken")}, {mono("ecr:BatchGetImage")} and {mono("ecr:GetDownloadUrlForLayer")}: they
      only read, and let Trivy pull an image to look inside it. To have Amplify apps' environment variables checked for credentials, also allow{" "}
      {mono("amplify:ListApps")} and {mono("amplify:ListBranches")}, which SecurityAudit leaves out.
    </>
  );
  const steps: Record<string, React.ReactNode[]> = {
    key: [
      <>
        In the AWS console, go to {strong("IAM → Users → Create user")}. Name it keelson and leave console access off.{" "}
        {out("https://console.aws.amazon.com/iam/home#/users/create", "Open IAM")}
      </>,
      <>
        Choose {strong("Attach policies directly")} and attach AWS's managed {strong("SecurityAudit")} policy. It reads configuration only: it can't change
        anything, and it can't read what is stored in your buckets or databases. {images} To scan other accounts through a role instead, the user needs only{" "}
        {mono("sts:AssumeRole")}.
      </>,
      <>
        Open the user, go to {strong("Security credentials → Create access key")}, choose {strong("Application running outside AWS")}, and paste the key ID and
        the secret. A key reaches only its own account, unless you name a role to assume in each account.
      </>,
    ],
    machine: [
      <>
        Give the role Keelson runs with (the ECS task role, the EKS Pod Identity or service account role, or the EC2 instance profile) AWS's managed{" "}
        {strong("SecurityAudit")} policy to scan its own account. {images} To scan other accounts through a role, it needs only {mono("sts:AssumeRole")}.
      </>,
      <>
        On EC2 with Keelson in Docker, set the instance's metadata hop limit to 2 ({mono("--http-put-response-hop-limit 2")}), or the container can't reach it.
        On ECS and EKS, the platform gives the task or pod its role.
      </>,
      <>Nothing is pasted or stored: Keelson asks the platform for an hour-long session each time it scans, and renews it as it runs out.</>,
    ],
    rolesAnywhere: [
      <>
        In {strong("IAM Roles Anywhere")}, create a trust anchor from your certificate authority: AWS Private CA, or your own authority's certificate.{" "}
        {out("https://console.aws.amazon.com/rolesanywhere/home", "Open IAM Roles Anywhere")}
      </>,
      <>
        Create a role that trusts {mono("rolesanywhere.amazonaws.com")}, with {strong("SecurityAudit")} to scan its account (or only {mono("sts:AssumeRole")} to
        reach others), and a profile for it with SecurityAudit as its session policy.
      </>,
      <>
        Issue Keelson a certificate from that authority (RSA or EC). Paste it, its private key and the three ARNs. Keelson signs each request for a session with
        the key; the key never leaves its vault.
      </>,
    ],
    oidc: [
      <>
        In IAM, add an {strong("OpenID Connect identity provider")} for the platform Keelson runs on: the cluster's OIDC issuer for Kubernetes,{" "}
        {mono("https://accounts.google.com")} for Google Cloud, or {mono("https://sts.windows.net/<tenant ID>/")} for Azure, with the audience Keelson asks for.{" "}
        {out("https://console.aws.amazon.com/iam/home#/identity_providers/create", "Open identity providers")}
      </>,
      <>
        Create a role that trusts that provider, limited in its {mono("sub")} condition to Keelson's own identity (its service account, its Google service
        account's unique ID, or its managed identity's object ID), with {strong("SecurityAudit")} or only {mono("sts:AssumeRole")}.
      </>,
      <>
        Kubernetes: mount a projected service account token with that audience and give its path. Google Cloud and Azure: Keelson asks the machine's metadata
        service for a token; give the audience.
      </>,
    ],
  };
  const list = steps[c?.method.id ?? "key"] ?? steps.key;
  return (
    <div className="flex flex-col gap-4">
      <ol className="ml-5 list-decimal space-y-2 text-base text-kumo-default marker:text-kumo-subtle">
        {list.map((step, i) => (
          <li key={i}>{step}</li>
        ))}
      </ol>
      <AwsRoleSetup c={c} />
      <div className="flex flex-col gap-1">
        <h3 className="m-0 text-base font-semibold text-kumo-default">Scan inside EKS clusters</h3>
        <p className="m-0 text-sm text-kumo-subtle">
          Keelson can also read each EKS cluster's own Kubernetes API, as the user or role it scans the account as, with no other credential. Each cluster needs
          an access entry and Keelson's read-only ClusterRole.
        </p>
        <EksAccessLink label="Show the steps" />
      </div>
    </div>
  );
}

const EKS_DOCS = "https://github.com/r4reetik/keelson/blob/main/docs/eks.md";

/** A link that opens the steps to let Keelson into an EKS cluster in a dialog: from Add accounts, and from a cluster's coverage gap. */
export function EksAccessLink({
  label = "Show how to let Keelson into a cluster",
  ...known
}: {
  label?: string;
  principalArn?: string | null;
  cluster?: string | null;
  region?: string | null;
}) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Link render={<button type="button" onClick={() => setOpen(true)} />}>{label}</Link>
      {open && (
        <Dialog.Root open onOpenChange={(o: boolean) => !o && setOpen(false)}>
          <Dialog size="xl" className="max-h-[90vh] overflow-y-auto p-6">
            <DialogHeader
              title="Let Keelson into an EKS cluster"
              description="An access entry and a read-only ClusterRole, in each cluster to scan. Then run a scan."
            />
            <EksAccessSteps {...known} />
          </Dialog>
        </Dialog.Root>
      )}
    </>
  );
}

/**
 * How to let Keelson into an EKS cluster: an access entry for the identity it already signs in to the account as, in
 * Keelson's group, then Keelson's read-only ClusterRole bound to that group. Shown with Add accounts' AWS steps and from
 * a cluster's coverage gap; what isn't known yet (the cluster, the identity) stays a placeholder.
 */
export function EksAccessSteps({ principalArn, cluster, region }: { principalArn?: string | null; cluster?: string | null; region?: string | null }) {
  const yaml = kubeRoleYaml();
  const commands = eksAccessCommands({ principalArn, cluster, region });
  return (
    <div className="flex flex-col gap-3">
      <p className="m-0 text-sm text-kumo-default">
        Keelson reads each cluster's own Kubernetes API as{" "}
        {principalArn ? (
          <span className="font-mono break-all">{principalArn}</span>
        ) : (
          "the IAM user or role it scans the account as (the role it assumes there, when it assumes one)"
        )}
        , with no other credential. It only lists, and never reads Secrets. Do these two steps in each cluster to let it in.
      </p>
      <div className="flex flex-col gap-1">
        <span className="text-sm font-medium text-kumo-default">1. Add an access entry that puts Keelson in the group {KUBE_GROUP}</span>
        <div className="overflow-x-auto">
          <CodeBlock lang="bash" code={commands.accessEntry} />
        </div>
        <CopyButton text={commands.accessEntry} what="Command" />
      </div>
      <div className="flex flex-col gap-1">
        <span className="text-sm font-medium text-kumo-default">2. Apply the ClusterRole {KUBE_ROLE}, saved as keelson-reader.yaml</span>
        <span className="text-sm text-kumo-subtle">It allows get and list on what Keelson reads, and the aws-auth ConfigMap by name.</span>
        <div className="max-h-56 overflow-auto">
          <CodeBlock code={yaml} />
        </div>
        <CopyButton text={yaml} what="File" />
        <div className="overflow-x-auto">
          <CodeBlock lang="bash" code={commands.apply} />
        </div>
      </div>
      <div className="flex flex-col gap-1">
        <span className="text-sm text-kumo-subtle">
          A cluster that authenticates through the aws-auth ConfigMap only takes a mapping instead of the access entry:
        </span>
        <div className="overflow-x-auto">
          <CodeBlock lang="bash" code={commands.configMap} />
        </div>
      </div>
      <p className="m-0 text-sm text-kumo-subtle">
        A private endpoint is reached only from its VPC, or through a network on the Networks page that reaches it.{" "}
        <Link href={EKS_DOCS} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1">
          More about scanning EKS <ArrowSquareOutIcon />
        </Link>
      </p>
    </div>
  );
}

/** The role in each account to scan: who it trusts, the entity's external ID, and a template that creates it. */
function AwsRoleSetup({ c }: { c?: Connect }) {
  const t = c?.trust;
  const heading = <h3 className="m-0 text-base font-semibold text-kumo-default">Scan many accounts through a role</h3>;
  if (!t)
    return (
      <div className="flex flex-col gap-1">
        {heading}
        <p className="m-0 text-sm text-kumo-subtle">
          Keelson can assume a read-only role in each account, or in every account of an AWS organization. Verify how Keelson signs in first: the role's trust
          policy and a CloudFormation template to create it appear here.
        </p>
      </div>
    );
  return (
    <div className="flex flex-col gap-3">
      {heading}
      <p className="m-0 text-sm text-kumo-default">
        Create the role <span className="font-mono">{t.roleName}</span> in each account to scan. It trusts{" "}
        <span className="font-mono break-all">{t.identity}</span>, only with {c?.targetName ? `${c.targetName}'s` : "the entity's"} external ID, so no other
        entity on this Keelson can use it. Each session Keelson takes is limited to SecurityAudit, the ECR pull actions and the Amplify reads, whatever else the
        role allows.
      </p>
      <div className="flex flex-col gap-1">
        <span className="text-sm font-medium text-kumo-default">External ID</span>
        <ClipboardText text={t.externalId} className="w-full" />
      </div>
      <div className="flex flex-col gap-1">
        <span className="text-sm font-medium text-kumo-default">CloudFormation template</span>
        <span className="text-sm text-kumo-subtle">
          Deploy it as a stack in one account, or as a StackSet to every account of an organization. A StackSet doesn't create it in the management account:
          deploy it there as a stack too, for Keelson to list the organization's accounts.
        </span>
        <div className="max-h-56 overflow-y-auto">
          <CodeBlock code={t.template} />
        </div>
        <div className="flex flex-wrap gap-2">
          <CopyButton text={t.template} what="Template" />
          <Link
            href="https://console.aws.amazon.com/cloudformation/home#/stacks/create"
            target="_blank"
            rel="noopener noreferrer"
            className="mt-2 inline-flex items-center gap-1 text-sm"
          >
            Open CloudFormation <ArrowSquareOutIcon />
          </Link>
        </div>
      </div>
      <div className="flex flex-col gap-1">
        <span className="text-sm font-medium text-kumo-default">Or only the trust policy</span>
        <div className="max-h-48 overflow-y-auto">
          <CodeBlock lang="jsonc" code={t.policy} />
        </div>
        <CopyButton text={t.policy} what="Trust policy" />
      </div>
      <p className="m-0 text-sm text-kumo-subtle">
        Then name the role in the form, with the accounts to scan or the organization's management account, and verify again.
      </p>
    </div>
  );
}

function AlibabaTokenHelp() {
  const toasts = useKumoToastManager();
  const policy = alibabaPolicy();
  return (
    <ol className="ml-5 list-decimal space-y-2 text-base text-kumo-default marker:text-kumo-subtle">
      <li>
        In the RAM console, go to <span className="font-medium">Permissions → Policies → Create Policy</span>, choose the JSON editor, and paste this policy.
        Name it keelson-read-only. It lists only the reads Keelson makes: it can't change anything, and it can't read the files in your OSS buckets or the
        values of your secrets, which Alibaba Cloud's ReadOnlyAccess policy can.{" "}
        <Link href="https://ram.console.alibabacloud.com/policies/new" target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1">
          Open RAM <ArrowSquareOutIcon />
        </Link>
        <div className="mt-2 max-h-48 overflow-y-auto">
          <CodeBlock lang="jsonc" code={policy} />
        </div>
        <Button
          className="mt-2"
          size="sm"
          onClick={() =>
            copyText(policy)
              .then(() => toasts.add({ title: "Policy copied", variant: "success" }))
              .catch((e: Error) => toasts.add({ title: "Couldn't copy", description: e.message, variant: "error" }))
          }
        >
          Copy policy
        </Button>
      </li>
      <li>
        Go to <span className="font-medium">Identities → Users → Create User</span>, name it keelson, and choose{" "}
        <span className="font-medium">Using permanent AccessKey to access</span> only, without console access. Then give it the keelson-read-only policy under{" "}
        <span className="font-medium">Add Permissions</span>.
      </li>
      <li>
        Copy the AccessKey ID and AccessKey secret it shows, and paste them into Keelson. An AccessKey belongs to one Alibaba Cloud account, so each account
        needs its own. Don't use the main account's AccessKey.
      </li>
    </ol>
  );
}

function CopyButton({ text, what }: { text: string; what: string }) {
  const toasts = useKumoToastManager();
  return (
    <Button
      className="mt-2"
      size="sm"
      onClick={() =>
        copyText(text)
          .then(() => toasts.add({ title: `${what} copied`, variant: "success" }))
          .catch((e: Error) => toasts.add({ title: "Couldn't copy", description: e.message, variant: "error" }))
      }
    >
      Copy {what.toLowerCase()}
    </Button>
  );
}

function GcpTokenHelp() {
  const commands = gcpRoleCommands();
  return (
    <ol className="ml-5 list-decimal space-y-2 text-base text-kumo-default marker:text-kumo-subtle">
      <li>
        Create Keelson's role, a service account with it, and a key. These gcloud commands do it: replace ORGANIZATION_ID and PROJECT_ID (the project the
        service account lives in), and run them in Cloud Shell. The role lists only the reads Keelson makes: it can't change anything, and it can't read the
        objects in your buckets, your BigQuery tables or your secrets' values, which Google's Viewer role partly can.{" "}
        <Link href="https://console.cloud.google.com/iam-admin/roles" target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1">
          Open IAM roles <ArrowSquareOutIcon />
        </Link>
        <div className="mt-2 max-h-48 overflow-y-auto">
          <CodeBlock lang="bash" code={commands} />
        </div>
        <CopyButton text={commands} what="Commands" />
      </li>
      <li>
        To scan only some projects, grant the role on their folder or on each project instead of the organization (use --project for the role, and gcloud
        projects add-iam-policy-binding). Every project the service account can see is offered in the next step.
      </li>
      <li>
        Paste the key file's contents, or choose the file. If your organization blocks key creation (iam.disableServiceAccountKeyCreation), allow it for the
        service account's project only. Keelson reports keys like its own as findings, so you can see it among them.
      </li>
    </ol>
  );
}

function WorkspaceTokenHelp() {
  const scopes = workspaceScopes();
  return (
    <ol className="ml-5 list-decimal space-y-2 text-base text-kumo-default marker:text-kumo-subtle">
      <li>
        In a Google Cloud project, create a service account (it needs no role) and a JSON key for it, and enable the{" "}
        <span className="font-medium">Admin SDK API</span> and the <span className="font-medium">Cloud Identity API</span> in that project.{" "}
        <Link
          href="https://console.cloud.google.com/iam-admin/serviceaccounts"
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1"
        >
          Open service accounts <ArrowSquareOutIcon />
        </Link>
      </li>
      <li>
        In the Admin console, go to <span className="font-medium">Security → Access and data control → API controls → Domain-wide delegation</span>, choose{" "}
        <span className="font-medium">Add new</span>, enter the service account's client ID (client_id in the key file) and paste these scopes. All of them only
        read: none can change a setting, read mail or files, or sign anyone out.{" "}
        <Link href="https://admin.google.com/ac/owl/domainwidedelegation" target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1">
          Open domain-wide delegation <ArrowSquareOutIcon />
        </Link>
        <div className="mt-2 max-h-48 overflow-y-auto">
          <CodeBlock lang="bash" code={scopes.split(",").join(",\n")} />
        </div>
        <CopyButton text={scopes} what="Scopes" />
      </li>
      <li>
        Enter a super administrator's email and the key. Keelson acts as that administrator, limited to the scopes above: Google's settings API answers only
        super administrators. Use an account that stays, since the scan stops if it is suspended.
      </li>
    </ol>
  );
}

function GithubTokenHelp() {
  const [org, setOrg] = useState("");
  return (
    <ol className="ml-5 list-decimal space-y-2 text-base text-kumo-default marker:text-kumo-subtle">
      <li className="space-y-2">
        <div>Register a GitHub App for Keelson in the organization you want to scan. The link fills in read-only permissions and no webhook.</div>
        <div className="flex flex-wrap items-center gap-3">
          <Input
            className="w-56"
            aria-label="Organization"
            placeholder="Organization name"
            value={org}
            onChange={(e) => setOrg(e.target.value.trim())}
            autoComplete="off"
            spellCheck={false}
          />
          <Link href={githubAppTemplate(org || null)} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1">
            Register the App{org ? ` in ${org}` : ""} <ArrowSquareOutIcon />
          </Link>
        </div>
      </li>
      <li>
        Check the permissions are all <span className="font-medium">Read-only</span>, then choose <span className="font-medium">Create GitHub App</span>. App
        names are unique across GitHub, so change the name if it's taken.
      </li>
      <li>
        On the App's page, copy the <span className="font-medium">App ID</span>. Under <span className="font-medium">Private keys</span>, choose{" "}
        <span className="font-medium">Generate a private key</span> and paste the whole downloaded file into Keelson.
      </li>
      <li>
        Choose <span className="font-medium">Install App</span> and install it on the organization, on all repositories or the ones to scan. To scan more
        organizations with one App, make it public under <span className="font-medium">Advanced</span> and install it on each. Keelson only reads, and asks
        GitHub for a read-only token on every scan.
      </li>
      <li>
        For the images in GitHub Container Registry, also create a <span className="font-medium">personal access token (classic)</span> with only the{" "}
        <span className="font-medium">read:packages</span> scope, and paste it as the packages token. GitHub doesn't let an App list or pull packages, whatever
        its permissions. Create it as someone who can read the organization's packages, and if the organization uses SAML single sign-on, choose{" "}
        <span className="font-medium">Configure SSO</span> beside the token and authorize it.{" "}
        <Link href={GITHUB_PACKAGES_TOKEN_URL} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1">
          Create the packages token <ArrowSquareOutIcon />
        </Link>
      </li>
    </ol>
  );
}

function GitlabTokenHelp() {
  const strong = (text: string) => <span className="font-medium">{text}</span>;
  return (
    <ol className="ml-5 list-decimal space-y-2 text-base text-kumo-default marker:text-kumo-subtle">
      <li>
        In GitLab, open the top-level group you want to scan and go to {strong("Settings → Access tokens")}. A group access token belongs to the group, not to a
        person. (On a plan without them, use a personal access token of one of the group's Owners, from {strong("Edit profile → Access tokens")}.)
      </li>
      <li>
        Choose {strong("Add new token")}, name it (Keelson), set an expiry date, pick the role {strong("Owner")} and tick only the scope {strong("read_api")}.
        That scope reads through the API and can change nothing. With a lower role, the group's security settings, webhooks, deploy keys and deploy tokens
        aren't shown, and their checks are skipped.
      </li>
      <li>
        Choose {strong("Create group access token")}, copy it (it is shown once), and paste it here with the address you open GitLab at:{" "}
        <span className="font-mono text-sm">https://gitlab.com</span>, or your own instance's.
      </li>
      <li>
        To scan the images in private and internal projects, add a second token there with the role {strong("Reporter")} and only the scope{" "}
        {strong("read_registry")}, and paste it as the registry token. It can pull images and nothing else. A deploy token doesn't work, because GitLab won't
        say what it can do.
      </li>
      <li>
        GitLab tokens expire. Keelson shows the date on the Accounts page; replace the token there before it passes. If your instance only answers inside your
        VPN, or its certificate is from your company's own authority, an admin first adds the network on the <Link {...link("/networks")}>Networks page</Link>{" "}
        and chooses it for GitLab.
      </li>
    </ol>
  );
}

function GiteaTokenHelp() {
  const strong = (text: string) => <span className="font-medium">{text}</span>;
  return (
    <ol className="ml-5 list-decimal space-y-2 text-base text-kumo-default marker:text-kumo-subtle">
      <li>
        Sign in to your Gitea as an {strong("owner")} of the organizations you want to scan. Gitea shows branch rules, webhooks, deploy keys and collaborators
        only to someone who administers the repository. A service account that is in each organization's Owners team works well.
      </li>
      <li>
        Open {strong("Settings → Applications")} and, under {strong("Generate New Token")}, name it (Keelson) and set{" "}
        {strong("Repository and Organization Access")} to {strong("All (public, private, and limited)")}.
      </li>
      <li>
        Under {strong("Select permissions")}, choose {strong("Read")} for {strong("organization")}, {strong("repository")} and {strong("user")}, and leave
        everything else at No Access. A token with read scopes can change nothing. To learn which members sign in without two-factor authentication, the account
        must be a site administrator and the token also needs {strong("admin: Read")}; without it that one check is skipped.
      </li>
      <li>
        Choose {strong("Generate Token")}, copy it (it is shown once), and paste it here with the address you open Gitea at, such as{" "}
        <span className="font-mono text-sm">https://git.example.com</span>.
      </li>
      <li>
        If that address only answers inside your VPN, or its certificate is from your company's own authority, an admin first adds the network on the{" "}
        <Link {...link("/networks")}>Networks page</Link> and chooses it for Gitea. Forgejo works the same way.
      </li>
    </ol>
  );
}

function InternetTokenHelp() {
  return (
    <ol className="ml-5 list-decimal space-y-2 text-base text-kumo-default marker:text-kumo-subtle">
      <li>
        Sonar watches an entity from outside. It starts from the domains, DNS records and addresses of the entity's other accounts, finds more hostnames in
        certificate transparency logs, and asks Shodan what it has seen open on the entity's addresses. It sends nothing to your hosts.
      </li>
      <li>It sends the entity's domain names to crt.sh and Shodan, and its public addresses to Shodan.</li>
      <li>
        A Shodan API key is optional. With one, Keelson also gets the product and version on each port and the subdomains Shodan knows; without one it uses
        Shodan's free InternetDB.{" "}
        <Link href="https://account.shodan.io/" target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1">
          Open your Shodan account <ArrowSquareOutIcon />
        </Link>
      </li>
      <li>Choose the entities to watch. Connect their other accounts first: Sonar starts from what those know.</li>
    </ol>
  );
}

export interface ConnectOptions {
  provider: ProviderId;
  entities: SessionEntity[];
  /** The entity the flow was opened from: its accounts go there, and Sonar watches it. */
  defaultEntityId?: number;
  /** Offer "New entity…". Off for someone an admin limited to some entities. */
  newEntity: boolean;
}

/**
 * The state of adding one platform's accounts: the credential, what it can reach, which of those to add, the entity
 * they belong to and what the credential can read. A credential belongs to one provider, so use it under
 * key={provider}. It never leaves memory: a reload starts again from the credential.
 */
export function useConnect({ provider, entities, defaultEntityId, newEntity }: ConnectOptions) {
  const info = PROVIDER_INFO[provider];
  // A per-entity provider (Sonar) lists entities rather than accounts, and its credential may be left empty.
  const perEntity = !!info.perEntity;
  const optional = info.fields.every((f) => f.optional);
  const [draft, setDraftRaw] = useState<Draft>(() => emptyDraft(provider));
  const token = draftCredential(provider, draft);
  const method = methodOf(provider, draft);
  // The draft assumes a role that each account trusts for one entity: the entity is part of what is checked.
  const bound = boundToEntity(info, draft.method, draft.values);
  const [result, setResult] = useState<Verify | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [probedKey, setProbedKey] = useState("");
  const [entity, setEntityRaw] = useState(defaultEntityId != null ? String(defaultEntityId) : entities[0] ? String(entities[0].id) : NEW);
  const [entityName, setEntityName] = useState("");
  // The external ID the server handed out for an entity that doesn't exist yet, sent back so it stays the same.
  const [pendingId, setPendingId] = useState<string | null>(null);
  const [busy, setBusy] = useState<"verify" | "save" | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const ids = useMemo(() => [...selected].sort(), [selected]);
  // The server probes permissions on the first few accounts only; it says how many.
  const probeLimit = result?.probeLimit ?? ids.length;
  const key = ids.slice(0, probeLimit).join(",");
  /** Where the accounts go, as the server reads it: an entity, or a new one's external ID. */
  const target = (e = entity) => (e === NEW ? (pendingId ? { externalId: pendingId } : {}) : { entityId: Number(e) });

  const verify = async (accountIds: string[], e = entity) => {
    setBusy("verify");
    setErr(null);
    try {
      const r = await api<Verify>("/api/accounts/verify", { method: "POST", body: { provider, token, accountIds, ...target(e) } });
      setResult(r);
      if (e === NEW && r.trust) setPendingId(r.trust.externalId);
      setProbedKey(accountIds.slice(0, r.probeLimit).join(","));
      // First check of a credential: select every account it can see that isn't added yet, then check those.
      if (r.token.valid && !accountIds.length) {
        // A credential that reaches an account already added most likely belongs to the same company.
        const sibling = r.accounts.find((a) => a.added && a.entityId != null);
        if (defaultEntityId == null && !bound && sibling && entities.some((x) => x.id === sibling.entityId)) setEntityRaw(String(sibling.entityId));
        const fresh = r.accounts
          // Opened from one entity, Sonar watches that one; the others can still be ticked.
          .filter((a) => !a.added && (!perEntity || defaultEntityId == null || a.id === accountIdForEntity(defaultEntityId)))
          .map((a) => a.id)
          .sort();
        setSelected(new Set(fresh));
        if (fresh.length) await verify(fresh, e);
      }
    } catch (x) {
      setErr((x as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const valid = !!result?.token.valid;
  const accounts = result?.accounts || [];
  const suggestedName = accounts.find((a) => a.id === ids[0])?.name || "My organization";

  const save = async (): Promise<Connected | null> => {
    setBusy("save");
    setErr(null);
    try {
      const where = entity === NEW ? { entityName: entityName.trim() || suggestedName, ...target() } : { entityId: Number(entity) };
      const r = await api<Connected>("/api/accounts", { method: "POST", body: { provider, token, accountIds: ids, ...where } });
      setBusy(null);
      return r;
    } catch (x) {
      setErr((x as Error).message);
      setBusy(null);
      return null;
    }
  };

  const probes = mergeProbes(result?.probes || {}, accounts);
  return {
    provider,
    info,
    perEntity,
    optional,
    entities,
    newEntity,
    draft,
    method,
    /** What this way of signing in is called in sentences: "access key", "role". */
    cred: method.credential,
    bound,
    /** A changed credential is a new one: what the old one could see no longer applies. */
    setDraft: (d: Draft) => {
      setDraftRaw(d);
      setResult(null);
      setSelected(new Set());
    },
    reset: () => {
      setDraftRaw(emptyDraft(provider));
      setResult(null);
      setSelected(new Set());
      setErr(null);
    },
    token,
    result,
    valid,
    /** What a role in each account must trust (AWS), for the entity chosen. */
    trust: (result?.trust ?? null) as TrustSetup | null,
    accounts,
    ids,
    selected,
    toggle: (id: string, on: boolean) =>
      setSelected((s) => {
        const n = new Set(s);
        if (on) n.add(id);
        else n.delete(id);
        return n;
      }),
    selectAll: (on: boolean) => setSelected(new Set(on ? accounts.map((a) => a.id) : [])),
    entity,
    /** Another entity has another external ID: a credential that is bound to one, or whose trust is shown, is checked again. */
    setEntity: (e: string) => {
      setEntityRaw(e);
      if (result && (bound || result.trust)) void verify(bound ? ids : [], e);
    },
    entityName,
    setEntityName,
    suggestedName,
    // Typing the name of an entity that already exists most likely means that entity, not a second one.
    existing: entity === NEW ? entities.find((e) => sameName(e.name, entityName || suggestedName)) : undefined,
    targetName: entity === NEW ? entityName.trim() || suggestedName : (entities.find((e) => String(e.id) === entity)?.name ?? ""),
    probes,
    gaps: probes.filter((p) => !p.ok && !p.untested),
    /** Nothing in the chosen accounts to test these on. */
    untested: probes.filter((p) => p.untested),
    probeLimit,
    /** The selection changed since the permissions were checked. */
    stale: valid && ids.length > 0 && key !== probedKey,
    busy,
    err,
    verify,
    save,
  };
}
export type Connect = ReturnType<typeof useConnect>;

/** The credential's inputs, the check, and what was wrong with it. */
export function CredentialStep({ c }: { c: Connect }) {
  const { info, optional, token, result, valid, busy, err, accounts, cred } = c;
  return (
    <div className="flex flex-col gap-4">
      <CredentialFields
        provider={c.provider}
        draft={c.draft}
        onChange={c.setDraft}
        onEnter={() => {
          if ((token || optional) && !result && !busy) void c.verify([]);
        }}
        description={
          c.method.machine && !c.method.fields.some((f) => !f.optional)
            ? `Nothing is stored but the role's name and the accounts. Keelson asks the machine for a session each time it scans.`
            : `${optional ? "Leave it empty to use only what needs no key. " : ""}Stored only on this machine, readable by your user only. It is never shown again or sent anywhere except ${info.apiHost}.`
        }
      />
      {c.bound && c.entities.length > 0 && (
        <span className="inline-flex items-start gap-1.5 text-sm text-kumo-subtle">
          <InfoIcon className="mt-0.5 shrink-0" />
          {`Keelson assumes the role with ${c.targetName ? `${c.targetName}'s` : "the entity's"} external ID, which the role's trust policy must name.`}
        </span>
      )}
      {err && !valid && <Banner variant="error" icon={<XCircleIcon weight="fill" />} title="Something went wrong" description={err} />}
      {result && !valid && (
        <Banner
          variant="error"
          icon={<XCircleIcon weight="fill" />}
          title={`${info.label} rejected this ${cred}`}
          description={result.token.message || "Check that it was copied completely and hasn't expired."}
        />
      )}
      {valid && !accounts.length && (
        <Banner
          variant="alert"
          icon={<WarningIcon weight="fill" />}
          title={`This ${cred} can't see any ${info.account}`}
          description={result?.token.message || info.noAccounts}
        />
      )}
      <div className="flex flex-wrap items-center justify-end gap-2">
        {valid ? (
          <>
            <span className="mr-auto inline-flex items-center gap-1.5 text-sm text-kumo-default">
              <CheckCircleIcon weight="fill" className="text-kumo-success" />
              {capitalize(cred)} accepted. It reaches {plural(accounts.length, info.account, info.accounts)}.
            </span>
            <Button variant="secondary" onClick={c.reset}>
              Use another {cred}
            </Button>
          </>
        ) : (
          <Button variant="primary" disabled={!token && !optional} loading={busy === "verify"} onClick={() => c.verify([])}>
            {optional && !token ? "Continue without a key" : `Verify ${cred}`}
          </Button>
        )}
      </div>
    </div>
  );
}

/** The accounts (or, for Sonar, the entities) the credential reaches, to tick the ones to add. */
export function AccountsStep({ c }: { c: Connect }) {
  const { info, perEntity, accounts, ids, selected } = c;
  const Unit = capitalize(info.account);
  const entityOf = (id: number | null) => c.entities.find((e) => e.id === id)?.name;
  const [q, setQ] = useState("");
  const shown = accounts.filter((a) => !q || `${a.name} ${a.id}`.toLowerCase().includes(q.trim().toLowerCase()));
  return (
    <div className="flex flex-col gap-3">
      {accounts.length > 8 && (
        <Input
          className="w-full sm:w-72"
          aria-label={`Search ${info.accounts}`}
          placeholder={`Search ${info.accounts}`}
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
      )}
      <LayerCard className="max-h-80 overflow-auto bg-kumo-base p-0">
        <Table layout="auto">
          <Table.Header variant="compact">
            <Table.Row>
              <Table.CheckHead
                aria-label="Select all"
                checked={ids.length === accounts.length}
                indeterminate={ids.length > 0 && ids.length < accounts.length}
                onCheckedChange={() => c.selectAll(ids.length !== accounts.length)}
              />
              <Table.Head>{Unit}</Table.Head>
              {!perEntity && <Table.Head>{Unit} ID</Table.Head>}
              <Table.Head>
                <span className="sr-only">State</span>
              </Table.Head>
            </Table.Row>
          </Table.Header>
          <Table.Body>
            {shown.map((a) => (
              <Table.Row
                key={a.id}
                variant={selected.has(a.id) ? "selected" : "default"}
                className="cursor-pointer"
                onClick={() => c.toggle(a.id, !selected.has(a.id))}
              >
                <Table.CheckCell
                  checked={selected.has(a.id)}
                  onCheckedChange={(v: boolean) => c.toggle(a.id, v)}
                  onClick={(e: React.MouseEvent) => e.stopPropagation()}
                  aria-label={`${perEntity ? "Watch" : "Scan"} ${a.name}`}
                />
                <Table.Cell className="max-w-64 truncate text-kumo-default">{a.name}</Table.Cell>
                {!perEntity && <Table.Cell className="font-mono text-xs text-kumo-subtle">{a.id}</Table.Cell>}
                <Table.Cell className="whitespace-nowrap text-right">
                  {a.added && (
                    <Badge variant="neutral">
                      {selected.has(a.id)
                        ? `${capitalize(c.cred)} will be used instead`
                        : perEntity
                          ? "Watched"
                          : `Added${entityOf(a.entityId) ? ` to ${entityOf(a.entityId)}` : ""}`}
                    </Badge>
                  )}
                </Table.Cell>
              </Table.Row>
            ))}
          </Table.Body>
        </Table>
      </LayerCard>
      <span className="text-sm text-kumo-subtle">
        {ids.length
          ? `${plural(ids.length, info.account, info.accounts)} selected.`
          : perEntity && accounts.every((a) => a.added)
            ? `Every ${info.account} is already watched.`
            : `Select at least one ${info.account}.`}
      </span>
    </div>
  );
}

/** Which entity the new accounts belong to: an existing one, or a new one with a name. */
export function EntityStep({ c }: { c: Connect }) {
  const { info, entities, entity, existing } = c;
  return (
    <FormGrid>
      {entities.length > 0 && (
        <Select
          className="w-full"
          label="Entity"
          hideLabel={false}
          value={entity}
          onValueChange={(v) => c.setEntity(String(v))}
          description={`The company or team that owns these ${info.accounts}. An entity can hold accounts from every platform. Ones already added stay where they are.`}
          items={{ ...Object.fromEntries(entities.map((e) => [String(e.id), e.name])), ...(c.newEntity ? { [NEW]: "New entity…" } : {}) }}
        />
      )}
      {entity === NEW && (
        <Input
          className="w-full"
          label={entities.length ? "New entity name" : "Entity name"}
          placeholder={c.suggestedName}
          value={c.entityName}
          maxLength={80}
          onChange={(e) => c.setEntityName(e.target.value)}
          description={
            existing ? (
              <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                {existing.name} already exists.
                <Button type="button" size="sm" variant="secondary" onClick={() => c.setEntity(String(existing.id))}>
                  Add to {existing.name}
                </Button>
              </span>
            ) : entities.length ? undefined : (
              `The company or team that owns these ${info.accounts}. Later you can add its accounts on other platforms to the same entity, and other companies as separate entities.`
            )
          }
        />
      )}
    </FormGrid>
  );
}

/** What the credential can read on the selected accounts, and which checks are skipped where it can't. */
export function PermissionsStep({ c }: { c: Connect }) {
  const { info, ids, probes, gaps, untested, stale, probeLimit, busy, cred } = c;
  if (stale || !probes.length)
    return (
      <div className="flex flex-wrap items-center justify-between gap-3">
        <span className="text-sm text-kumo-subtle">
          {ids.length ? `Check what the ${cred} can read on the ${info.accounts} you chose.` : `Choose at least one ${info.account} first.`}
        </span>
        <Button variant="secondary" disabled={!ids.length} loading={busy === "verify"} onClick={() => c.verify(ids)}>
          Check permissions
        </Button>
      </div>
    );
  return (
    <div className="flex flex-col gap-4">
      {gaps.length ? (
        <Banner
          variant="alert"
          icon={<WarningIcon weight="fill" />}
          title={`${plural(gaps.length, "data source")} not readable`}
          description={`You can add the ${info.accounts} now; the checks below are skipped until the ${cred} ${info.needsToRead}.`}
        />
      ) : (
        <Banner
          icon={<CheckCircleIcon weight="fill" />}
          title={untested.length ? `The ${cred} can read everything Keelson could test` : `The ${cred} can read everything Keelson checks`}
          description={`${plural(probes.length - untested.length, "data source")} checked${ids.length > probeLimit ? ` on the first ${probeLimit} ${info.accounts}` : ""}.`}
        />
      )}
      <LayerCard className="max-h-80 overflow-auto bg-kumo-base p-0">
        <Table>
          <Table.Header variant="compact">
            <Table.Row>
              <Table.Head>Data</Table.Head>
              <Table.Head>Used for</Table.Head>
              <Table.Head>Access</Table.Head>
            </Table.Row>
          </Table.Header>
          <Table.Body>
            {[...probes]
              .sort((a, b) => Number(a.ok) - Number(b.ok))
              .map((p) => (
                <Table.Row key={p.source}>
                  <Table.Cell>
                    <div className="text-kumo-default">{p.source}</div>
                    {!p.ok && <div className="text-xs text-kumo-subtle">Needs {p.permission}</div>}
                    {p.untested && p.message && <div className="text-xs text-kumo-subtle">{p.message}</div>}
                  </Table.Cell>
                  <Table.Cell className="text-xs text-kumo-subtle">{p.powers}</Table.Cell>
                  <Table.Cell>
                    {p.ok ? (
                      <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                        <CheckCircleIcon weight="fill" className="text-kumo-success" />
                        Readable
                      </span>
                    ) : p.untested ? (
                      <span className="whitespace-nowrap text-kumo-subtle">Not tested</span>
                    ) : (
                      <span className="inline-flex items-start gap-1.5">
                        <XCircleIcon weight="fill" className="mt-0.5 shrink-0 text-kumo-danger" />
                        {p.missing.length < ids.length ? `No access in ${p.missing.join(", ")}` : "No access"}
                      </span>
                    )}
                  </Table.Cell>
                </Table.Row>
              ))}
          </Table.Body>
        </Table>
      </LayerCard>
    </div>
  );
}

/** One row per data source; `missing` names the probed accounts that can't read it. */
function mergeProbes(byAccount: Record<string, Probe[]>, accounts: VisibleAccount[]) {
  const name = (id: string) => accounts.find((a) => a.id === id)?.name || id;
  const out = new Map<string, Probe & { missing: string[] }>();
  for (const [id, list] of Object.entries(byAccount)) {
    for (const p of list) {
      const cur = out.get(p.source) || out.set(p.source, { ...p, ok: true, missing: [] }).get(p.source)!;
      // Tested in any account, it is known: only what no account could test stays untested.
      if (!p.untested) cur.untested = undefined;
      if (!p.ok && !p.untested) cur.missing.push(name(id));
    }
  }
  return [...out.values()].map((p) => ({ ...p, ok: !p.missing.length && !p.untested }));
}
