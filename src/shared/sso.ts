// Single sign-on: people sign in to Keelson with their organization's identity
// provider (Okta, Microsoft Entra ID, Google, Keycloak, Authentik or any other
// that speaks OpenID Connect) instead of, or as well as, a Keelson password.
//
// An admin adds a provider on the Users page. Each one says who may sign in
// through it: only people an admin added (matched by email the first time, then
// by the provider's own ID for them), anyone it lets in with a role chosen here,
// or the people in the groups it names, with a role per group that is read again
// at every sign-in. The client secret is in the vault, like a platform's token.
//
// The kind of provider only picks wording, the issuer's usual shape and the
// scopes asked for: every provider is spoken to the same way (src/server/oidc.ts),
// so a new product is an entry in SSO_KIND_INFO and nothing else.

import type { Role } from "./roles.ts";

export const SSO_KINDS = ["okta", "entra", "google", "keycloak", "authentik", "oidc"] as const;
export type SsoKind = (typeof SSO_KINDS)[number];
export const isSsoKind = (v: unknown): v is SsoKind => typeof v === "string" && (SSO_KINDS as readonly string[]).includes(v);

export interface SsoKindInfo {
  label: string;
  /** What the issuer looks like, as a placeholder. */
  issuer: string;
  /** The scopes asked for unless the admin changes them. `openid` is always asked for. */
  scopes: string;
  /** The claim that lists a person's groups, when it isn't "groups". */
  groupsClaim?: string;
  /** How to register Keelson with it: shown beside the form, one step or fact each. */
  setup: string[];
  /** Where its own documentation explains registering an OpenID Connect application. */
  docs?: string;
  /**
   * It lets anyone with an account of its own sign in (Google), so it must be limited to the organization's domains,
   * which it names in a claim of its own (`hd`) rather than by the email address, which a personal account can share.
   */
  hostedDomain?: boolean;
}

export const SSO_KIND_INFO: Record<SsoKind, SsoKindInfo> = {
  okta: {
    label: "Okta",
    issuer: "https://your-org.okta.com",
    scopes: "openid email profile groups",
    setup: [
      "In the Okta Admin Console, go to Applications → Create App Integration, choose OIDC - OpenID Connect and Web Application.",
      "Add the sign-in redirect URI below, and assign the people or groups who use Keelson.",
      "Copy the client ID and the client secret into this form. The issuer is your Okta address (https://your-org.okta.com), or an authorization server's issuer if you use one.",
      "For roles by group: on the application's Sign On tab, set a Groups claim named groups, with a filter such as Starts with keelson-.",
    ],
    docs: "https://help.okta.com/en-us/content/topics/apps/apps_app_integration_wizard_oidc.htm",
  },
  entra: {
    label: "Microsoft Entra ID",
    issuer: "https://login.microsoftonline.com/<tenant ID>/v2.0",
    scopes: "openid email profile",
    setup: [
      "In the Microsoft Entra admin center, go to App registrations → New registration, for accounts in this organizational directory only, with a Web redirect URI: the one below.",
      "Under Certificates & secrets, add a client secret and copy its value. The client ID is the Application (client) ID.",
      "The issuer is https://login.microsoftonline.com/<Directory (tenant) ID>/v2.0. A multi-tenant endpoint (common, organizations) is refused: anyone with a Microsoft account could sign in.",
      "Add the email claim under Token configuration, or Keelson uses the user principal name instead.",
      "For roles by group: under Token configuration, add a groups claim. Entra ID sends each group's object ID, so the rules below name groups by ID. Limit it to Groups assigned to the application, so a person in hundreds of groups still gets them.",
    ],
    docs: "https://learn.microsoft.com/entra/identity-platform/quickstart-register-app",
  },
  google: {
    label: "Google",
    issuer: "https://accounts.google.com",
    scopes: "openid email profile",
    setup: [
      "In the Google Cloud console, go to APIs & Services → Credentials → Create credentials → OAuth client ID, of type Web application, with the redirect URI below.",
      "Set the OAuth consent screen's user type to Internal, so only your Google Workspace accounts can use it.",
      "Name your Workspace domains below: Google lets anyone with a Google account sign in, so Keelson only accepts accounts your Workspace manages.",
      "Google doesn't send groups, so roles by group aren't available: add people on the Users page, or let anyone in your domains join with one role.",
    ],
    docs: "https://developers.google.com/identity/openid-connect/openid-connect",
    hostedDomain: true,
  },
  keycloak: {
    label: "Keycloak",
    issuer: "https://keycloak.example.com/realms/<realm>",
    scopes: "openid email profile",
    setup: [
      "In your realm, go to Clients → Create client, of type OpenID Connect, with Client authentication on and only the Standard flow.",
      "Add the redirect URI below as a valid redirect URI, and copy the client secret from the Credentials tab.",
      "The issuer is https://<your Keycloak>/realms/<realm> (with /auth before /realms on versions before 17).",
      "For roles by group: in the client's dedicated scope, add a Group Membership mapper with the token claim name groups, and Full group path off.",
    ],
    docs: "https://www.keycloak.org/docs/latest/server_admin/#_oidc_clients",
  },
  authentik: {
    label: "Authentik",
    issuer: "https://authentik.example.com/application/o/<slug>/",
    scopes: "openid email profile",
    setup: [
      "In the admin interface, go to Applications → Create with provider, with an OAuth2/OpenID provider of client type Confidential.",
      "Add the redirect URI below, and copy the client ID and secret.",
      "The issuer is the provider's OpenID Configuration Issuer: https://<your authentik>/application/o/<application slug>/.",
      "Authentik sends the person's groups in the groups claim with the profile scope.",
    ],
    docs: "https://docs.goauthentik.io/add-secure-apps/providers/oauth2/",
  },
  oidc: {
    label: "Other OpenID Connect provider",
    issuer: "https://idp.example.com",
    scopes: "openid email profile",
    setup: [
      "Register Keelson as a web application (a confidential client) that uses the authorization code flow, with the redirect URI below.",
      "The issuer is the address whose /.well-known/openid-configuration describes the provider; Keelson reads everything else from there.",
      "For roles by group, the provider must send the person's groups in a claim of the ID token or of its user info: name that claim below.",
    ],
  },
};

/**
 * Who may sign in through a provider:
 * - invited: only people an admin added on the Users page, whose username is the email address the provider sends;
 * - anyone: anyone the provider lets in (and within the domains named), who joins with the role and entities chosen;
 * - groups: anyone in a group a rule names, with the role and entities of their rules, read again at every sign-in.
 */
export const SSO_ACCESS = ["invited", "anyone", "groups"] as const;
export type SsoAccess = (typeof SSO_ACCESS)[number];
export const isSsoAccess = (v: unknown): v is SsoAccess => typeof v === "string" && (SSO_ACCESS as readonly string[]).includes(v);

export const SSO_ACCESS_INFO: Record<SsoAccess, { label: string; description: string }> = {
  invited: {
    label: "People added on the Users page",
    description: "Someone signs in only when an admin added them with their email address as their username. Their role is set here.",
  },
  anyone: {
    label: "Anyone it lets in",
    description: "Anyone the provider lets in, within the domains named, gets an account the first time with the role below. Change it here afterwards.",
  },
  groups: {
    label: "People in these groups",
    description:
      "The provider's groups decide who signs in and with which role, every time they sign in. Someone in no group listed is refused, and their role can't be changed here.",
  },
};

/** One group's access: everyone in it gets this role, for these entities (null for every entity). */
export interface SsoRule {
  group: string;
  role: Role;
  entities: number[] | null;
}

/** Whether people who aren't admins may sign in with a password while a provider is shown on the sign-in page. */
export const PASSWORD_SIGN_IN = ["everyone", "admins"] as const;
export type PasswordSignIn = (typeof PASSWORD_SIGN_IN)[number];
export const isPasswordSignIn = (v: unknown): v is PasswordSignIn => typeof v === "string" && (PASSWORD_SIGN_IN as readonly string[]).includes(v);

/** At most this many rules a provider, domains, and characters in a group's name. */
export const MAX_SSO_RULES = 50;
export const MAX_SSO_DOMAINS = 20;
export const MAX_GROUP = 256;

/**
 * What a person's groups give them: the highest role any of their groups' rules gives, for the entities of the rules
 * that give that role (every entity when one of them does). Null when no rule names one of their groups. A role
 * applies to every entity the person sees, so combining a higher role from one group with another group's entities
 * would give more than either rule says.
 */
export function accessFromGroups(groups: string[], rules: SsoRule[], roles: readonly Role[]): { role: Role; entities: number[] | null } | null {
  const mine = new Set(groups);
  const matched = rules.filter((r) => mine.has(r.group));
  if (!matched.length) return null;
  const role = matched.reduce((best, r) => (roles.indexOf(r.role) > roles.indexOf(best) ? r.role : best), matched[0].role);
  if (role === "admin") return { role, entities: null };
  const giving = matched.filter((r) => r.role === role);
  if (giving.some((r) => !r.entities)) return { role, entities: null };
  return { role, entities: [...new Set(giving.flatMap((r) => r.entities ?? []))].sort((a, b) => a - b) };
}

/** The domain of an email address, lowercase, or null. */
export const emailDomain = (email: string | null): string | null => {
  const at = email?.lastIndexOf("@") ?? -1;
  return email && at > 0 ? email.slice(at + 1).toLowerCase() : null;
};

// ---- the API

/** A provider as the Users page lists it. The client secret never comes back: only whether one is stored. */
export interface SsoProviderRow {
  id: number;
  name: string;
  kind: SsoKind;
  issuer: string;
  clientId: string;
  hasSecret: boolean;
  scopes: string;
  /** Shown on the sign-in page. A hidden provider can still be tried by an admin. */
  enabled: boolean;
  /** Email domains accepted (for Google, Workspace domains); empty for any. */
  domains: string[];
  access: SsoAccess;
  /** For `anyone`: the role and entities people join with. */
  role: Role;
  entities: number[] | null;
  /** For `groups`: the claim that lists groups, and what each group gives. */
  groupsClaim: string;
  rules: SsoRule[];
  /** How many users have signed in through it. */
  people: number;
}

export interface SsoResponse {
  providers: SsoProviderRow[];
  passwords: PasswordSignIn;
  /** The address to register with every provider as where it sends people back. */
  redirectUri: string;
}

/** What the Users page sends to add or change a provider. A secret left out keeps the stored one. */
export interface SsoInput {
  name: string;
  kind: SsoKind;
  issuer: string;
  clientId: string;
  clientSecret?: string;
  scopes: string;
  enabled: boolean;
  domains: string[];
  access: SsoAccess;
  role: Role;
  entities: number[] | null;
  groupsClaim: string;
  rules: SsoRule[];
}

/** What the sign-in page offers: the providers shown on it, and who may still use a password. */
export interface SignInOptions {
  providers: { id: number; name: string; kind: SsoKind }[];
  passwords: PasswordSignIn;
}

/** A provider a user can sign in through, as the Users page shows it. */
export interface UserIdentity {
  providerId: number;
  provider: string;
  email: string | null;
  lastUsedAt: string | null;
}

/** Why a sign-in through a provider didn't go through, shown once on the sign-in page. */
export interface SsoNotice {
  error: string;
}

/** What trying a provider found: what it sent about the person, and what Keelson would do with it. Nobody is signed in. */
export interface SsoTryResult {
  provider: string;
  subject: string;
  email: string | null;
  emailVerified: boolean | null;
  name: string | null;
  /** The groups claim as it came, or null when the provider sent none. */
  groups: string[] | null;
  /** Every claim's name, so a missing groups claim can be found under another name. */
  claims: string[];
  /** What would happen: who they'd sign in as, or why they'd be refused. */
  outcome: { ok: true; username: string; role: Role; entities: number[] | null; joins: boolean } | { ok: false; error: string };
}
