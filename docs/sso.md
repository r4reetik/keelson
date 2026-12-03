# Single sign-on

People can sign in to Keelson with their organization's account instead of, or as well as, a Keelson password.
Keelson speaks OpenID Connect, which Okta, Microsoft Entra ID, Google, Keycloak, Authentik, Auth0, JumpCloud,
OneLogin, Zitadel, Cloudflare Access (as an OIDC application) and most other identity providers offer. SAML isn't
supported.

An admin sets it up on the **Users** page, under **Single sign-on**. Keelson only reads who the person is: it asks
for the `openid`, `email` and `profile` scopes (and `groups` for Okta), and never for anything at the provider
beyond that.

## Adding a provider

1. Make sure Keelson is opened at its final address. The **redirect URI** Keelson asks you to register is that
   address followed by `/api/sso/callback`, for example `https://keelson.example.com/api/sso/callback`. If people
   open Keelson at another address than the one you're on, set it as the link URL under **Settings** first.
   Behind a reverse proxy that terminates TLS, set `KEELSON_TRUST_PROXY=1` so the address starts with `https://`.
2. On the Users page, choose **Add provider** and pick yours. The form shows how to register Keelson there as a
   web application that uses the authorization code flow, with the redirect URI to copy.
3. Paste the **issuer**, the **client ID** and the **client secret** the provider gives you. Keelson reads
   everything else from the issuer's `/.well-known/openid-configuration`, and refuses to save an issuer it can't
   read or that calls itself something else.
4. Choose who may sign in through it (below), and leave **Show on the sign-in page** off while you set it up.
5. From the provider's menu, choose **Try signing in**. You sign in at the provider, and Keelson shows what it
   sent (the email address, the name, the groups and the names of every claim) and what would happen, without
   signing anyone in or changing anything. When it's right, show the provider on the sign-in page.

The client secret is stored with Keelson's other credentials in `credentials.json` in the data folder, and is
never shown again; the form says only whether one is stored.

## Who can sign in

Each provider says who may come in through it:

- **People added on the Users page.** An admin adds the person with their email address at the provider as their
  username, and chooses **With single sign-on** (no password). Anyone else the provider lets in is refused.
- **Anyone it lets in.** Someone new gets an account the first time they sign in, with the role and entities you
  choose. Change their role on the Users page afterwards, as for anyone.
- **People in these groups.** You name groups as the provider sends them, each with a role and the entities it
  sees. Someone in several groups gets the highest role among them, for the entities of the groups that give it.
  Their role is read again every time they sign in, so it can't be changed on the Users page; someone in none of
  the groups is refused, and signed out of Keelson if they were signed in. Keelson always keeps one admin: the
  last admin stays one whatever their groups say.

**Email domains** limit any of these to people whose email address is in one of them. For Google they are
required, and checked against Google's `hd` claim: Google lets anyone with a Google account sign in, and a personal
Google account can be registered with a work email address.

### How Keelson knows who someone is

The first time someone signs in through a provider, Keelson matches the email address it sends to a username.
After that it knows them by the provider's subject (`sub`), its own ID for them, which doesn't change when their
email address does. So:

- An email address the provider marks unverified (`email_verified: false`) is never used to match or add anyone.
- A Keelson account already linked to someone at a provider isn't taken over by another person who gets the same
  email address there later. An admin can **Forget** the old sign-in from the person's menu on the Users page; their
  next sign-in is matched by email again.
- Changing a provider's issuer forgets everyone's link to it: another issuer could give the same subject to someone
  else.

Someone added with a one-time password who signs in through the provider instead loses the one-time password: it's
no longer needed.

## Passwords

Under **Password sign-in**, choose who may still sign in with a password while a provider is on the sign-in page:
**everyone who has one** (the default) or **only admins**. With only admins, the sign-in page leads with the
providers and the password form is one click away, for admins to get in if the provider fails. Someone added for
single sign-on has no password either way.

If nobody can sign in as an admin, `docker exec keelson node dist/bin.js --reset-password <username>` prints a
one-time password for them, whether or not they had a password before.

## Sessions

A session made through a provider ends 12 hours after sign-in, however active it is, so someone the provider stops
letting in is out of Keelson within that time (at once, if they sign in again and are refused). Removing a provider,
or taking it off the sign-in page, signs out everyone who came in through it. Signing out of Keelson doesn't sign
you out of the provider.

## Notes for each provider

- **Okta.** The issuer is your Okta address, `https://your-org.okta.com`, or a custom authorization server's
  (`https://your-org.okta.com/oauth2/default`). For groups, set a **Groups claim** named `groups` on the
  application's Sign On tab, with a filter (for example, Starts with `keelson-`).
- **Microsoft Entra ID.** The issuer is `https://login.microsoftonline.com/<tenant ID>/v2.0`. Multi-tenant
  endpoints (`common`, `organizations`) are refused, since anyone with a Microsoft account could sign in. Add the
  `email` claim under Token configuration, or Keelson uses the user principal name. A groups claim sends each
  group's **object ID**, so name groups by ID; limit it to groups assigned to the application, or a person in more
  than 200 groups gets none.
- **Google.** The issuer is `https://accounts.google.com`. Make the OAuth consent screen Internal, and name your
  Workspace domains. Google doesn't send groups.
- **Keycloak.** The issuer is `https://<your Keycloak>/realms/<realm>`. For groups, add a Group Membership mapper
  named `groups` to the client's dedicated scope, with Full group path off. A nested claim such as
  `realm_access.roles` works too: name it as the groups claim.
- **Authentik.** The issuer is the provider's OpenID Configuration Issuer,
  `https://<your authentik>/application/o/<slug>/`. It sends groups in the `groups` claim with the `profile` scope.

A provider inside your VPN or zero trust network is reached through the default network on the **Networks** page,
like Keelson's other own requests.

## What Keelson checks

- The sign-in uses the authorization code flow with PKCE (S256), a fresh state and nonce, and a state bound to the
  browser that started it with a cookie, used once and for ten minutes at most.
- The code goes to the token endpoint of the provider the sign-in started at, never one the answer names; an answer
  that names another issuer (RFC 9207) is refused.
- The ID token's signature is checked against the keys the provider publishes, with RSA, RSA-PSS, ECDSA or EdDSA;
  `none` and shared-secret algorithms are refused. Its issuer, audience (and authorized party), expiry, issue time
  and nonce are checked.
- The issuer and every endpoint must be HTTPS, except on the machine Keelson runs on.
- A message about a failed sign-in is kept in memory for a few minutes; the address holds only its ID, never the
  person's email address or what the provider said.

Not built: SAML, provisioning people ahead of their first sign-in from the provider (SCIM), signing out at the
provider, and more than one Keelson server sharing sessions.
