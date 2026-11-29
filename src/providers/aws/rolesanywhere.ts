// IAM Roles Anywhere: a machine outside AWS trades a certificate, issued by an
// authority the account registered as a trust anchor, for a role's session. The
// request is signed like SigV4, with the certificate's private key in place of a
// secret key (AWS4-X509-RSA-SHA256 or AWS4-X509-ECDSA-SHA256), and names the
// certificate by its serial number in decimal. Only node:crypto, like sigv4.ts.
// See https://docs.aws.amazon.com/rolesanywhere/latest/userguide/authentication-sign-process.html

import { createPrivateKey, sign, X509Certificate, type KeyObject } from "node:crypto";
import { canonicalRequest, sha256Hex } from "./sigv4.ts";
import { errorOf } from "./client.ts";
import { pemBlocks } from "../../core/pem.ts";
import { request } from "../../core/net.ts";
import type { AwsSession } from "./session.ts";

export interface RolesAnywhere {
  certificate: string;
  privateKey: string;
  /** Intermediate certificates, when the trust anchor's authority didn't issue the certificate itself. */
  chain: string[];
  trustAnchorArn: string;
  profileArn: string;
  roleArn: string;
}

/** The region a Roles Anywhere ARN is in: sessions are asked for there. */
export const regionOfArn = (arn: string): string => arn.split(":")[3] ?? "";

/** A certificate's DER as base64, as X-Amz-X509 carries it. */
const der64 = (pem: string): string => new X509Certificate(pem).raw.toString("base64");

/** What a certificate and key can sign with, or why they can't be used. */
export function readCertificate(certificate: string, privateKey: string): { cert: X509Certificate; key: KeyObject; algorithm: string } | string {
  const [certPem] = pemBlocks(certificate);
  const [keyPem] = pemBlocks(privateKey);
  if (!certPem) return "Paste the certificate, from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----.";
  if (!keyPem) return "Paste the private key, from -----BEGIN … PRIVATE KEY----- to its END line.";
  let cert: X509Certificate;
  let key: KeyObject;
  try {
    cert = new X509Certificate(certPem);
  } catch {
    return "The certificate can't be read. Paste it in PEM form.";
  }
  try {
    key = createPrivateKey(keyPem);
  } catch {
    return "The private key can't be read. It must be unencrypted, in PEM form.";
  }
  if (!cert.checkPrivateKey(key)) return "The private key doesn't belong to the certificate.";
  const algorithm = key.asymmetricKeyType === "rsa" ? "AWS4-X509-RSA-SHA256" : key.asymmetricKeyType === "ec" ? "AWS4-X509-ECDSA-SHA256" : null;
  if (!algorithm) return "The private key must be RSA or EC, which IAM Roles Anywhere signs with.";
  return { cert, key, algorithm };
}

/** The headers of a CreateSession request, signed with the certificate's key. */
export function signSession(o: RolesAnywhere, body: string, now = new Date()): { host: string; headers: Record<string, string> } {
  const read = readCertificate(o.certificate, o.privateKey);
  if (typeof read === "string") throw new Error(read);
  const region = regionOfArn(o.trustAnchorArn);
  const host = `rolesanywhere.${region}.amazonaws.com`;
  const extra: Record<string, string> = { "content-type": "application/json", "x-amz-x509": read.cert.raw.toString("base64") };
  if (o.chain.length) extra["x-amz-x509-chain"] = o.chain.map(der64).join(",");
  const { headers, names, canonical, amzDate, scope } = canonicalRequest(
    { host, path: "/sessions", query: {}, region, service: "rolesanywhere", now },
    "POST",
    body,
    extra,
  );
  const toSign = [read.algorithm, amzDate, scope, sha256Hex(canonical)].join("\n");
  // RSA signs PKCS#1 v1.5 and EC signs DER, node:crypto's defaults; AWS wants the signature in hex.
  const signature = sign("sha256", Buffer.from(toSign), read.key).toString("hex");
  const serial = BigInt(`0x${read.cert.serialNumber}`).toString(10);
  const { host: _host, ...sent } = headers;
  return {
    host,
    headers: { ...sent, Authorization: `${read.algorithm} Credential=${serial}/${scope}, SignedHeaders=${names.join(";")}, Signature=${signature}` },
  };
}

/** Asks Roles Anywhere for an hour-long session of the role. Changes nothing in the account. */
export async function createSession(o: RolesAnywhere): Promise<AwsSession> {
  const body = JSON.stringify({ profileArn: o.profileArn, roleArn: o.roleArn, trustAnchorArn: o.trustAnchorArn, durationSeconds: 3600 });
  const { host, headers } = signSession(o, body);
  const res = await request(`https://${host}/sessions`, { method: "POST", headers, body, signal: AbortSignal.timeout(30_000) });
  const text = await res.text();
  if (!res.ok) throw errorOf(res, text);
  const j = JSON.parse(text);
  // The reference writes the fields in camelCase in one place and PascalCase in another: both are read.
  const c = j?.credentialSet?.[0]?.credentials ?? j?.CredentialSet?.[0]?.Credentials;
  const pick = (k: string) => String(c?.[k] ?? c?.[k[0].toUpperCase() + k.slice(1)] ?? "");
  if (!pick("accessKeyId") || !pick("secretAccessKey")) throw new Error("IAM Roles Anywhere didn't return a session.");
  return {
    accessKeyId: pick("accessKeyId"),
    secretAccessKey: pick("secretAccessKey"),
    sessionToken: pick("sessionToken"),
    expiration: Date.parse(pick("expiration")) || undefined,
  };
}
