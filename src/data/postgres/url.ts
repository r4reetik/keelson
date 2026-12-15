// The PostgreSQL connection URL (KEELSON_POSTGRES_URL): read into a configuration Keelson's own client
// uses, with TLS defaults that never fall back to plain text, and a description for logs
// and admins that never holds the password or an option.
//
// The parser is Keelson's own rather than WHATWG's URL: a PostgreSQL URL's host may be
// empty (a Unix socket), and an unknown option must be refused, not passed on, so a typo
// can't quietly weaken TLS. Problems never quote a value, which could be the password.

import { readFileSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { parseAddress } from "../../shared/cidr.ts";

export interface PgConfig {
  /** null: a Unix socket. */
  host: string | null;
  port: number;
  socketDir: string | null;
  database: string;
  user: string;
  password: string | null;
  sslmode: "disable" | "require" | "verify-ca" | "verify-full";
  /** A path, read at each connection. */
  sslrootcert: string | "system";
  channelBinding: "require" | "prefer" | "disable";
  connectTimeoutMs: number;
  /** Being let in without a password is accepted: true only for a Unix socket or a loopback address. */
  allowNoPassword: boolean;
}

const OPTIONS = new Set(["sslmode", "sslrootcert", "channel_binding", "connect_timeout", "host"]);
const SSLMODES = new Set(["disable", "require", "verify-ca", "verify-full"]);
const BINDINGS = new Set(["require", "prefer", "disable"]);
// A host name as DNS has them, with "_" which some internal names carry.
const HOST_NAME = /^[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?$/;

class Problem extends Error {}

/** Percent-decoding as libpq does it: "+" stays a plus; a "%" must be followed by two hex digits. */
function decode(part: string, what: string): string {
  if (!part.includes("%")) return part;
  if (/%(?![0-9A-Fa-f]{2})/.test(part)) throw new Problem(`The PostgreSQL URL's ${what} has a % that isn't followed by two hex digits; write a % as %25.`);
  try {
    return decodeURIComponent(part);
  } catch {
    throw new Problem(`The PostgreSQL URL's ${what} isn't valid UTF-8 once its %-escapes are decoded.`);
  }
}

/** An option's name as it may be shown: printable, and short. */
const shown = (name: string): string => {
  const clean = name.replace(/[^\x21-\x7e]/g, "?");
  return clean.length > 40 ? `${clean.slice(0, 40)}…` : clean;
};

function readPasswordFile(file: string): string {
  let bytes: Buffer;
  try {
    bytes = readFileSync(file);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code ?? "unreadable";
    throw new Problem(`KEELSON_POSTGRES_PASSWORD_FILE can't be read (${code}). Check that ${file} exists and Keelson may read it.`);
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new Problem("KEELSON_POSTGRES_PASSWORD_FILE isn't UTF-8 text.");
  }
  const password = text.replace(/[\r\n]+$/, "");
  if (!password) throw new Problem("KEELSON_POSTGRES_PASSWORD_FILE is empty. Put the PostgreSQL password in it.");
  if (password.includes("\0")) throw new Problem("KEELSON_POSTGRES_PASSWORD_FILE holds a NUL character, which a PostgreSQL password can't.");
  return password;
}

function parse(url: string, passwordFile: string | null): PgConfig {
  const text = url.trim();
  const scheme = /^postgres(?:ql)?:\/\//i.exec(text);
  if (!scheme) throw new Problem("The PostgreSQL URL must start with postgres:// or postgresql://.");
  if (text.includes("#")) throw new Problem("The PostgreSQL URL holds a #. Write a # in the password or another part as %23.");
  if (text.includes("\0")) throw new Problem("The PostgreSQL URL holds a NUL character.");
  const rest = text.slice(scheme[0].length);
  // The authority ends at the first "/" or "?"; within it, the last "@" ends the user and password.
  const end = rest.search(/[/?]/);
  const authority = end < 0 ? rest : rest.slice(0, end);
  const afterAuthority = end < 0 ? "" : rest.slice(end);
  const at = authority.lastIndexOf("@");
  const userinfo = at < 0 ? null : authority.slice(0, at);
  const hostport = at < 0 ? authority : authority.slice(at + 1);

  let user = "";
  let urlPassword: string | null = null;
  if (userinfo !== null) {
    const colon = userinfo.indexOf(":");
    user = decode(colon < 0 ? userinfo : userinfo.slice(0, colon), "user");
    if (colon >= 0) urlPassword = decode(userinfo.slice(colon + 1), "password") || null;
  }
  if (!user) throw new Problem("The PostgreSQL URL must name a user: postgres://user@host/database.");
  if (user.includes("\0") || urlPassword?.includes("\0")) throw new Problem("The PostgreSQL URL holds a NUL character.");

  // Host and port: "host", "host:port", "[v6]", "[v6]:port", or nothing (a Unix socket).
  if (hostport.includes(",")) throw new Problem("The PostgreSQL URL names several hosts. Keelson connects to one: name only the primary.");
  let host = "";
  let portText = "";
  if (hostport.startsWith("[")) {
    const close = hostport.indexOf("]");
    if (close < 0) throw new Problem("The PostgreSQL URL's host has a [ without its ].");
    host = hostport.slice(1, close);
    const after = hostport.slice(close + 1);
    if (after && !after.startsWith(":")) throw new Problem("The PostgreSQL URL's host isn't valid after its ].");
    portText = after.slice(1);
    const v6 = parseAddress(host);
    if (!v6?.v6) throw new Problem("The PostgreSQL URL's host in [ ] isn't an IPv6 address.");
  } else {
    const colon = hostport.lastIndexOf(":");
    host = decode(colon < 0 ? hostport : hostport.slice(0, colon), "host");
    portText = colon < 0 ? "" : hostport.slice(colon + 1);
    if (host.includes(":"))
      throw new Problem("The PostgreSQL URL's host has a colon. Write an IPv6 address in brackets: postgres://user@[2001:db8::1]:5432/database.");
    if (host && !parseAddress(host) && !HOST_NAME.test(host)) throw new Problem("The PostgreSQL URL's host isn't a valid host name or address.");
  }
  let port = 5432;
  if (portText) {
    if (!/^\d{1,5}$/.test(portText) || Number(portText) < 1 || Number(portText) > 65535)
      throw new Problem("The PostgreSQL URL's port must be a whole number from 1 to 65535.");
    port = Number(portText);
  }

  const query = afterAuthority.indexOf("?");
  const path = query < 0 ? afterAuthority : afterAuthority.slice(0, query);
  const database = decode(path.replace(/^\//, ""), "database");
  if (!database) throw new Problem("The PostgreSQL URL must name a database: postgres://user@host/database.");
  if (database.includes("\0")) throw new Problem("The PostgreSQL URL holds a NUL character.");

  const options = new Map<string, string>();
  if (query >= 0) {
    for (const pair of afterAuthority.slice(query + 1).split("&")) {
      if (!pair) continue;
      const eq = pair.indexOf("=");
      const name = decode(eq < 0 ? pair : pair.slice(0, eq), "option name");
      if (!OPTIONS.has(name)) throw new Problem(`Keelson doesn't support the PostgreSQL URL option ${shown(name)}.`);
      if (options.has(name)) throw new Problem(`The PostgreSQL URL gives the option ${name} twice.`);
      options.set(name, eq < 0 ? "" : decode(pair.slice(eq + 1), `option ${name}`));
    }
  }

  // A Unix socket: an empty host with a socket folder.
  const socketDir = options.get("host") ?? null;
  if (socketDir !== null) {
    if (host)
      throw new Problem(
        "The PostgreSQL URL gives a host and the host option. Use the host option only for a Unix socket's folder, with an empty host: postgres://user@/database?host=/var/run/postgresql.",
      );
    if (!socketDir || !isAbsolute(socketDir) || socketDir.includes("\0"))
      throw new Problem("The PostgreSQL URL's host option must be the absolute path of the folder holding PostgreSQL's socket.");
  } else if (!host) {
    throw new Problem("The PostgreSQL URL has no host. Name the server, or give a Unix socket's folder: postgres://user@/database?host=/var/run/postgresql.");
  }
  const hostOrNull = socketDir !== null ? null : host;
  const loopback = isLoopback(hostOrNull);

  const sslmodeText = options.get("sslmode");
  if (sslmodeText === "prefer" || sslmodeText === "allow")
    throw new Problem(
      `sslmode=${sslmodeText} isn't supported: it falls back to plain text without saying so. Use verify-full, verify-ca or require, or disable on a trusted network.`,
    );
  if (sslmodeText !== undefined && !SSLMODES.has(sslmodeText)) throw new Problem("sslmode must be disable, require, verify-ca or verify-full.");
  const sslmode = (sslmodeText ?? (loopback ? "disable" : "verify-full")) as PgConfig["sslmode"];
  if (hostOrNull === null && sslmode !== "disable") throw new Problem("A Unix socket doesn't use TLS. Remove sslmode, or set sslmode=disable.");

  const bindingText = options.get("channel_binding");
  if (bindingText !== undefined && !BINDINGS.has(bindingText)) throw new Problem("channel_binding must be require, prefer or disable.");
  const channelBinding = (bindingText ?? (sslmode === "require" ? "require" : sslmode === "disable" ? "disable" : "prefer")) as PgConfig["channelBinding"];
  if (channelBinding === "require" && sslmode === "disable")
    throw new Problem("channel_binding=require needs TLS. Set sslmode to verify-full, verify-ca or require.");

  const rootText = options.get("sslrootcert");
  if (rootText === "") throw new Problem("sslrootcert must be the path of a PEM file, or system.");
  const sslrootcert = rootText === undefined || rootText === "system" ? "system" : resolve(rootText);
  if (sslmode === "verify-ca" && sslrootcert === "system")
    throw new Problem("sslmode=verify-ca needs sslrootcert: the file of the authority that signed the server's certificate.");

  const timeoutText = options.get("connect_timeout");
  let connectTimeoutMs = 10_000;
  if (timeoutText !== undefined) {
    if (!/^\d{1,3}$/.test(timeoutText) || Number(timeoutText) < 1 || Number(timeoutText) > 120)
      throw new Problem("connect_timeout must be a whole number of seconds from 1 to 120.");
    connectTimeoutMs = Number(timeoutText) * 1000;
  }

  let password = urlPassword;
  if (passwordFile !== null) {
    if (password !== null) throw new Problem("Give the PostgreSQL password in KEELSON_POSTGRES_URL or in KEELSON_POSTGRES_PASSWORD_FILE, not both.");
    password = readPasswordFile(passwordFile);
  }

  return { host: hostOrNull, port, socketDir, database, user, password, sslmode, sslrootcert, channelBinding, connectTimeoutMs, allowNoPassword: loopback };
}

export function parsePgUrl(url: string, passwordFile: string | null): { config: PgConfig } | { problem: string } {
  try {
    return { config: parse(url, passwordFile) };
  } catch (e) {
    if (e instanceof Problem) return { problem: e.message };
    throw e;
  }
}

/** For logs and admins: "postgres://keelson_owner@db.internal:5432/keelson (TLS verify-full)". Never a password or an option. */
export function describePg(cfg: PgConfig): string {
  const user = encodeURIComponent(cfg.user);
  const database = encodeURIComponent(cfg.database);
  if (cfg.host === null) return `postgres://${user}@/${database} (Unix socket ${cfg.socketDir ?? "?"}${cfg.port === 5432 ? "" : `, port ${cfg.port}`})`;
  const host = cfg.host.includes(":") ? `[${cfg.host}]` : cfg.host;
  return `postgres://${user}@${host}:${cfg.port}/${database} (${cfg.sslmode === "disable" ? "no TLS" : `TLS ${cfg.sslmode}`})`;
}

/** localhost, 127.0.0.0/8, ::1, or a socket. */
export function isLoopback(host: string | null): boolean {
  if (host === null) return true;
  const name = host.trim().replace(/^\[(.*)\]$/, "$1");
  if (name.toLowerCase() === "localhost") return true;
  const address = parseAddress(name);
  if (!address) return false;
  if (!address.v6) return address.n >> 24n === 127n;
  // ::1, or 127.x.x.x mapped into IPv6 (::ffff:127.0.0.1).
  return address.n === 1n || (address.n >> 32n === 0xffffn && ((address.n >> 24n) & 0xffn) === 127n);
}
