// The names inside a SQLite generation file. Every physical table and index has a
// random name that says nothing about the entity, the account or the logical table it
// holds, so the file's schema tells a reader nothing; user SQL that mentions the prefix
// is refused before it is parsed (checkText), so none of them can be named even when known.

import { randomBytes } from "node:crypto";

export const PREFIX = "__kd_";
/** Keys and values: layout, generation, built_at, group hashes and the writer's watermarks. */
export const META = "__kd_x_meta";
/** Which physical table holds each entity's logical table. */
export const TABLES = "__kd_x_tables";
/** shapeOf() JSON of each shape in use. */
export const SHAPES = "__kd_x_shapes";
/** Each account's placement and projection. */
export const ACCOUNTS = "__kd_x_accounts";
/** Each account's images and repositories, with the stamp they were projected from. */
export const UNITS = "__kd_x_units";
/** Bump when the internal tables or the naming change: a full build follows. */
export const LAYOUT = 1;

/** RFC 4648's base32 alphabet, lowercase. */
const BASE32 = "abcdefghijklmnopqrstuvwxyz234567";

/** 20 characters of base32 from 100 random bits (13 random bytes; the last 4 bits are left over). */
function random20(): string {
  let out = "";
  let value = 0;
  let bits = 0;
  for (const byte of randomBytes(13)) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5 && out.length < 20) {
      bits -= 5;
      out += BASE32[(value >>> bits) & 31];
    }
    value &= (1 << bits) - 1;
  }
  return out;
}

/** "__kd_t_" + 20 characters of lowercase RFC 4648 base32 (100 random bits from crypto.randomBytes). */
export function newPhysicalName(): string {
  return `${PREFIX}t_${random20()}`;
}

/** "__kd_i_" + 20 characters, likewise. */
export function newIndexName(): string {
  return `${PREFIX}i_${random20()}`;
}
