// How much of the machine the SQL data layer may use: the memory it counts as the
// machine's (a container's limit when there is one), the writer's heap, the SQLite query
// processes and the memory each may use. The defaults leave most of a small machine to
// the scanners and the server, and the three KEELSON_* variables that override them are
// checked here, so a problem names the variable and how to fix it.

import { availableParallelism, totalmem } from "node:os";
import { env } from "../env.ts";
import type { ResourceBudget } from "./types.ts";

const MIB = 1024 * 1024;

/** What the budget is worked out from; tests give their own. */
export interface Machine {
  /** os.totalmem(). */
  totalBytes: number;
  /** process.constrainedMemory(): a container's limit, 0 when there is none or it isn't known. */
  constrainedBytes: number;
  /** os.availableParallelism(). */
  cpus: number;
}

export function thisMachine(): Machine {
  return { totalBytes: totalmem(), constrainedBytes: process.constrainedMemory() ?? 0, cpus: availableParallelism() };
}

export const clamp = (n: number, low: number, high: number): number => Math.min(high, Math.max(low, n));

/** 1234567 → "1,234,567", as the problems write limits whatever the machine's locale. */
export const grouped = (n: number): string => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ",");

/**
 * A KEELSON_* variable that must be a whole number from `min` to `max`: its value, or null when it isn't set. A value
 * that isn't one adds the problem that names it ("KEELSON_QUERY_TIMEOUT must be a whole number of seconds from 1 to
 * 300.") and counts as not set, so the default applies while the plane reports the problem.
 */
export function wholeNumber(vars: NodeJS.ProcessEnv, name: string, o: { min: number; max: number; unit?: string }, problems: string[]): number | null {
  const text = env(name, vars)?.trim();
  if (text === undefined || text === "") return null;
  const n = /^\d{1,9}$/.test(text) ? Number(text) : Number.NaN;
  if (Number.isInteger(n) && n >= o.min && n <= o.max) return n;
  problems.push(`KEELSON_${name} must be a whole number${o.unit ? ` of ${o.unit}` : ""} from ${grouped(o.min)} to ${grouped(o.max)}.`);
  return null;
}

/**
 * totalMb is the container's limit when it is above 0 and below the machine's memory, else the machine's memory.
 * The writer gets a quarter of it, from 512 to 2048 MB; a query process 512 MB, or 256 under 4 GB; and there are up to
 * four query processes, no more than a quarter of the CPUs and no more than 30% of the memory (less the writer's) holds.
 * Query processes start on the first query and leave when idle (lazy) on machines under 16 GB.
 */
export function resourceBudget(vars: NodeJS.ProcessEnv = process.env, machine: Machine = thisMachine()): { budget: ResourceBudget; problems: string[] } {
  const problems: string[] = [];
  const limited = machine.constrainedBytes > 0 && machine.constrainedBytes < machine.totalBytes;
  const totalMb = Math.floor((limited ? machine.constrainedBytes : machine.totalBytes) / MIB);
  const writerMemoryMb = wholeNumber(vars, "DATA_WRITER_MEMORY", { min: 256, max: 16_384, unit: "MB" }, problems) ?? clamp(Math.round(totalMb / 4), 512, 2048);
  const queryMemoryMb = wholeNumber(vars, "QUERY_MEMORY", { min: 128, max: 8192, unit: "MB" }, problems) ?? (totalMb < 4096 ? 256 : 512);
  const byMemory = Math.floor((0.3 * totalMb - writerMemoryMb) / queryMemoryMb);
  const queryProcesses = wholeNumber(vars, "QUERY_PROCESSES", { min: 1, max: 16 }, problems) ?? clamp(Math.min(Math.floor(machine.cpus / 4), byMemory), 1, 4);
  return { budget: { totalMb, writerMemoryMb, queryMemoryMb, queryProcesses, lazy: totalMb < 16_384 }, problems };
}
