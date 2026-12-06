// Types for test/deployed-check.test.ts; the library is plain JavaScript.
export function percentile(values: number[], p: number): number;
export function median(values: number[]): number;
export function addedOverheads(calls: { wall: number; upstream: number }[], baselines: number[], radius?: number): number[];
export function needsSignIn(message: string | undefined): boolean;
export function serverTiming(header: string | null | undefined): { total: number; upstream: number } | null;
export interface Harness { key: string; label: string; pattern: RegExp }
export const HARNESSES: Harness[];
export function harnessPatterns(json: string | undefined): Harness[];
export function judgeHarnesses(
  grants: { clientName?: string; status?: string; profile?: { name: string | null }; lastToolOkAt?: number | null }[],
  harnesses: Harness[],
  profile: string,
): { harness: Harness; approved: boolean; toolOk: boolean; reason: string; grant?: unknown }[];
export function judgeProbe(result: unknown): string | null;
export function listedAsConnected(output: string, hostname: string, tool: "claude" | "codex"): { ok: boolean; line: string | null; reason: string };
export function redactor(): { add(value: unknown): void; clean(text: string): string };
export class NotChecked extends Error {}
export class Verdicts {
  constructor(waived?: string[]);
  rows: { id: string; status: string; detail: string }[];
  unknownWaivers: string[];
  failed: { id: string; status: string; detail: string }[];
  notChecked: { id: string; status: string; detail: string }[];
  ok: boolean;
  record(id: string, status: "pass" | "fail" | "notchecked", detail?: string): { id: string; status: string; detail: string };
}
export function modernRequest(method: string, params: Record<string, unknown>, id: number): { headers: Record<string, string>; body: string };
