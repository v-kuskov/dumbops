/**
 * Target-path classification for broad scans: decides whether a path operand
 * points at a filesystem root, drive root, home directory, home parent,
 * UNC share, or a virtual filesystem (/proc, /sys).
 */
import { homedir } from "node:os";
import type { Arg } from "./args.ts";

export interface PathContext {
  /** Current working directory, or undefined when a previous `cd` was unknowable. */
  cwd: string | undefined;
  home: string;
  caseInsensitive: boolean;
  /** True when POSIX-style paths map onto Windows drives. */
  isWindows: boolean;
}

interface NormalizedPath {
  root: string; // "/" or "X:/" (uppercase drive)
  segments: string[];
  /** True when the original path was anchored at a filesystem root/drive. */
  rootBased: boolean;
}

export function createPathContext(
  cwd: string,
  env: Record<string, string | undefined>,
  platform: NodeJS.Platform,
): PathContext {
  const home = env.HOME || env.USERPROFILE || homedir() || "/";
  const isWindows = platform === "win32" || /^[A-Za-z]:/.test(cwd);
  const caseInsensitive = isWindows || /^[A-Za-z]:[\\/]/.test(cwd);
  return { cwd, home, caseInsensitive, isWindows };
}

export function withCwd(ctx: PathContext, cwd: string): PathContext {
  return { ...ctx, cwd };
}

export function withUnknownCwd(ctx: PathContext): PathContext {
  return { ...ctx, cwd: undefined };
}

export function isBroadTarget(arg: Arg | string, ctx: PathContext): boolean {
  const raw = stripQuotes(arg);
  if (!raw) return false;

  // Virtual filesystems are always broad targets for a scan.
  if (/^\/proc(\/|$)/.test(raw) || /^\/sys(\/|$)/.test(raw)) return true;

  const text = staticPathText(raw, ctx, typeof arg === "string" ? undefined : arg);
  if (text === undefined) return false;

  const slashed = text.replace(/\\/g, "/");
  if (slashed.startsWith("//")) return true; // UNC \\server\share

  const resolved = resolve(slashed, ctx);
  return resolved ? isBroad(resolved, ctx) : false;
}

/**
 * Resolve a directory path (e.g. a `cd` target) to an absolute path string.
 * Returns undefined when the path cannot be resolved statically.
 */
export function resolveDirectory(arg: Arg | string, ctx: PathContext): string | undefined {
  const text = staticPathText(stripQuotes(arg), ctx, typeof arg === "string" ? undefined : arg);
  if (text === undefined) return undefined;
  const resolved = resolve(text.replace(/\\/g, "/"), ctx);
  return resolved ? formatPath(resolved) : undefined;
}

function stripQuotes(arg: Arg | string): string {
  const rawArg = typeof arg === "string" ? arg : arg.text;
  return rawArg.trim().replace(/^(['"])(.*)\1$/, "$2");
}

/**
 * Shared static-path preparation: expand explicit home references and reject
 * shell expansions that cannot be resolved statically. Returns undefined for
 * any unresolvable path (including `~user`).
 */
function staticPathText(raw: string, ctx: PathContext, arg?: Arg): string | undefined {
  if (!raw) return undefined;

  // Quoted static text (e.g. `"~"`, `'$HOME'`) is not tilde- or variable-expanded.
  const quotedStatic = arg !== undefined && arg.quoted === true && !arg.dynamic;

  const homePrefix = quotedStatic
    ? null
    : /^(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE|\$env:HOME)(?=$|[\\/])/i.exec(raw);
  let text: string;
  if (homePrefix) {
    text = ctx.home + raw.slice(homePrefix[0].length);
  } else if (raw.startsWith("~") && !quotedStatic) {
    return undefined; // ~user or ~foo: not resolvable to our home
  } else {
    text = raw;
  }

  if (/\$|`/.test(text)) return undefined;
  if (/%[A-Za-z_][A-Za-z0-9_]*%/.test(text)) return undefined;
  return text;
}

function formatPath(target: NormalizedPath): string {
  if (target.segments.length === 0) return target.root;
  if (target.root === "/") return `/${target.segments.join("/")}`;
  return target.root + target.segments.join("/");
}

function resolve(raw: string, ctx: PathContext): NormalizedPath | undefined {
  const cwdNorm = ctx.cwd === undefined ? undefined : toAbsolute(ctx.cwd);
  const onWindows = ctx.isWindows;

  // MSYS/Cygwin roots: /cygdrive/c and /mnt/c map onto Windows drives.
  const cygdrive = /^\/cygdrive\/([A-Za-z])(?:\/|$)/.exec(raw);
  if (cygdrive) return drivePath(cygdrive[1], raw.slice(`/cygdrive/${cygdrive[1]}`.length));
  const mnt = /^\/mnt\/([A-Za-z])(?:\/|$)/.exec(raw);
  if (mnt) return drivePath(mnt[1], raw.slice(`/mnt/${mnt[1]}`.length));

  // Single-letter MSYS drive root on Windows: /c or /c/... maps to C:/...
  const singleLetter = /^\/([A-Za-z])(?:\/|$)/.exec(raw);
  if (singleLetter && onWindows) {
    const rest = raw.slice(2);
    if (rest === "" || rest === "/") return { root: `${singleLetter[1].toUpperCase()}:/`, segments: [], rootBased: true };
    return drivePath(singleLetter[1], rest);
  }

  if (raw === "/" || raw === "") {
    return { root: "/", segments: [], rootBased: true };
  }

  // Windows drive paths, e.g. C:/foo or C: (drive root).
  const drive = /^([A-Za-z]):(.*)$/.exec(raw);
  if (drive) {
    return drivePath(drive[1], drive[2]);
  }

  if (raw.startsWith("/")) {
    // On Windows a POSIX absolute path maps to the current drive root.
    if (onWindows) {
      const root = cwdNorm && cwdNorm.root !== "/" ? cwdNorm.root : "/";
      return { root, segments: normalizeSegments([], raw.split("/")), rootBased: true };
    }
    return { root: "/", segments: normalizeSegments([], raw.split("/")), rootBased: true };
  }

  // Relative path resolves against cwd; unknown cwd cannot be resolved.
  if (!cwdNorm) return undefined;
  const segments = normalizeSegments(cwdNorm.segments, raw.split("/"));
  return { root: cwdNorm.root, segments, rootBased: false };
}

function drivePath(letter: string, rest: string): NormalizedPath {
  const root = `${letter.toUpperCase()}:/`;
  if (rest === "" || rest === "/") return { root, segments: [], rootBased: true };
  // `C:foo` (no slash) is drive-relative; treat as under the drive root.
  return { root, segments: normalizeSegments([], rest.split("/")), rootBased: true };
}

function toAbsolute(cwd: string): NormalizedPath | undefined {
  const normalized = cwd.replace(/\\/g, "/");
  if (/^[A-Za-z]:/.test(normalized)) return drivePath(normalized[0], normalized.slice(2));
  if (normalized.startsWith("/")) {
    return { root: "/", segments: normalizeSegments([], normalized.split("/")), rootBased: true };
  }
  return undefined;
}

function normalizeSegments(base: string[], rawSegments: string[]): string[] {
  const segments = [...base];
  for (const part of rawSegments) {
    if (!part || part === ".") continue;
    if (part === "..") {
      if (segments.length > 0) segments.pop();
      continue;
    }
    segments.push(part);
  }
  return segments;
}

function isBroad(target: NormalizedPath, ctx: PathContext): boolean {
  if (target.segments.length === 0) return true; // filesystem or drive root

  const ci = ctx.caseInsensitive;
  const norm = (s: string) => (ci ? s.toLowerCase() : s);
  const segments = target.segments.map(norm);
  const root = norm(target.root);

  // /proc and /sys are broad when resolved on a POSIX root.
  if (target.root === "/" && (segments[0] === "proc" || segments[0] === "sys")) return true;

  // Rooted globs like /* or C:/* count as the root itself.
  if (target.rootBased && /[*?\[]/.test(target.segments[0])) return true;

  // Home directory and its parent (/home, /Users, C:/Users, ...), plus globs
  // that expand to everything directly under home (`~/*`, `cd ~ && find *`).
  const home = toAbsolute(ctx.home.replace(/\\/g, "/"));
  if (home) {
    const homeRoot = norm(home.root);
    const homeSegs = home.segments.map(norm);
    if (root === homeRoot) {
      if (equal(segments, homeSegs)) return true;
      if (homeSegs.length > 1 && equal(segments, homeSegs.slice(0, -1))) return true;
      const underHome = equal(segments.slice(0, homeSegs.length), homeSegs);
      if (underHome && segments.length > homeSegs.length && /[*?\[]/.test(target.segments[homeSegs.length])) {
        return true;
      }
    }
  }
  if (target.root === "/" && segments.length === 1 && (segments[0] === "home" || segments[0] === "users")) {
    return true;
  }

  return false;
}

function equal(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((value, index) => value === b[index]);
}
